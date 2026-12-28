#![forbid(unsafe_code)]
//! Stateless Kubernetes Gateway API control plane (`nozdormu-k8s-ctrl`) publishing V3
//! [`GatewaySnapshot`](nozdormu_gateway_ir::GatewaySnapshot) and fast
//! [`EndpointDelta`](nozdormu_gateway_ir::EndpointDelta) frames over mTLS HTTP/2 `WatchHub`
//! (`POST /hub/v1/stream`) with zero `PostgreSQL` and zero `redb` dependencies.

use std::collections::HashMap;
use std::convert::Infallible;
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::task::{Context, Poll};
use std::time::Duration;

use bytes::{Bytes, BytesMut};
use http::header::CONTENT_TYPE;
use http::{Method, Request, Response, StatusCode};
use http_body_util::{BodyExt as _, Full};
use hyper::body::{Body, Frame, Incoming};
use hyper::server::conn::http2;
use hyper::service::service_fn;
use hyper_util::rt::{TokioExecutor, TokioIo};
use nozdormu_gateway_ir::ProviderEvent;
use nozdormu_gateway_k8s::{KubeEmbeddedProvider, KubeProviderConfig, KubeProviderHandle};
use nozdormu_k8s_client::KubeClient;
use nozdormu_proto::{
    CAP_GATEWAY_V3, CtrlToEdgeFrame, DEFAULT_MAX_FRAME_BYTES, EdgeToCtrlFrame, encode_frame,
    try_decode_frame,
};
use rustls::pki_types::pem::PemObject as _;
use rustls::pki_types::{CertificateDer, PrivateKeyDer};
use rustls::server::WebPkiClientVerifier;
use rustls::{RootCertStore, ServerConfig};
use thiserror::Error;
use tokio::net::TcpListener;
use tokio::sync::{RwLock, mpsc, watch};
use tokio::task::JoinHandle;
use tokio_rustls::TlsAcceptor;
use tracing::{debug, info, warn};

/// Errors produced by [`K8sCtrlServer`].
#[derive(Debug, Error)]
pub enum K8sCtrlError {
    /// TLS certificate or mTLS verifier configuration error.
    #[error("TLS config error: {0}")]
    Tls(String),
    /// Network bind or I/O error.
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
    /// Kubernetes client initialization error.
    #[error("Kubernetes client error: {0}")]
    Kube(#[from] nozdormu_k8s_client::KubeError),
}

/// Configuration for [`K8sCtrlServer`].
#[derive(Debug, Clone)]
pub struct K8sCtrlConfig {
    /// Listen address for the mTLS HTTP/2 V3 `WatchHub` endpoint (`POST /hub/v1/stream`).
    pub listen_addr: SocketAddr,
    /// PEM-encoded cluster CA verifying connecting `nozdormu-edge` client certificates.
    pub cluster_ca_pem: String,
    /// PEM-encoded server certificate chain.
    pub server_cert_pem: String,
    /// PEM-encoded server private key.
    pub server_key_pem: String,
    /// Embedded Kubernetes Gateway API provider configuration.
    pub provider: KubeProviderConfig,
}

type CachedSnapshot = (u64, u64, Vec<u8>);

#[derive(Debug, Default)]
struct HubState {
    next_session_id: AtomicU64,
    latest_snapshot: RwLock<Option<CachedSnapshot>>,
    sessions: RwLock<HashMap<u64, mpsc::Sender<Bytes>>>,
    revision: AtomicU64,
}

impl HubState {
    async fn broadcast_snapshot(&self, generation: u64, revision: u64, payload_json: Vec<u8>) {
        self.revision.store(revision, Ordering::Release);
        *self.latest_snapshot.write().await = Some((generation, revision, payload_json.clone()));
        let frame = CtrlToEdgeFrame::GatewaySnapshotV3 {
            generation,
            revision,
            payload_json,
        };
        self.broadcast_frame(&frame).await;
    }

    async fn broadcast_delta(&self, payload_json: Vec<u8>) {
        let rev = self.revision.fetch_add(1, Ordering::AcqRel) + 1;
        let frame = CtrlToEdgeFrame::EndpointDeltaV3 {
            revision: rev,
            payload_json,
        };
        self.broadcast_frame(&frame).await;
    }

    async fn broadcast_frame(&self, frame: &CtrlToEdgeFrame) {
        let Ok(encoded) = encode_frame(frame) else {
            return;
        };
        let bytes = Bytes::from(encoded);
        let senders: Vec<(u64, mpsc::Sender<Bytes>)> = self
            .sessions
            .read()
            .await
            .iter()
            .map(|(&id, tx)| (id, tx.clone()))
            .collect();
        let mut dead = Vec::new();
        for (id, tx) in senders {
            if tx.send(bytes.clone()).await.is_err() {
                dead.push(id);
            }
        }
        if !dead.is_empty() {
            let mut guard = self.sessions.write().await;
            for id in dead {
                guard.remove(&id);
            }
        }
    }
}

/// Running handle for [`K8sCtrlServer`].
#[derive(Debug)]
pub struct K8sCtrlHandle {
    listen_addr: SocketAddr,
    state: Arc<HubState>,
    provider: KubeProviderHandle,
    shutdown_tx: watch::Sender<bool>,
    tasks: Vec<JoinHandle<()>>,
}

impl K8sCtrlHandle {
    /// Returns the actual bound mTLS H2 `WatchHub` listen address.
    #[must_use]
    pub const fn listen_addr(&self) -> SocketAddr {
        self.listen_addr
    }

    /// Waits until the underlying Kubernetes provider finishes initial sync.
    pub async fn wait_initial_sync(&self) {
        self.provider.wait_initial_sync().await;
    }

    /// Returns the number of currently connected V3 edge sessions.
    pub async fn connected_sessions(&self) -> usize {
        self.state.sessions.read().await.len()
    }

    /// Gracefully stops listeners, provider reflectors, and active stream sessions.
    pub async fn shutdown(self) {
        let _ = self.shutdown_tx.send(true);
        self.provider.join().await;
        for t in self.tasks {
            let _ = t.await;
        }
    }
}

/// Stateless Kubernetes V3 `WatchHub` control plane server.
#[derive(Debug)]
pub struct K8sCtrlServer;

impl K8sCtrlServer {
    /// Starts the stateless `nozdormu-k8s-ctrl` server backed by `kube_client`.
    ///
    /// # Errors
    ///
    /// Returns [`K8sCtrlError`] if mTLS configuration or TCP listener binding fails.
    #[allow(clippy::too_many_lines)]
    pub async fn start(
        config: K8sCtrlConfig,
        kube_client: KubeClient,
    ) -> Result<K8sCtrlHandle, K8sCtrlError> {
        let tls_cfg = build_mtls_server_config(
            &config.cluster_ca_pem,
            &config.server_cert_pem,
            &config.server_key_pem,
        )?;
        let acceptor = TlsAcceptor::from(Arc::new(tls_cfg));
        let listener = TcpListener::bind(config.listen_addr).await?;
        let listen_addr = listener.local_addr()?;

        let (shutdown_tx, shutdown_rx) = watch::channel(false);
        let (event_tx, mut event_rx) = mpsc::channel::<ProviderEvent>(64);
        let provider = KubeEmbeddedProvider::spawn(
            kube_client,
            config.provider,
            event_tx,
            shutdown_rx.clone(),
        );

        let state = Arc::new(HubState::default());
        let state_pub = Arc::clone(&state);
        let mut pub_stop = shutdown_rx.clone();
        let pub_task = tokio::spawn(async move {
            loop {
                tokio::select! {
                    maybe_ev = event_rx.recv() => {
                        let Some(ev) = maybe_ev else {
                            break;
                        };
                        match ev {
                            ProviderEvent::FullSnapshot(snap) => {
                                if let Ok(json) = serde_json::to_vec(&snap) {
                                    state_pub
                                        .broadcast_snapshot(snap.generation, snap.revision, json)
                                        .await;
                                }
                            }
                            ProviderEvent::EndpointDelta(delta) => {
                                if let Ok(json) = serde_json::to_vec(&delta) {
                                    state_pub.broadcast_delta(json).await;
                                }
                            }
                            ProviderEvent::Purge(_) | ProviderEvent::Prefetch(_) => {}
                        }
                    }
                    changed = pub_stop.changed() => {
                        if changed.is_err() || *pub_stop.borrow() {
                            break;
                        }
                    }
                }
            }
        });

        let state_srv = Arc::clone(&state);
        let mut srv_stop = shutdown_rx;
        let accept_task = tokio::spawn(async move {
            let h2 = http2::Builder::new(TokioExecutor::new());
            loop {
                tokio::select! {
                    biased;
                    changed = srv_stop.changed() => {
                        if changed.is_err() || *srv_stop.borrow() {
                            break;
                        }
                    }
                    accepted = listener.accept() => {
                        match accepted {
                            Ok((tcp, peer)) => {
                                let _ = tcp.set_nodelay(true);
                                let acceptor = acceptor.clone();
                                let h2 = h2.clone();
                                let st = Arc::clone(&state_srv);
                                tokio::spawn(async move {
                                    let tls_stream = match acceptor.accept(tcp).await {
                                        Ok(s) => s,
                                        Err(err) => {
                                            debug!(error = %err, %peer, "k8s-ctrl mTLS accept failed");
                                            return;
                                        }
                                    };
                                    let svc = service_fn(move |req: Request<Incoming>| {
                                        let st = Arc::clone(&st);
                                        async move {
                                            Ok::<_, Infallible>(handle_stream_req(req, st))
                                        }
                                    });
                                    if let Err(err) = h2.serve_connection(TokioIo::new(tls_stream), svc).await {
                                        debug!(error = %err, %peer, "k8s-ctrl H2 connection ended");
                                    }
                                });
                            }
                            Err(err) => {
                                warn!(error = %err, "k8s-ctrl TCP accept error");
                                tokio::time::sleep(Duration::from_millis(50)).await;
                            }
                        }
                    }
                }
            }
        });

        info!(%listen_addr, "stateless nozdormu-k8s-ctrl started");
        Ok(K8sCtrlHandle {
            listen_addr,
            state,
            provider,
            shutdown_tx,
            tasks: vec![pub_task, accept_task],
        })
    }
}

struct OutStream(mpsc::Receiver<Bytes>);

impl Body for OutStream {
    type Data = Bytes;
    type Error = Infallible;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Self::Data>, Self::Error>>> {
        match self.0.poll_recv(cx) {
            Poll::Ready(Some(b)) => Poll::Ready(Some(Ok(Frame::data(b)))),
            Poll::Ready(None) => Poll::Ready(None),
            Poll::Pending => Poll::Pending,
        }
    }
}

type RespBody = http_body_util::combinators::BoxBody<Bytes, Infallible>;

fn handle_stream_req(req: Request<Incoming>, state: Arc<HubState>) -> Response<RespBody> {
    if req.method() != Method::POST || req.uri().path() != "/hub/v1/stream" {
        return Response::builder()
            .status(StatusCode::NOT_FOUND)
            .body(Full::new(Bytes::from_static(b"not found")).boxed())
            .unwrap_or_else(|_| Response::new(Full::new(Bytes::new()).boxed()));
    }

    if req
        .headers()
        .get(CONTENT_TYPE)
        .is_none_or(|v| v != nozdormu_proto::framing::WATCH_CONTENT_TYPE)
    {
        let mut response = Response::new(Full::new(Bytes::new()).boxed());
        *response.status_mut() = StatusCode::UNSUPPORTED_MEDIA_TYPE;
        return response;
    }
    let (out_tx, out_rx) = mpsc::channel::<Bytes>(64);
    let session_id = state.next_session_id.fetch_add(1, Ordering::Relaxed);
    let mut in_body = req.into_body();
    tokio::spawn(async move {
        let mut buf = BytesMut::with_capacity(4096);
        let mut registered = false;
        while let Some(frame_res) = in_body.frame().await {
            let Ok(frame) = frame_res else {
                break;
            };
            let Ok(data) = frame.into_data() else {
                continue;
            };
            buf.extend_from_slice(&data);
            while let Ok(Some(msg)) =
                try_decode_frame::<EdgeToCtrlFrame>(&mut buf, DEFAULT_MAX_FRAME_BYTES)
            {
                match msg {
                    EdgeToCtrlFrame::Hello { capabilities, .. } => {
                        if capabilities.iter().any(|c| c == CAP_GATEWAY_V3) {
                            if let Some((generation, revision, payload_json)) =
                                state.latest_snapshot.read().await.clone()
                                && let Ok(bytes) =
                                    encode_frame(&CtrlToEdgeFrame::GatewaySnapshotV3 {
                                        generation,
                                        revision,
                                        payload_json,
                                    })
                            {
                                let _ = out_tx.send(Bytes::from(bytes)).await;
                            }
                            state
                                .sessions
                                .write()
                                .await
                                .insert(session_id, out_tx.clone());
                            registered = true;
                        }
                    }
                    EdgeToCtrlFrame::Ping(seq) => {
                        if let Ok(bytes) = encode_frame(&CtrlToEdgeFrame::Pong(seq)) {
                            let _ = out_tx.send(Bytes::from(bytes)).await;
                        }
                    }
                    _ => {}
                }
            }
        }
        if registered {
            state.sessions.write().await.remove(&session_id);
        }
    });

    Response::builder()
        .status(StatusCode::OK)
        .header(CONTENT_TYPE, nozdormu_proto::framing::WATCH_CONTENT_TYPE)
        .body(OutStream(out_rx).boxed())
        .unwrap_or_else(|_| Response::new(Full::new(Bytes::new()).boxed()))
}

fn build_mtls_server_config(
    cluster_ca_pem: &str,
    server_cert_pem: &str,
    server_key_pem: &str,
) -> Result<ServerConfig, K8sCtrlError> {
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let mut roots = RootCertStore::empty();
    let ca_certs: Vec<CertificateDer<'static>> =
        CertificateDer::pem_slice_iter(cluster_ca_pem.as_bytes())
            .collect::<Result<_, _>>()
            .map_err(|e| K8sCtrlError::Tls(format!("invalid cluster CA PEM: {e}")))?;
    for c in ca_certs {
        roots
            .add(c)
            .map_err(|e| K8sCtrlError::Tls(format!("failed to add cluster CA cert: {e}")))?;
    }
    let verifier =
        WebPkiClientVerifier::builder_with_provider(Arc::new(roots), Arc::clone(&provider))
            .build()
            .map_err(|e| K8sCtrlError::Tls(format!("client verifier error: {e}")))?;
    let certs: Vec<CertificateDer<'static>> =
        CertificateDer::pem_slice_iter(server_cert_pem.as_bytes())
            .collect::<Result<_, _>>()
            .map_err(|e| K8sCtrlError::Tls(format!("invalid server cert PEM: {e}")))?;
    let key = PrivateKeyDer::from_pem_slice(server_key_pem.as_bytes())
        .map_err(|e| K8sCtrlError::Tls(format!("invalid server key PEM: {e}")))?;
    let mut cfg = ServerConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .map_err(|e| K8sCtrlError::Tls(e.to_string()))?
        .with_client_cert_verifier(verifier)
        .with_single_cert(certs, key)
        .map_err(|e| K8sCtrlError::Tls(e.to_string()))?;
    cfg.alpn_protocols = vec![b"h2".to_vec()];
    Ok(cfg)
}
