//! `hyper` + `tokio-rustls` (`aws-lc-rs`) server exposing node enrollment, HTTP-01 fallback,
//! and the bidirectional mTLS HTTP/2 `WatchHub` stream.

use std::convert::Infallible;
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};

use bytes::{Bytes, BytesMut};
use http::header::CONTENT_TYPE;
use http::{Method, Request, Response, StatusCode};
use http_body_util::{BodyExt as _, Full};
use hyper::body::{Body, Frame, Incoming};
use hyper::service::service_fn;
use hyper_util::rt::{TokioExecutor, TokioIo};
use hyper_util::server::conn::auto;
use nozdormu_ctrl_pki::{PkiError, verify_edge_peer_san};
use nozdormu_ctrl_store::StoreError;
use nozdormu_proto::tls::cluster_mtls_provider;
use nozdormu_proto::{
    CtrlToDnsFrame, CtrlToEdgeFrame, DEFAULT_MAX_FRAME_BYTES, DnsToCtrlFrame, EdgeToCtrlFrame,
    EnrollRequest, NodeRole, encode_frame, try_decode_frame,
};
use rustls::ServerConfig;
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{mpsc, watch};
use tokio::task::JoinHandle;
use tokio_rustls::TlsAcceptor;
use tracing::{debug, warn};

use crate::config::{HubServerConfig, HubTlsIdentity};
use crate::error::HubError;
use crate::hub::{RevisionWatcherHandle, WatchHub};

type BoxBody = http_body_util::combinators::BoxBody<Bytes, Infallible>;

/// Running [`HubServer`] handle exposing bound listener addresses and graceful shutdown.
#[derive(Debug)]
pub struct HubServerHandle {
    enroll_addr: SocketAddr,
    mtls_addr: SocketAddr,
    http01_addr: Option<SocketAddr>,
    shutdown_tx: watch::Sender<bool>,
    tasks: Vec<JoinHandle<()>>,
    watcher: Option<RevisionWatcherHandle>,
    dns_watcher: Option<RevisionWatcherHandle>,
}

impl HubServerHandle {
    /// Returns the bound address of the server-TLS enrollment and HTTP-01 listener.
    #[must_use]
    pub const fn enroll_addr(&self) -> SocketAddr {
        self.enroll_addr
    }

    /// Returns the bound address of the mTLS HTTP/2 `WatchHub` stream listener.
    #[must_use]
    pub const fn mtls_addr(&self) -> SocketAddr {
        self.mtls_addr
    }

    /// Returns the bound address of the optional plaintext HTTP-01 fallback listener.
    #[must_use]
    pub const fn http01_addr(&self) -> Option<SocketAddr> {
        self.http01_addr
    }

    /// Signals all server listeners and background watchers to stop and awaits their completion.
    pub async fn shutdown(mut self) {
        let _ = self.shutdown_tx.send(true);
        if let Some(watcher) = self.watcher.take() {
            watcher.shutdown().await;
        }
        if let Some(dns_watcher) = self.dns_watcher.take() {
            dns_watcher.shutdown().await;
        }
        for task in self.tasks.drain(..) {
            let _ = task.await;
        }
    }
}

impl Drop for HubServerHandle {
    fn drop(&mut self) {
        let _ = self.shutdown_tx.send(true);
    }
}

/// Network server hosting [`WatchHub`] endpoints over `hyper` and `tokio-rustls` (`aws-lc-rs`).
#[derive(Debug, Clone)]
pub struct HubServer {
    hub: WatchHub,
    config: HubServerConfig,
}

impl HubServer {
    /// Creates a new [`HubServer`] serving `hub` with `config`.
    #[must_use]
    pub fn new(hub: WatchHub, config: HubServerConfig) -> Self {
        Self { hub, config }
    }

    /// Binds all configured listeners, spawns the [`WatchHub`] revision watcher if not already
    /// started, and begins accepting connections.
    ///
    /// # Errors
    ///
    /// Returns [`HubError`] if TLS configuration or TCP binding fails.
    pub async fn serve(self) -> Result<HubServerHandle, HubError> {
        let provider = self
            .config
            .provider
            .clone()
            .unwrap_or_else(cluster_mtls_provider);

        let enroll_tls = build_server_tls_config(
            &self.config.tls_identity,
            Arc::clone(&provider),
            None,
            vec![b"h2".to_vec(), b"http/1.1".to_vec()],
        )?;
        let mtls_identity = self
            .config
            .mtls_tls_identity
            .as_ref()
            .unwrap_or(&self.config.tls_identity);
        let client_verifier = self.hub.cluster_ca().client_cert_verifier()?;
        let mtls_tls = build_server_tls_config(
            mtls_identity,
            provider,
            Some(client_verifier),
            vec![b"h2".to_vec()],
        )?;

        let enroll_listener = TcpListener::bind(self.config.enroll_addr).await?;
        let enroll_addr = enroll_listener.local_addr()?;

        let mtls_listener = TcpListener::bind(self.config.mtls_addr).await?;
        let mtls_addr = mtls_listener.local_addr()?;

        let http01_listener = match self.config.http01_addr {
            Some(addr) => Some(TcpListener::bind(addr).await?),
            None => None,
        };
        let http01_addr = match &http01_listener {
            Some(listener) => Some(listener.local_addr()?),
            None => None,
        };

        let watcher = self.hub.spawn_revision_watcher();
        let dns_watcher = self.hub.spawn_dns_revision_watcher();
        let (shutdown_tx, shutdown_rx) = watch::channel(false);
        let mut tasks = Vec::with_capacity(3);

        tasks.push(spawn_enroll_loop(
            self.hub.clone(),
            enroll_listener,
            TlsAcceptor::from(enroll_tls),
            shutdown_rx.clone(),
        ));
        tasks.push(spawn_mtls_loop(
            self.hub.clone(),
            mtls_listener,
            TlsAcceptor::from(mtls_tls),
            shutdown_rx.clone(),
        ));
        if let Some(listener) = http01_listener {
            tasks.push(spawn_http01_loop(self.hub, listener, shutdown_rx));
        }

        Ok(HubServerHandle {
            enroll_addr,
            mtls_addr,
            http01_addr,
            shutdown_tx,
            tasks,
            watcher,
            dns_watcher,
        })
    }
}

fn build_server_tls_config(
    identity: &HubTlsIdentity,
    provider: Arc<rustls::crypto::CryptoProvider>,
    client_verifier: Option<Arc<dyn rustls::server::danger::ClientCertVerifier>>,
    alpn_protocols: Vec<Vec<u8>>,
) -> Result<Arc<ServerConfig>, HubError> {
    let (certs, key) = identity.parse_rustls_parts()?;
    let builder = ServerConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])
        .map_err(|e| HubError::Tls(format!("TLS 1.3 protocol version setup failed: {e}")))?;
    let mut cfg = match client_verifier {
        Some(verifier) => builder
            .with_client_cert_verifier(verifier)
            .with_single_cert(certs, key)
            .map_err(|e| HubError::Tls(format!("mTLS server cert setup failed: {e}")))?,
        None => builder
            .with_no_client_auth()
            .with_single_cert(certs, key)
            .map_err(|e| HubError::Tls(format!("TLS server cert setup failed: {e}")))?,
    };
    cfg.alpn_protocols = alpn_protocols;
    Ok(Arc::new(cfg))
}

fn spawn_enroll_loop(
    hub: WatchHub,
    listener: TcpListener,
    acceptor: TlsAcceptor,
    mut shutdown: watch::Receiver<bool>,
) -> JoinHandle<()> {
    tokio::spawn(async move {
        loop {
            tokio::select! {
                biased;
                changed = shutdown.changed() => {
                    if changed.is_err() || *shutdown.borrow() {
                        break;
                    }
                }
                accepted = listener.accept() => {
                    match accepted {
                        Ok((stream, _peer)) => {
                            let hub = hub.clone();
                            let acceptor = acceptor.clone();
                            tokio::spawn(async move {
                                match acceptor.accept(stream).await {
                                    Ok(tls_stream) => {
                                        let io = TokioIo::new(tls_stream);
                                        let svc = service_fn(move |req| {
                                            let hub = hub.clone();
                                            async move { Ok::<_, Infallible>(handle_enroll_or_challenge(hub, req).await) }
                                        });
                                        if let Err(err) = auto::Builder::new(TokioExecutor::new())
                                            .serve_connection(io, svc)
                                            .await
                                        {
                                            debug!(error = %err, "enrollment TLS HTTP connection closed");
                                        }
                                    }
                                    Err(err) => {
                                        debug!(error = %err, "enrollment TLS handshake failed");
                                    }
                                }
                            });
                        }
                        Err(err) => {
                            warn!(error = %err, "enrollment TCP accept error");
                        }
                    }
                }
            }
        }
    })
}

fn spawn_http01_loop(
    hub: WatchHub,
    listener: TcpListener,
    mut shutdown: watch::Receiver<bool>,
) -> JoinHandle<()> {
    tokio::spawn(async move {
        loop {
            tokio::select! {
                biased;
                changed = shutdown.changed() => {
                    if changed.is_err() || *shutdown.borrow() {
                        break;
                    }
                }
                accepted = listener.accept() => {
                    match accepted {
                        Ok((stream, _peer)) => {
                            let hub = hub.clone();
                            tokio::spawn(async move {
                                let io = TokioIo::new(stream);
                                let svc = service_fn(move |req| {
                                    let hub = hub.clone();
                                    async move { Ok::<_, Infallible>(handle_http01_only(hub, req).await) }
                                });
                                if let Err(err) = auto::Builder::new(TokioExecutor::new())
                                    .serve_connection(io, svc)
                                    .await
                                {
                                    debug!(error = %err, "HTTP-01 fallback connection closed");
                                }
                            });
                        }
                        Err(err) => {
                            warn!(error = %err, "HTTP-01 fallback TCP accept error");
                        }
                    }
                }
            }
        }
    })
}

fn spawn_mtls_loop(
    hub: WatchHub,
    listener: TcpListener,
    acceptor: TlsAcceptor,
    mut shutdown: watch::Receiver<bool>,
) -> JoinHandle<()> {
    tokio::spawn(async move {
        loop {
            tokio::select! {
                biased;
                changed = shutdown.changed() => {
                    if changed.is_err() || *shutdown.borrow() {
                        break;
                    }
                }
                accepted = listener.accept() => {
                    match accepted {
                        Ok((stream, peer_addr)) => {
                            let hub = hub.clone();
                            let acceptor = acceptor.clone();
                            tokio::spawn(async move {
                                serve_mtls_connection(hub, acceptor, stream, peer_addr).await;
                            });
                        }
                        Err(err) => {
                            warn!(error = %err, "mTLS WatchHub TCP accept error");
                        }
                    }
                }
            }
        }
    })
}

async fn serve_mtls_connection(
    hub: WatchHub,
    acceptor: TlsAcceptor,
    stream: TcpStream,
    peer_addr: SocketAddr,
) {
    let tls_stream = match acceptor.accept(stream).await {
        Ok(s) => s,
        Err(err) => {
            debug!(%peer_addr, error = %err, "mTLS handshake failed");
            return;
        }
    };
    let Some(leaf_der) = tls_stream
        .get_ref()
        .1
        .peer_certificates()
        .and_then(|certs| certs.first())
    else {
        warn!(%peer_addr, "mTLS connection lacked peer leaf certificate");
        return;
    };
    let peer_node_id = match verify_edge_peer_san(leaf_der.as_ref()) {
        Ok(id) => id,
        Err(err) => {
            warn!(%peer_addr, error = %err, "mTLS peer certificate SAN validation failed");
            return;
        }
    };

    let io = TokioIo::new(tls_stream);
    let svc = service_fn(move |req| {
        let hub = hub.clone();
        let node_id = peer_node_id.clone();
        async move { Ok::<_, Infallible>(handle_mtls_stream_request(&hub, &node_id, req).await) }
    });
    if let Err(err) = hyper::server::conn::http2::Builder::new(TokioExecutor::new())
        .serve_connection(io, svc)
        .await
    {
        debug!(%peer_addr, error = %err, "mTLS WatchHub H2 connection closed");
    }
}

async fn handle_enroll_or_challenge(hub: WatchHub, req: Request<Incoming>) -> Response<BoxBody> {
    if req.method() == Method::POST && req.uri().path() == "/hub/v1/enroll" {
        return serve_enroll(&hub, req).await;
    }
    handle_http01_only(hub, req).await
}

async fn handle_http01_only(hub: WatchHub, req: Request<Incoming>) -> Response<BoxBody> {
    let host = req
        .uri()
        .authority()
        .map(|a| a.host().to_owned())
        .or_else(|| {
            let authority = req
                .headers()
                .get(http::header::HOST)?
                .to_str()
                .ok()?
                .parse::<http::uri::Authority>()
                .ok()?;
            Some(authority.host().to_owned())
        });
    if req.method() == Method::GET
        && let Some(host) = host
        && let Some(token) = req
            .uri()
            .path()
            .strip_prefix("/.well-known/acme-challenge/")
        && !token.is_empty()
        && !token.contains('/')
        && let Some(key_auth) = hub.lookup_http01_challenge(&host, token).await
    {
        return text_response(StatusCode::OK, key_auth);
    }
    text_response(StatusCode::NOT_FOUND, "challenge token not found")
}

async fn serve_enroll(hub: &WatchHub, req: Request<Incoming>) -> Response<BoxBody> {
    let max_bytes = hub.config().max_enroll_body_bytes;
    let body_bytes = match read_bounded_body(req.into_body(), max_bytes).await {
        Ok(b) => b,
        Err(status) => return text_response(status, "request body too large or unreadable"),
    };
    let enroll_req: EnrollRequest = match serde_json::from_slice(&body_bytes) {
        Ok(parsed) => parsed,
        Err(err) => return text_response(StatusCode::BAD_REQUEST, format!("invalid JSON: {err}")),
    };
    match hub.handle_enroll(enroll_req).await {
        Ok(resp) => match serde_json::to_vec(&resp) {
            Ok(json) => json_response(StatusCode::OK, json),
            Err(err) => text_response(
                StatusCode::INTERNAL_SERVER_ERROR,
                format!("failed to encode enrollment response: {err}"),
            ),
        },
        Err(err) => {
            let status = match &err {
                HubError::Pki(PkiError::InvalidNodeId(_)) => StatusCode::BAD_REQUEST,
                HubError::Pki(PkiError::Store(
                    StoreError::InvalidJoinToken
                    | StoreError::JoinTokenAlreadyUsed
                    | StoreError::JoinTokenExpired
                    | StoreError::JoinTokenNodeMismatch { .. },
                )) => StatusCode::UNAUTHORIZED,
                _ => StatusCode::INTERNAL_SERVER_ERROR,
            };
            text_response(status, err.to_string())
        }
    }
}

async fn handle_mtls_stream_request(
    hub: &WatchHub,
    authenticated_node: &nozdormu_proto::NodeId,
    req: Request<Incoming>,
) -> Response<BoxBody> {
    if req.method() != Method::POST {
        return text_response(StatusCode::NOT_FOUND, "not found");
    }
    if req
        .headers()
        .get(CONTENT_TYPE)
        .is_none_or(|v| v != nozdormu_proto::framing::WATCH_CONTENT_TYPE)
    {
        return text_response(
            StatusCode::UNSUPPORTED_MEDIA_TYPE,
            nozdormu_proto::framing::WATCH_CONTENT_TYPE,
        );
    }
    let role = match req.uri().path() {
        "/hub/v1/stream" => NodeRole::Edge,
        "/hub/v1/dns-stream" => NodeRole::Dns,
        _ => return text_response(StatusCode::NOT_FOUND, "not found"),
    };
    match hub.store().get_node(authenticated_node).await {
        Ok(Some(node)) if node.role == role => {}
        Ok(_) => return text_response(StatusCode::FORBIDDEN, "unauthorized node role"),
        Err(_) => {
            return text_response(StatusCode::SERVICE_UNAVAILABLE, "node registry unavailable");
        }
    }
    match role {
        NodeRole::Edge => handle_edge_mtls_stream_request(hub, authenticated_node, req),
        NodeRole::Dns => handle_dns_mtls_stream_request(hub, authenticated_node, req),
    }
}

fn handle_edge_mtls_stream_request(
    hub: &WatchHub,
    authenticated_node: &nozdormu_proto::NodeId,
    req: Request<Incoming>,
) -> Response<BoxBody> {
    let (tx, rx) = mpsc::channel::<CtrlToEdgeFrame>(hub.config().outbound_channel_capacity.max(1));
    let session_id = hub.allocate_session_id();
    let mut in_body = req.into_body();
    let hub_clone = hub.clone();
    let node_clone = authenticated_node.clone();
    let tx_clone = tx.clone();

    tokio::spawn(async move {
        let mut buf = BytesMut::with_capacity(4096);
        let mut registered = false;

        loop {
            match in_body.frame().await {
                Some(Ok(frame)) => {
                    if let Ok(data) = frame.into_data() {
                        if buf.len().saturating_add(data.len()) > DEFAULT_MAX_FRAME_BYTES * 2 {
                            warn!(node = %node_clone, "edge stream buffer exceeded limit");
                            break;
                        }
                        buf.extend_from_slice(&data);
                        loop {
                            match try_decode_frame::<EdgeToCtrlFrame>(
                                &mut buf,
                                DEFAULT_MAX_FRAME_BYTES,
                            ) {
                                Ok(Some(edge_frame)) => {
                                    if matches!(edge_frame, EdgeToCtrlFrame::Hello { .. }) {
                                        registered = true;
                                    }
                                    if let Err(err) = hub_clone
                                        .handle_authenticated_frame(
                                            &node_clone,
                                            session_id,
                                            &tx_clone,
                                            edge_frame,
                                        )
                                        .await
                                    {
                                        warn!(node = %node_clone, error = %err, "invalid or rejected edge frame");
                                        if registered {
                                            hub_clone
                                                .unregister_session(&node_clone, session_id)
                                                .await;
                                        }
                                        return;
                                    }
                                }
                                Ok(None) => break,
                                Err(err) => {
                                    warn!(node = %node_clone, error = %err, "failed to decode edge frame");
                                    if registered {
                                        hub_clone.unregister_session(&node_clone, session_id).await;
                                    }
                                    return;
                                }
                            }
                        }
                    }
                }
                Some(Err(err)) => {
                    debug!(node = %node_clone, error = %err, "edge stream read error");
                    break;
                }
                None => break,
            }
        }

        if registered {
            hub_clone.unregister_session(&node_clone, session_id).await;
        }
    });

    let body = OutboundFrameBody { rx };
    let mut resp = Response::new(body.boxed());
    *resp.status_mut() = StatusCode::OK;
    resp.headers_mut().insert(
        CONTENT_TYPE,
        http::HeaderValue::from_static(nozdormu_proto::framing::WATCH_CONTENT_TYPE),
    );
    resp
}

struct OutboundFrameBody {
    rx: mpsc::Receiver<CtrlToEdgeFrame>,
}

impl Body for OutboundFrameBody {
    type Data = Bytes;
    type Error = Infallible;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Self::Data>, Self::Error>>> {
        match self.rx.poll_recv(cx) {
            Poll::Ready(Some(frame)) => match encode_frame(&frame) {
                Ok(encoded) => Poll::Ready(Some(Ok(Frame::data(Bytes::from(encoded))))),
                Err(err) => {
                    warn!(error = %err, "failed to encode CtrlToEdgeFrame");
                    Poll::Ready(None)
                }
            },
            Poll::Ready(None) => Poll::Ready(None),
            Poll::Pending => Poll::Pending,
        }
    }
}

fn handle_dns_mtls_stream_request(
    hub: &WatchHub,
    authenticated_node: &nozdormu_proto::NodeId,
    req: Request<Incoming>,
) -> Response<BoxBody> {
    let (tx, rx) = mpsc::channel::<CtrlToDnsFrame>(hub.config().outbound_channel_capacity.max(1));
    let session_id = hub.allocate_session_id();
    let mut in_body = req.into_body();
    let hub_clone = hub.clone();
    let node_clone = authenticated_node.clone();
    let tx_clone = tx.clone();

    tokio::spawn(async move {
        let mut buf = BytesMut::with_capacity(4096);
        let mut registered = false;

        loop {
            match in_body.frame().await {
                Some(Ok(frame)) => {
                    if let Ok(data) = frame.into_data() {
                        if buf.len().saturating_add(data.len()) > DEFAULT_MAX_FRAME_BYTES * 2 {
                            warn!(node = %node_clone, "DNS stream buffer exceeded limit");
                            break;
                        }
                        buf.extend_from_slice(&data);
                        loop {
                            match try_decode_frame::<DnsToCtrlFrame>(
                                &mut buf,
                                DEFAULT_MAX_FRAME_BYTES,
                            ) {
                                Ok(Some(dns_frame)) => {
                                    if matches!(dns_frame, DnsToCtrlFrame::Hello { .. }) {
                                        registered = true;
                                    }
                                    if let Err(err) = hub_clone
                                        .handle_authenticated_dns_frame(
                                            &node_clone,
                                            session_id,
                                            &tx_clone,
                                            dns_frame,
                                        )
                                        .await
                                    {
                                        warn!(node = %node_clone, error = %err, "invalid or rejected DNS frame");
                                        if registered {
                                            hub_clone
                                                .unregister_dns_session(&node_clone, session_id)
                                                .await;
                                        }
                                        return;
                                    }
                                }
                                Ok(None) => break,
                                Err(err) => {
                                    warn!(node = %node_clone, error = %err, "failed to decode DNS frame");
                                    if registered {
                                        hub_clone
                                            .unregister_dns_session(&node_clone, session_id)
                                            .await;
                                    }
                                    return;
                                }
                            }
                        }
                    }
                }
                Some(Err(err)) => {
                    debug!(node = %node_clone, error = %err, "DNS stream read error");
                    break;
                }
                None => break,
            }
        }

        if registered {
            hub_clone
                .unregister_dns_session(&node_clone, session_id)
                .await;
        }
    });

    let body = DnsOutboundFrameBody { rx };
    let mut resp = Response::new(body.boxed());
    *resp.status_mut() = StatusCode::OK;
    resp.headers_mut().insert(
        CONTENT_TYPE,
        http::HeaderValue::from_static(nozdormu_proto::framing::WATCH_CONTENT_TYPE),
    );
    resp
}

struct DnsOutboundFrameBody {
    rx: mpsc::Receiver<CtrlToDnsFrame>,
}

impl Body for DnsOutboundFrameBody {
    type Data = Bytes;
    type Error = Infallible;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Self::Data>, Self::Error>>> {
        match self.rx.poll_recv(cx) {
            Poll::Ready(Some(frame)) => match encode_frame(&frame) {
                Ok(encoded) => Poll::Ready(Some(Ok(Frame::data(Bytes::from(encoded))))),
                Err(err) => {
                    warn!(error = %err, "failed to encode CtrlToDnsFrame");
                    Poll::Ready(None)
                }
            },
            Poll::Ready(None) => Poll::Ready(None),
            Poll::Pending => Poll::Pending,
        }
    }
}

async fn read_bounded_body(mut body: Incoming, max_bytes: usize) -> Result<Vec<u8>, StatusCode> {
    let mut out = Vec::new();
    while let Some(frame) = body.frame().await {
        let frame = frame.map_err(|_| StatusCode::BAD_REQUEST)?;
        if let Ok(data) = frame.into_data() {
            if out.len().saturating_add(data.len()) > max_bytes {
                return Err(StatusCode::PAYLOAD_TOO_LARGE);
            }
            out.extend_from_slice(&data);
        }
    }
    Ok(out)
}

fn text_response(status: StatusCode, msg: impl Into<Bytes>) -> Response<BoxBody> {
    let mut resp = Response::new(Full::new(msg.into()).boxed());
    *resp.status_mut() = status;
    resp.headers_mut().insert(
        CONTENT_TYPE,
        http::HeaderValue::from_static("text/plain; charset=utf-8"),
    );
    resp
}

fn json_response(status: StatusCode, json: Vec<u8>) -> Response<BoxBody> {
    let mut resp = Response::new(Full::new(Bytes::from(json)).boxed());
    *resp.status_mut() = status;
    resp.headers_mut().insert(
        CONTENT_TYPE,
        http::HeaderValue::from_static("application/json"),
    );
    resp
}
