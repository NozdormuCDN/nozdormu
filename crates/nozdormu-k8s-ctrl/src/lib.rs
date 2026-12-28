#![forbid(unsafe_code)]
//! Stateless Kubernetes Gateway API control plane (`nozdormu-k8s-ctrl`) publishing V3
//! [`GatewaySnapshot`](nozdormu_gateway_ir::GatewaySnapshot) and fast
//! [`EndpointDelta`](nozdormu_gateway_ir::EndpointDelta) frames over mTLS HTTP/2 `WatchHub`
//! (`POST /hub/v1/stream`) with zero `PostgreSQL` and zero `redb` dependencies.

mod stream;

use std::convert::Infallible;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use hyper::server::conn::http2;
use hyper::service::service_fn;
use hyper_util::rt::{TokioExecutor, TokioIo};
use nozdormu_gateway_k8s::{KubeEmbeddedProvider, KubeProviderConfig, KubeProviderHandle};
use nozdormu_k8s_client::KubeClient;
use nozdormu_proto::tls::cluster_mtls_provider;
use rustls::RootCertStore;
use rustls::server::WebPkiClientVerifier;
use thiserror::Error;
use time::OffsetDateTime;
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{Mutex, mpsc, watch};
use tokio::task::{JoinHandle, JoinSet};
use tokio::time::timeout;
use tokio_rustls::TlsAcceptor;
use tracing::{debug, info, warn};
use zilliax::{CertificateInfo, Chain};

use stream::Distribution;

/// Errors produced by [`K8sCtrlServer`].
#[derive(Debug, Error)]
pub enum K8sCtrlError {
    /// TLS certificate or mTLS verifier configuration error.
    #[error("TLS config error: {0}")]
    Tls(String),
    #[doc = "Certificate or trust policy error."]
    #[error(transparent)]
    Certificate(#[from] zilliax::Error),
    #[doc = "Gateway serialization error."]
    #[error(transparent)]
    Json(#[from] serde_json::Error),
    #[doc = "Frame encoding error."]
    #[error(transparent)]
    Frame(#[from] nozdormu_proto::ProtoError),
    #[doc = "HTTP connection failure."]
    #[error(transparent)]
    Http(#[from] hyper::Error),
    /// Network bind or I/O error.
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
    /// Kubernetes client initialization error.
    #[error("Kubernetes client error: {0}")]
    Kube(#[from] nozdormu_k8s_client::KubeError),
}

/// Configuration for [`K8sCtrlServer`].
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

fn server_tls(roots: &str, cert: &str, key: &str) -> Result<TlsAcceptor, K8sCtrlError> {
    let provider = cluster_mtls_provider();
    let mut trust = RootCertStore::empty();
    for root in Chain::from_pem(roots)?.der()? {
        trust
            .add(root)
            .map_err(|error| K8sCtrlError::Tls(error.to_string()))?;
    }
    let verifier =
        WebPkiClientVerifier::builder_with_provider(Arc::new(trust), Arc::clone(&provider))
            .build()
            .map_err(|error| K8sCtrlError::Tls(error.to_string()))?;
    let chain = Chain::from_pem(cert)?;
    chain.server_names(OffsetDateTime::now_utc())?;
    let identity = chain.certified_key(key, &provider)?;
    let mut server = rustls::ServerConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])
        .map_err(|error| K8sCtrlError::Tls(error.to_string()))?
        .with_client_cert_verifier(verifier)
        .with_cert_resolver(Arc::new(rustls::sign::SingleCertAndKey::from(identity)));
    server.alpn_protocols = vec![b"h2".to_vec()];
    Ok(TlsAcceptor::from(Arc::new(server)))
}

/// Running handle for [`K8sCtrlServer`].
pub struct K8sCtrlHandle {
    listen_addr: SocketAddr,
    state: Arc<Mutex<Distribution>>,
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
        self.state.lock().await.sessions()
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
    pub async fn start(
        config: K8sCtrlConfig,
        kube_client: KubeClient,
    ) -> Result<K8sCtrlHandle, K8sCtrlError> {
        config.provider.validate()?;
        let acceptor = server_tls(
            &config.cluster_ca_pem,
            &config.server_cert_pem,
            &config.server_key_pem,
        )?;
        let listener = TcpListener::bind(config.listen_addr).await?;
        let listen_addr = listener.local_addr()?;
        let (shutdown_tx, mut shutdown) = watch::channel(false);
        let (tx, mut events) = mpsc::channel(64);
        let provider =
            KubeEmbeddedProvider::spawn(kube_client, config.provider, tx, shutdown.clone());
        let state = Arc::new(Mutex::new(Distribution::new()));
        let publish = Arc::clone(&state);
        let mut stop = shutdown.clone();
        let publisher = tokio::spawn(async move {
            loop {
                tokio::select! {
                    _ = stop.changed() => break,
                    event = events.recv() => {
                        let Some(event) = event else { break };
                        let mut current = publish.lock().await;
                        if let Err(error) = current.publish(event) {
                            warn!(%error, "cannot distribute Kubernetes gateway revision");
                            *current = Distribution::new();
                        }
                    }
                }
            }
        });
        let hub = Arc::clone(&state);
        let server = tokio::spawn(async move {
            let mut connections = JoinSet::new();
            loop {
                tokio::select! {
                    _ = shutdown.changed() => break,
                    Some(result) = connections.join_next(), if !connections.is_empty() => {
                        if let Err(error) = result {
                            warn!(%error, "Kubernetes WatchHub connection task failed");
                        }
                    }
                    result = listener.accept() => {
                        let (tcp, peer) = match result {
                            Ok(socket) => socket,
                            Err(error) => {
                                warn!(%error, "Kubernetes WatchHub accept failed");
                                tokio::time::sleep(Duration::from_millis(50)).await;
                                continue;
                            }
                        };
                        let acceptor = acceptor.clone();
                        let state = Arc::clone(&hub);
                        connections.spawn(async move {
                            if let Err(error) = serve(tcp, acceptor, state).await {
                                debug!(%error, %peer, "Kubernetes WatchHub connection ended");
                            }
                        });
                    }
                }
            }
            connections.shutdown().await;
        });
        info!(%listen_addr, "Kubernetes WatchHub started");
        Ok(K8sCtrlHandle {
            listen_addr,
            state,
            provider,
            shutdown_tx,
            tasks: vec![publisher, server],
        })
    }
}

async fn serve(
    tcp: TcpStream,
    acceptor: TlsAcceptor,
    state: Arc<Mutex<Distribution>>,
) -> Result<(), K8sCtrlError> {
    tcp.set_nodelay(true)?;
    let tls = timeout(Duration::from_secs(10), acceptor.accept(tcp))
        .await
        .map_err(|_| K8sCtrlError::Tls("WatchHub handshake timed out".into()))??;
    let session = &tls.get_ref().1;
    let leaf = session
        .peer_certificates()
        .and_then(|chain| chain.first())
        .ok_or_else(|| K8sCtrlError::Tls("missing Edge certificate".into()))?;
    let node = nozdormu_node::authenticated_node(leaf)?;
    let info = CertificateInfo::from_der(leaf)?;
    let remaining = info
        .not_after
        .saturating_sub(OffsetDateTime::now_utc().unix_timestamp());
    let service = service_fn(move |req| {
        let state = Arc::clone(&state);
        let node = node.clone();
        async move { Ok::<_, Infallible>(stream::watch(req, node, state)) }
    });
    let connection = http2::Builder::new(TokioExecutor::new())
        .max_concurrent_streams(1)
        .serve_connection(TokioIo::new(tls), service);
    if let Ok(result) = timeout(
        Duration::from_secs(u64::try_from(remaining).unwrap_or_default()),
        connection,
    )
    .await
    {
        result?;
    }
    Ok(())
}
