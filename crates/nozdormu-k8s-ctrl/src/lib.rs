#![forbid(unsafe_code)]
//! Stateless Kubernetes Gateway API control plane (`nozdormu-k8s-ctrl`) publishing V3
//! [`GatewaySnapshot`](nozdormu_gateway_ir::GatewaySnapshot) and fast
//! [`EndpointDelta`](nozdormu_gateway_ir::EndpointDelta) frames over mTLS HTTP/2 `WatchHub`
//! (`POST /hub/v1/stream`) with zero `PostgreSQL` and zero `redb` dependencies.

mod stream;
mod tls;

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use nozdormu_gateway_k8s::{KubeEmbeddedProvider, KubeProviderConfig, KubeProviderHandle};
use nozdormu_k8s_client::KubeClient;
use tokio::net::TcpListener;
use tokio::sync::{Mutex, mpsc, watch};
use tokio::task::{JoinHandle, JoinSet};
use tracing::{debug, info, warn};

use stream::Distribution;
use thiserror::Error;
use tls::Serving;
pub use tls::{PemFiles, Source};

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
        let serving = Serving::new(
            &config.cluster_ca_pem,
            &config.server_cert_pem,
            &config.server_key_pem,
            false,
        )?;
        Self::launch(
            config.listen_addr,
            config.provider,
            kube_client,
            serving,
            None,
        )
        .await
    }

    #[doc = "Serve WatchHub with a reloadable identity and the deployment's Kubernetes provider."]
    #[doc = "# Errors"]
    #[doc = "Returns validation, certificate, API or network binding errors."]
    pub async fn bind(
        listen: SocketAddr,
        provider: KubeProviderConfig,
        kube_client: KubeClient,
        source: Source,
    ) -> Result<K8sCtrlHandle, K8sCtrlError> {
        provider.validate()?;
        let serving = source.load().await?;
        Self::launch(listen, provider, kube_client, serving, Some(source)).await
    }

    async fn launch(
        listen: SocketAddr,
        config: KubeProviderConfig,
        kube_client: KubeClient,
        serving: Serving,
        source: Option<Source>,
    ) -> Result<K8sCtrlHandle, K8sCtrlError> {
        let listener = TcpListener::bind(listen).await?;
        let listen_addr = listener.local_addr()?;
        let (shutdown_tx, mut shutdown) = watch::channel(false);
        let (tx, mut events) = mpsc::channel(64);
        let provider = KubeEmbeddedProvider::spawn(kube_client, config, tx, shutdown.clone());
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
        let (identities, current) = watch::channel(Arc::new(serving));
        let authority = match &source {
            Some(Source::Managed(authority)) => Some(Arc::clone(authority)),
            _ => None,
        };
        let mut tasks = vec![publisher];
        if let Some(source) = source {
            tasks.push(tokio::spawn(source.refresh(identities, shutdown.clone())));
        }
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
                        let identity = Arc::clone(&current.borrow());
                        let issuer = authority.clone();
                        let state = Arc::clone(&hub);
                        connections.spawn(async move {
                            if let Err(error) = tls::serve(tcp, identity, issuer, state).await {
                                debug!(%error, %peer, "Kubernetes WatchHub connection ended");
                            }
                        });
                    }
                }
            }
            connections.shutdown().await;
        });
        tasks.push(server);
        info!(%listen_addr, "Kubernetes WatchHub started");
        Ok(K8sCtrlHandle {
            listen_addr,
            state,
            provider,
            shutdown_tx,
            tasks,
        })
    }
}
