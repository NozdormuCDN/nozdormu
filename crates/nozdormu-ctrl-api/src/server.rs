//! Control-plane REST API server supporting plaintext TCP and `tokio-rustls` (`aws-lc-rs`) TLS.

use std::convert::Infallible;
use std::future::{Future, poll_fn};
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::AtomicU64;

use axum::Router;
use axum::body::Body;
use axum::extract::DefaultBodyLimit;
use hyper::body::Incoming;
use hyper::service::service_fn;
use hyper_util::rt::{TokioExecutor, TokioIo};
use hyper_util::server::conn::auto;
use lers::core::HttpTransport;
use nozdormu_ctrl_acme::{
    AcmeError, AcmeManager, CertificateAction, CertificateOrder, IssuedCertRecord, SiteHttps,
};
use nozdormu_ctrl_hub::WatchHub;
use nozdormu_ctrl_store::now_unix_ms;
use nozdormu_proto::tls::{pqc_priority_provider, provider_for_pqc_strict};
use nozdormu_proto::{CertId, ObservationSessionRegistry, SecretText, SiteConfig, TenantId};
use rustls::ServerConfig;
use rustls_pki_types::pem::PemObject as _;
use rustls_pki_types::{CertificateDer, PrivateKeyDer};
use tokio::net::TcpListener;
use tokio::sync::watch;
use tokio::task::JoinHandle;
use tokio_rustls::TlsAcceptor;
use tracing::{debug, warn};
use url::Url;

use crate::error::ApiError;
use crate::routes::build_router;

/// Boxed `Send` future returned by [`AcmeOps`].
pub type ApiFuture<'a, T> = Pin<Box<dyn Future<Output = Result<T, AcmeError>> + Send + 'a>>;

/// Object-safe abstraction over [`AcmeManager`] so [`CtrlApiServer`] can serve any
/// `HttpTransport` without viral generic parameters.
pub trait AcmeOps: Send + Sync {
    #[doc = "Compile authorized certificate bindings before committing a site."]
    fn plan_site<'a>(
        &'a self,
        site: &'a mut SiteConfig,
        mode: Option<SiteHttps>,
        directory: &'a Url,
    ) -> ApiFuture<'a, Vec<zilliax::hosted::Intent>> {
        let _ = (site, mode, directory);
        Box::pin(async {
            Err(AcmeError::InvalidInput(
                "automatic HTTPS unavailable".into(),
            ))
        })
    }

    #[doc = "Perform an authenticated certificate operation."]
    fn operate<'a>(
        &'a self,
        tenant: &'a TenantId,
        id: &'a CertId,
        action: CertificateAction,
        directory: &'a Url,
    ) -> ApiFuture<'a, nozdormu_ctrl_store::CertificateLifecycle> {
        let _ = (tenant, id, action, directory);
        Box::pin(async {
            Err(AcmeError::InvalidInput(
                "certificate operations unavailable".into(),
            ))
        })
    }

    #[doc = "Reconcile committed site or policy changes."]
    fn wake(&self) {}

    #[doc = "Ensure a private or ACME binding."]
    fn issue(&self, order: CertificateOrder) -> ApiFuture<'_, IssuedCertRecord>;

    /// Validates and persists a custom PEM certificate bundle.
    fn upload_custom_certificate(
        &self,
        tenant_id: TenantId,
        cert_id: Option<CertId>,
        subjects: Vec<String>,
        chain_pem: String,
        key_pem: SecretText,
    ) -> ApiFuture<'_, IssuedCertRecord>;
}

impl<T: HttpTransport + Clone + 'static> AcmeOps for AcmeManager<T> {
    #[doc = "Compile authorized certificate bindings before committing a site."]
    fn plan_site<'a>(
        &'a self,
        site: &'a mut SiteConfig,
        mode: Option<SiteHttps>,
        directory: &'a Url,
    ) -> ApiFuture<'a, Vec<zilliax::hosted::Intent>> {
        Box::pin(Self::plan_site(self, site, mode, directory))
    }

    #[doc = "Perform an authenticated certificate operation."]
    fn operate<'a>(
        &'a self,
        tenant: &'a TenantId,
        id: &'a CertId,
        action: CertificateAction,
        directory: &'a Url,
    ) -> ApiFuture<'a, nozdormu_ctrl_store::CertificateLifecycle> {
        Box::pin(Self::operate(self, tenant, id, action, directory))
    }

    #[doc = "Reconcile committed site or policy changes."]
    fn wake(&self) {
        Self::wake(self);
    }

    fn issue(&self, order: CertificateOrder) -> ApiFuture<'_, IssuedCertRecord> {
        Box::pin(Self::issue(self, order))
    }
    fn upload_custom_certificate(
        &self,
        tenant_id: TenantId,
        cert_id: Option<CertId>,
        subjects: Vec<String>,
        chain_pem: String,
        key_pem: SecretText,
    ) -> ApiFuture<'_, IssuedCertRecord> {
        Box::pin(async move {
            Self::upload_custom_certificate(self, tenant_id, cert_id, subjects, chain_pem, key_pem)
                .await
        })
    }
}

/// Server TLS certificate chain and private key for [`CtrlApiServer`].
#[derive(Clone)]
pub struct ApiTlsIdentity {
    /// Server certificate chain in PEM format (leaf first).
    pub cert_chain_pem: String,
    /// Server private key in PEM format (redacted in `Debug`, zeroized on drop).
    pub key_pem: SecretText,
}

impl std::fmt::Debug for ApiTlsIdentity {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ApiTlsIdentity")
            .field("cert_chain_pem_len", &self.cert_chain_pem.len())
            .field("key_pem", &"[REDACTED]")
            .finish()
    }
}

impl ApiTlsIdentity {
    /// Creates an [`ApiTlsIdentity`] from PEM strings.
    #[must_use]
    pub fn from_pem(cert_chain_pem: impl Into<String>, key_pem: SecretText) -> Self {
        Self {
            cert_chain_pem: cert_chain_pem.into(),
            key_pem,
        }
    }

    fn parse_rustls_parts(
        &self,
    ) -> Result<(Vec<CertificateDer<'static>>, PrivateKeyDer<'static>), ApiError> {
        let certs = CertificateDer::pem_slice_iter(self.cert_chain_pem.as_bytes())
            .collect::<Result<Vec<CertificateDer<'static>>, _>>()
            .map_err(|e| ApiError::Tls(format!("invalid API TLS certificate PEM: {e}")))?;
        if certs.is_empty() {
            return Err(ApiError::Tls(
                "API TLS certificate chain PEM is empty".to_owned(),
            ));
        }
        let key = PrivateKeyDer::from_pem_slice(self.key_pem.as_bytes())
            .map_err(|e| ApiError::Tls(format!("invalid API TLS private key PEM: {e}")))?;
        Ok((certs, key))
    }
}

/// Configuration for [`CtrlApiServer`].
#[derive(Debug, Clone)]
pub struct CtrlApiConfig {
    /// Socket address to bind (`127.0.0.1:8080`, `0.0.0.0:8443`, etc.).
    pub listen_addr: SocketAddr,
    /// Optional server TLS identity (`None` serves plaintext HTTP over TCP).
    pub tls: Option<ApiTlsIdentity>,
    /// Optional default ACME directory URL used when `POST /api/v1/certs/issue` omits it.
    pub default_acme_directory_url: Option<Url>,
    /// Maximum allowed HTTP request body size in bytes (defaults to `4 MiB`).
    pub max_body_bytes: usize,
    /// Optional `rustls::crypto::CryptoProvider` override (defaults to `aws-lc-rs`).
    pub provider: Option<Arc<rustls::crypto::CryptoProvider>>,
}

impl CtrlApiConfig {
    /// Creates a plaintext HTTP API configuration listening on `listen_addr`.
    #[must_use]
    pub fn plaintext(listen_addr: SocketAddr) -> Self {
        Self {
            listen_addr,
            tls: None,
            default_acme_directory_url: None,
            max_body_bytes: 4 * 1024 * 1024,
            provider: None,
        }
    }

    /// Creates a TLS-enabled HTTPS API configuration listening on `listen_addr` with default
    /// post-quantum priority key exchange (`pqc_strict = false`).
    #[must_use]
    pub fn tls(listen_addr: SocketAddr, identity: ApiTlsIdentity) -> Self {
        Self {
            listen_addr,
            tls: Some(identity),
            default_acme_directory_url: None,
            max_body_bytes: 4 * 1024 * 1024,
            provider: None,
        }
    }

    /// Creates a TLS-enabled HTTPS API configuration listening on `listen_addr` using
    /// [`nozdormu_proto::tls::provider_for_pqc_strict`].
    #[must_use]
    pub fn tls_with_pqc(
        listen_addr: SocketAddr,
        identity: ApiTlsIdentity,
        pqc_strict: bool,
    ) -> Self {
        Self {
            listen_addr,
            tls: Some(identity),
            default_acme_directory_url: None,
            max_body_bytes: 4 * 1024 * 1024,
            provider: Some(provider_for_pqc_strict(pqc_strict)),
        }
    }

    /// Configures `provider` using [`nozdormu_proto::tls::provider_for_pqc_strict`].
    #[must_use]
    pub fn with_pqc_strict(mut self, pqc_strict: bool) -> Self {
        self.provider = Some(provider_for_pqc_strict(pqc_strict));
        self
    }
}

impl CtrlApiState {
    pub(crate) fn directory(&self) -> Result<Url, ApiError> {
        if let Some(url) = &self.default_acme_directory_url {
            return Ok(url.clone());
        }
        Url::parse("https://acme-v02.api.letsencrypt.org/directory")
            .map_err(|e| ApiError::BadRequest(e.to_string()))
    }
}

pub(crate) struct CtrlApiState {
    pub(crate) hub: WatchHub,
    pub(crate) acme: Arc<dyn AcmeOps>,
    pub(crate) default_acme_directory_url: Option<Url>,
    pub(crate) next_op_id: AtomicU64,
    pub(crate) obs: Arc<ObservationSessionRegistry>,
    pub(crate) inflight_requests: AtomicU64,
}

/// Running [`CtrlApiServer`] handle exposing the bound address and graceful shutdown.
#[derive(Debug)]
pub struct CtrlApiServerHandle {
    listen_addr: SocketAddr,
    is_tls: bool,
    shutdown_tx: watch::Sender<bool>,
    task: Option<JoinHandle<()>>,
}

impl CtrlApiServerHandle {
    /// Returns the bound local socket address of the API listener.
    #[must_use]
    pub const fn listen_addr(&self) -> SocketAddr {
        self.listen_addr
    }

    /// Returns `true` when the API listener is serving TLS.
    #[must_use]
    pub const fn is_tls(&self) -> bool {
        self.is_tls
    }

    /// Signals the API server accept loop to stop and awaits its completion.
    pub async fn shutdown(mut self) {
        let _ = self.shutdown_tx.send(true);
        if let Some(task) = self.task.take() {
            let _ = task.await;
        }
    }
}

impl Drop for CtrlApiServerHandle {
    fn drop(&mut self) {
        let _ = self.shutdown_tx.send(true);
    }
}

/// REST JSON control-plane API server backed by `axum`, `hyper`, and `tokio-rustls`.
#[derive(Clone)]
pub struct CtrlApiServer {
    state: Arc<CtrlApiState>,
    config: CtrlApiConfig,
}

impl std::fmt::Debug for CtrlApiServer {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CtrlApiServer")
            .field("config", &self.config)
            .finish_non_exhaustive()
    }
}

impl CtrlApiServer {
    /// Creates a new [`CtrlApiServer`] backed by `hub`, `acme`, and `config`.
    #[must_use]
    pub fn new<T: HttpTransport + Clone + 'static>(
        hub: WatchHub,
        acme: Arc<AcmeManager<T>>,
        config: CtrlApiConfig,
    ) -> Self {
        let acme_ops: Arc<dyn AcmeOps> = acme;
        Self::with_acme_ops(hub, acme_ops, config)
    }

    /// Creates a new [`CtrlApiServer`] using a custom [`AcmeOps`] implementation.
    #[must_use]
    pub fn with_acme_ops(hub: WatchHub, acme: Arc<dyn AcmeOps>, config: CtrlApiConfig) -> Self {
        let initial_op_id = now_unix_ms().saturating_mul(1000).max(1);
        let obs = Arc::clone(hub.obs());
        let state = Arc::new(CtrlApiState {
            hub,
            acme,
            default_acme_directory_url: config.default_acme_directory_url.clone(),
            next_op_id: AtomicU64::new(initial_op_id),
            obs,
            inflight_requests: AtomicU64::new(0),
        });
        Self { state, config }
    }

    /// Builds the `axum::Router` for this server.
    pub fn router(&self) -> Router {
        build_router(Arc::clone(&self.state))
            .layer(DefaultBodyLimit::max(self.config.max_body_bytes))
    }

    /// Binds `config.listen_addr` and starts serving HTTP or HTTPS requests.
    ///
    /// # Errors
    ///
    /// Returns [`ApiError`] if TLS setup or TCP binding fails.
    pub async fn serve(self) -> Result<CtrlApiServerHandle, ApiError> {
        let acceptor = match &self.config.tls {
            Some(identity) => {
                let provider = self
                    .config
                    .provider
                    .clone()
                    .unwrap_or_else(pqc_priority_provider);
                Some(build_tls_acceptor(identity, provider)?)
            }
            None => None,
        };
        let is_tls = acceptor.is_some();

        let listener = TcpListener::bind(self.config.listen_addr).await?;
        let listen_addr = listener.local_addr()?;
        let router = self.router();
        let (shutdown_tx, shutdown_rx) = watch::channel(false);

        let task = spawn_accept_loop(listener, acceptor, router, shutdown_rx);
        Ok(CtrlApiServerHandle {
            listen_addr,
            is_tls,
            shutdown_tx,
            task: Some(task),
        })
    }
}

fn build_tls_acceptor(
    identity: &ApiTlsIdentity,
    provider: Arc<rustls::crypto::CryptoProvider>,
) -> Result<TlsAcceptor, ApiError> {
    let (certs, key) = identity.parse_rustls_parts()?;
    let mut cfg = ServerConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .map_err(|e| ApiError::Tls(format!("TLS protocol version setup failed: {e}")))?
        .with_no_client_auth()
        .with_single_cert(certs, key)
        .map_err(|e| ApiError::Tls(format!("API server cert setup failed: {e}")))?;
    cfg.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
    Ok(TlsAcceptor::from(Arc::new(cfg)))
}

fn spawn_accept_loop(
    listener: TcpListener,
    acceptor: Option<TlsAcceptor>,
    router: Router,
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
                            let router = router.clone();
                            let acceptor = acceptor.clone();
                            tokio::spawn(async move {
                                match acceptor {
                                    Some(tls) => match tls.accept(stream).await {
                                        Ok(tls_stream) => {
                                            serve_io(TokioIo::new(tls_stream), router).await;
                                        }
                                        Err(err) => {
                                            debug!(error = %err, "API TLS handshake failed");
                                        }
                                    },
                                    None => {
                                        serve_io(TokioIo::new(stream), router).await;
                                    }
                                }
                            });
                        }
                        Err(err) => {
                            warn!(error = %err, "API TCP accept error");
                        }
                    }
                }
            }
        }
    })
}

async fn serve_io<I>(io: TokioIo<I>, router: Router)
where
    I: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send + 'static,
{
    let svc = service_fn(move |req: http::Request<Incoming>| {
        let mut router = router.clone();
        async move {
            let axum_req = req.map(Body::new);
            let _ = poll_fn(|cx| {
                <Router as tower_service::Service<http::Request<Body>>>::poll_ready(&mut router, cx)
            })
            .await;
            let resp = <Router as tower_service::Service<http::Request<Body>>>::call(
                &mut router,
                axum_req,
            )
            .await?;
            Ok::<_, Infallible>(resp)
        }
    });
    if let Err(err) = auto::Builder::new(TokioExecutor::new())
        .serve_connection(io, svc)
        .await
    {
        debug!(error = %err, "API HTTP connection closed");
    }
}
