use std::convert::Infallible;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use bytes::Bytes;
use http::{Method, Request, Response, StatusCode, header::CONTENT_TYPE};
use http_body_util::{BodyExt as _, Full, Limited};
use hyper::body::Incoming;
use hyper::server::conn::{http1, http2};
use hyper::service::service_fn;
use hyper_util::rt::{TokioExecutor, TokioIo};
use nozdormu_gateway_k8s::WatchAuthority;
use nozdormu_proto::{EnrollRequest, NodeCsr, NodeId, tls::cluster_mtls_provider};
use rustls::{RootCertStore, ServerConfig, server::WebPkiClientVerifier, sign::SingleCertAndKey};
use time::OffsetDateTime;
use tokio::net::TcpStream;
use tokio::sync::{Mutex, watch};
use tokio::time::{sleep, timeout};
use tokio_rustls::LazyConfigAcceptor;
use tracing::{info, warn};
use zilliax::{CertificateInfo, Chain, Error};

use crate::K8sCtrlError;
use crate::stream::{self, Body, Distribution, empty};

#[doc = "Externally managed Kubernetes WatchHub identity paths."]
pub struct PemFiles {
    #[doc = "Deployment CA verifying Edge client certificates."]
    pub ca_cert: PathBuf,
    #[doc = "Server certificate chain."]
    pub server_cert: PathBuf,
    #[doc = "Server private key."]
    pub server_key: PathBuf,
}

#[doc = "Reloadable server identity for the Kubernetes WatchHub."]
pub enum Source {
    #[doc = "Watch an externally managed CA, certificate and key."]
    Files(PemFiles),
    #[doc = "Issue short-lived leaves under the dedicated deployment issuer."]
    Managed(Arc<WatchAuthority>),
}

pub(super) struct Serving {
    watch: Arc<ServerConfig>,
    enrollment: Option<Arc<ServerConfig>>,
    renew_at: i64,
    info: CertificateInfo,
    trust_digest: String,
}

impl Serving {
    pub(super) fn new(
        roots: &str,
        cert: &str,
        key: &str,
        managed: bool,
    ) -> Result<Self, K8sCtrlError> {
        let provider = cluster_mtls_provider();
        let mut trust = RootCertStore::empty();
        for root in Chain::from_pem(roots)?.der()? {
            trust.add(root).map_err(Error::from)?;
        }
        let verifier =
            WebPkiClientVerifier::builder_with_provider(Arc::new(trust), Arc::clone(&provider))
                .build()
                .map_err(|error| K8sCtrlError::Tls(error.to_string()))?;
        let chain = Chain::from_pem(cert)?;
        let now = OffsetDateTime::now_utc();
        chain.server_names(now)?;
        let info = chain.info()?;
        let identity = Arc::new(SingleCertAndKey::from(chain.certified_key(key, &provider)?));
        let builder = ServerConfig::builder_with_provider(provider)
            .with_protocol_versions(&[&rustls::version::TLS13])
            .map_err(Error::from)?;
        let enrollment = managed.then(|| {
            let mut server = builder
                .clone()
                .with_no_client_auth()
                .with_cert_resolver(identity.clone());
            server.alpn_protocols = vec![b"http/1.1".to_vec()];
            Arc::new(server)
        });
        let mut server = builder
            .with_client_cert_verifier(verifier)
            .with_cert_resolver(identity);
        server.alpn_protocols = vec![b"h2".to_vec()];
        let renew_at = info.renewal_deadline(now.unix_timestamp())?;
        Ok(Self {
            watch: Arc::new(server),
            enrollment,
            renew_at,
            info,
            trust_digest: zilliax::fingerprint(format!("{roots}{cert}").as_bytes()),
        })
    }
}

impl Source {
    pub(super) async fn load(&self) -> Result<Serving, K8sCtrlError> {
        match self {
            Self::Files(paths) => Serving::new(
                &std::fs::read_to_string(&paths.ca_cert)?,
                &std::fs::read_to_string(&paths.server_cert)?,
                &std::fs::read_to_string(&paths.server_key)?,
                false,
            ),
            Self::Managed(authority) => {
                let bundle = authority.server().await?;
                Serving::new(
                    authority.roots(),
                    bundle.chain.pem(),
                    bundle.key_pem(),
                    true,
                )
            }
        }
    }

    pub(super) async fn refresh(
        self,
        current: watch::Sender<Arc<Serving>>,
        mut stop: watch::Receiver<bool>,
    ) {
        let mut retry = Duration::from_secs(1);
        loop {
            let seconds = match &self {
                Self::Files(_) => 5,
                Self::Managed(_) => {
                    let next =
                        current.borrow().renew_at - OffsetDateTime::now_utc().unix_timestamp();
                    u64::try_from(next).unwrap_or_default()
                }
            };
            let renew = async {
                sleep(Duration::from_secs(seconds)).await;
                self.load().await
            };
            let result = tokio::select! {
                _ = stop.changed() => return,
                result = renew => result,
            };
            match result {
                Ok(next) => {
                    if next.trust_digest != current.borrow().trust_digest {
                        info!(fingerprint = %next.info.fingerprint, not_after = next.info.not_after, "Kubernetes WatchHub identity reloaded");
                        current.send_replace(Arc::new(next));
                    }
                    retry = Duration::from_secs(1);
                }
                Err(error) => {
                    warn!(%error, "Kubernetes WatchHub identity reload deferred");
                    tokio::select! {
                        _ = stop.changed() => return,
                        () = sleep(retry) => {}
                    }
                    retry = (retry * 2).min(Duration::from_secs(60));
                }
            }
        }
    }
}

#[derive(Clone)]
pub(super) struct Peer {
    pub node: NodeId,
    leaf: String,
    authority: Option<Arc<WatchAuthority>>,
}

impl Peer {
    pub(super) async fn authorize(&self, confirm: bool) -> zilliax::Result<()> {
        if let Some(authority) = &self.authority {
            authority.authorize(&self.node, &self.leaf, confirm).await?;
        }
        Ok(())
    }
}

async fn exchange(
    authority: &WatchAuthority,
    peer: Option<&Peer>,
    request: Request<Incoming>,
) -> Response<Body> {
    let path = if peer.is_some() {
        NodeCsr::ROTATE_PATH
    } else {
        EnrollRequest::PATH
    };
    if request.uri().path() != path {
        return empty(StatusCode::NOT_FOUND);
    }
    let payload = match *request.method() {
        Method::GET => serde_json::to_vec(&authority.algorithm()),
        Method::POST => {
            let Ok(body) = Limited::new(request.into_body(), 128 * 1024)
                .collect()
                .await
            else {
                return empty(StatusCode::PAYLOAD_TOO_LARGE);
            };
            let bytes = body.to_bytes();
            let result = if let Some(peer) = peer {
                let Ok(csr) = serde_json::from_slice(&bytes) else {
                    return empty(StatusCode::BAD_REQUEST);
                };
                authority.rotate(&peer.node, &peer.leaf, csr).await
            } else {
                let Ok(enroll) = serde_json::from_slice(&bytes) else {
                    return empty(StatusCode::BAD_REQUEST);
                };
                authority.enroll(enroll).await
            };
            match result {
                Ok(receipt) => serde_json::to_vec(&receipt),
                Err(Error::Policy(_) | Error::Missing(_)) => return empty(StatusCode::FORBIDDEN),
                Err(Error::Conflict) => return empty(StatusCode::CONFLICT),
                Err(Error::Invalid(_) | Error::Pem(_) | Error::Crypto(_)) => {
                    return empty(StatusCode::BAD_REQUEST);
                }
                Err(error) => {
                    warn!(%error, "Kubernetes WatchHub enrollment unavailable");
                    return empty(StatusCode::SERVICE_UNAVAILABLE);
                }
            }
        }
        _ => return empty(StatusCode::METHOD_NOT_ALLOWED),
    };
    let Ok(bytes) = payload else {
        return empty(StatusCode::INTERNAL_SERVER_ERROR);
    };
    let mut response = Response::new(Full::new(Bytes::from(bytes)).boxed_unsync());
    response.headers_mut().insert(
        CONTENT_TYPE,
        http::HeaderValue::from_static("application/json"),
    );
    response
}

pub(super) async fn serve(
    tcp: TcpStream,
    serving: Arc<Serving>,
    authority: Option<Arc<WatchAuthority>>,
    state: Arc<Mutex<Distribution>>,
) -> Result<(), K8sCtrlError> {
    tcp.set_nodelay(true)?;
    let handshake = async {
        let start = LazyConfigAcceptor::new(rustls::server::Acceptor::default(), tcp).await?;
        let enroll = start
            .client_hello()
            .alpn()
            .is_some_and(|alpn| alpn.eq([b"http/1.1".as_slice()]));
        let config = if enroll {
            serving
                .enrollment
                .as_ref()
                .ok_or_else(|| K8sCtrlError::Tls("enrollment disabled".into()))?
        } else {
            &serving.watch
        };
        let tls = start.into_stream(Arc::clone(config)).await?;
        Ok::<_, K8sCtrlError>((tls, enroll))
    };
    let (tls, enroll) = timeout(Duration::from_secs(10), handshake)
        .await
        .map_err(|_| K8sCtrlError::Tls("WatchHub handshake timed out".into()))??;
    if enroll {
        let Some(authority) = authority else {
            return Ok(());
        };
        let service = service_fn(move |req| {
            let authority = Arc::clone(&authority);
            async move { Ok::<_, Infallible>(exchange(&authority, None, req).await) }
        });
        let connection = http1::Builder::new()
            .keep_alive(false)
            .serve_connection(TokioIo::new(tls), service);
        if let Ok(result) = timeout(Duration::from_secs(15), connection).await {
            result?;
        }
        return Ok(());
    }
    let session = &tls.get_ref().1;
    let leaf = session
        .peer_certificates()
        .and_then(|chain| chain.first())
        .ok_or_else(|| K8sCtrlError::Tls("missing Edge certificate".into()))?;
    let info = CertificateInfo::from_der(leaf)?;
    let peer = Peer {
        node: nozdormu_node::CredentialKind::Agent.authenticated_node(leaf)?,
        leaf: info.fingerprint,
        authority,
    };
    let remaining = info
        .not_after
        .saturating_sub(OffsetDateTime::now_utc().unix_timestamp());
    let session_peer = peer.clone();
    let service = service_fn(move |req: Request<Incoming>| {
        let state = Arc::clone(&state);
        let peer = session_peer.clone();
        async move {
            let response = if let Some(authority) = &peer.authority
                && req.uri().path() == NodeCsr::ROTATE_PATH
            {
                exchange(authority, Some(&peer), req).await
            } else {
                stream::watch(req, peer, state)
            };
            Ok::<_, Infallible>(response)
        }
    });
    let connection = http2::Builder::new(TokioExecutor::new())
        .max_concurrent_streams(1)
        .serve_connection(TokioIo::new(tls), service);
    let membership = async {
        loop {
            sleep(Duration::from_secs(10)).await;
            peer.authorize(false).await?;
        }
    };
    tokio::select! {
        result = connection => result.map_err(K8sCtrlError::from),
        () = sleep(Duration::from_secs(u64::try_from(remaining).unwrap_or_default())) => Ok(()),
        result = membership, if peer.authority.is_some() => result,
    }
}
