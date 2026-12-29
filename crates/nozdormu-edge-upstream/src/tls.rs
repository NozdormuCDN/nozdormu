use std::net::SocketAddr;
use std::sync::{
    Arc, OnceLock,
    atomic::{AtomicBool, Ordering},
};

use nozdormu_proto::{CertId, CertificateReceiptV1, EdgeOriginMtls, Revision, UpstreamPoolId};
use rustls::client::{ResolvesClientCert, Resumption};
use rustls::pki_types::ServerName;
use rustls::sign::{CertifiedKey, SingleCertAndKey};
use rustls::{ClientConfig, RootCertStore, SignatureScheme};
use time::OffsetDateTime;
use tokio::net::TcpStream;
use tokio_rustls::{TlsConnector, client::TlsStream};
use zilliax::{Chain, Trust};

use crate::{UpstreamError, pool::EndpointState};

#[doc = "The first response received over a connection presenting the managed identity."]
#[derive(Debug)]
pub struct OriginDeployment {
    id: CertId,
    deployment: u64,
    operation: String,
    fingerprint: String,
    observed: OnceLock<(SocketAddr, &'static str)>,
    receipt: OnceLock<Arc<CertificateReceiptV1>>,
}

impl OriginDeployment {
    pub(crate) fn confirm(&self, peer: SocketAddr, protocol: &'static str) {
        self.observed.get_or_init(|| (peer, protocol));
    }

    #[doc = "Read the first confirmed receipt, retaining its original revision across reconnects."]
    #[must_use]
    pub fn receipt(&self, revision: Revision) -> Option<Arc<CertificateReceiptV1>> {
        let &(listener, protocol) = self.observed.get()?;
        Some(Arc::clone(self.receipt.get_or_init(|| {
            Arc::new(CertificateReceiptV1 {
                id: self.id.clone(),
                revision,
                operation: self.operation.clone(),
                deployment: self.deployment,
                fingerprint: self.fingerprint.clone(),
                listener,
                protocol: protocol.into(),
            })
        })))
    }
}

#[derive(Debug)]
pub(crate) struct ClientRequest {
    resolver: Arc<dyn ResolvesClientCert>,
    selected: AtomicBool,
}

impl ResolvesClientCert for ClientRequest {
    fn resolve(&self, hints: &[&[u8]], schemes: &[SignatureScheme]) -> Option<Arc<CertifiedKey>> {
        let key = self.resolver.resolve(hints, schemes)?;
        key.key.choose_scheme(schemes)?;
        self.selected.store(true, Ordering::Release);
        Some(key)
    }

    fn has_certs(&self) -> bool {
        self.resolver.has_certs()
    }
}

impl ClientRequest {
    pub(crate) fn verify(&self) -> Result<(), UpstreamError> {
        if self.selected.load(Ordering::Acquire) {
            Ok(())
        } else {
            Err(UpstreamError::TlsConfig(
                "origin did not request a compatible client certificate".into(),
            ))
        }
    }
}

#[derive(Clone)]
pub(crate) struct OriginTls {
    pub(crate) config: Arc<ClientConfig>,
    pub(crate) deployment: Option<Arc<OriginDeployment>>,
    client_expiry: Option<i64>,
}

impl OriginTls {
    pub(crate) fn new(
        id: &UpstreamPoolId,
        mtls: Option<&EdgeOriginMtls>,
        pqc_strict: bool,
    ) -> Result<Self, UpstreamError> {
        let (ca, client) = match mtls {
            Some(EdgeOriginMtls::ServerAuth(pem)) => (Some(pem), None),
            Some(EdgeOriginMtls::Mutual {
                client_cert_pem,
                client_key_pem,
                ca_pem,
            }) => (ca_pem.as_ref(), Some((client_cert_pem, client_key_pem))),
            Some(EdgeOriginMtls::Managed {
                certificate,
                ca_pem,
            }) => (
                ca_pem.as_ref(),
                Some((&certificate.chain_pem, &certificate.key_pem)),
            ),
            None => (None, None),
        };
        let roots = match ca {
            Some(pem) => Trust::rustls_roots(pem)?,
            None => RootCertStore {
                roots: webpki_roots::TLS_SERVER_ROOTS.to_vec(),
            },
        };
        let provider = nozdormu_proto::tls::provider_for_pqc_strict(pqc_strict);
        let builder = ClientConfig::builder_with_provider(Arc::clone(&provider));
        let builder = if pqc_strict {
            builder.with_protocol_versions(&[&rustls::version::TLS13])
        } else {
            builder.with_safe_default_protocol_versions()
        }
        .map_err(|err| UpstreamError::TlsConfig(err.to_string()))?
        .with_root_certificates(roots);
        let mut deployment = None;
        let (mut config, client_expiry) = if let Some((chain, key)) = client {
            let chain = Chain::from_pem(chain)?;
            let info = chain.client_info(OffsetDateTime::now_utc())?;
            let key = chain.certified_key(key.expose_secret(), &provider)?;
            if let Some(EdgeOriginMtls::Managed { certificate, .. }) = mtls {
                let invalid = || {
                    UpstreamError::TlsConfig(
                        "managed origin identity does not match its pool".into(),
                    )
                };
                let delivery = certificate.delivery.as_ref().ok_or_else(invalid)?;
                let principal = zilliax::principal_uri(
                    key.end_entity_cert().map_err(|_| invalid())?,
                    zilliax::Profile::Client,
                )?;
                if certificate.id != CertId::origin(&certificate.tenant_id, id)
                    || principal != CertId::origin_uri(&certificate.tenant_id, id)
                    || info.not_after != certificate.not_after_unix
                {
                    return Err(invalid());
                }
                deployment = Some(Arc::new(OriginDeployment {
                    id: certificate.id.clone(),
                    deployment: delivery.deployment,
                    operation: delivery.operation.clone(),
                    fingerprint: info.fingerprint,
                    observed: OnceLock::new(),
                    receipt: OnceLock::new(),
                }));
            }
            (
                builder.with_client_cert_resolver(Arc::new(SingleCertAndKey::from(key))),
                Some(info.not_after),
            )
        } else {
            (builder.with_no_client_auth(), None)
        };
        config.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
        Ok(Self {
            config: Arc::new(config),
            deployment,
            client_expiry,
        })
    }

    pub(crate) fn handshake_config(&self) -> (Arc<ClientConfig>, Option<Arc<ClientRequest>>) {
        if self.deployment.is_none() {
            return (Arc::clone(&self.config), None);
        }
        let mut config = (*self.config).clone();
        let request = Arc::new(ClientRequest {
            resolver: config.client_auth_cert_resolver,
            selected: AtomicBool::new(false),
        });
        config.client_auth_cert_resolver = request.clone();
        config.resumption = Resumption::disabled();
        (Arc::new(config), Some(request))
    }

    pub(crate) async fn connect(
        &self,
        name: ServerName<'static>,
        tcp: TcpStream,
    ) -> Result<TlsStream<TcpStream>, UpstreamError> {
        let (config, request) = self.handshake_config();
        let stream = TlsConnector::from(config).connect(name, tcp).await?;
        if let Some(request) = request {
            request.verify()?;
        }
        Ok(stream)
    }

    pub(crate) fn pending_peer(&self, tcp: &TcpStream) -> Option<SocketAddr> {
        let deployment = self.deployment.as_ref()?;
        if deployment.observed.get().is_some() {
            return None;
        }
        tcp.peer_addr().ok()
    }

    pub(crate) fn confirm(&self, peer: Option<SocketAddr>, protocol: &'static str) {
        if let (Some(deployment), Some(peer)) = (&self.deployment, peer) {
            deployment.confirm(peer, protocol);
        }
    }

    pub(crate) fn validate_endpoints(
        &self,
        endpoints: &[Arc<EndpointState>],
    ) -> Result<(), UpstreamError> {
        if self.client_expiry.is_some() && endpoints.iter().any(|endpoint| !endpoint.tls) {
            return Err(UpstreamError::TlsConfig(
                "client authentication requires TLS on every origin endpoint".into(),
            ));
        }
        Ok(())
    }

    pub(crate) fn expired(&self) -> bool {
        self.client_expiry
            .is_some_and(|expiry| OffsetDateTime::now_utc().unix_timestamp() >= expiry)
    }
}
