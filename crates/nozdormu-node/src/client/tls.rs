use crate::Error;
use http::Uri;
use nozdormu_proto::tls::cluster_mtls_provider;
use rustls::pki_types::pem::PemObject as _;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, ServerName};
use rustls::{ClientConfig, RootCertStore};
use std::net::IpAddr;
use std::sync::Arc;
use tokio::net::TcpStream;
use tokio_rustls::TlsConnector;
use zilliax::Credentials;

#[doc = "Connection target for a control-plane listener."]
#[derive(Debug, Clone)]
pub struct ParsedEndpoint {
    #[doc = "Whether to negotiate TLS."]
    pub is_tls: bool,
    pub(super) host: String,
    pub(super) port: u16,
    pub(super) host_header: String,
}

impl ParsedEndpoint {
    #[doc = "Parse an authority or URL using the listener default scheme."]
    #[doc = "# Errors"]
    #[doc = "Fails on invalid URLs and unsupported schemes."]
    pub fn parse(raw: &str, default_tls: bool) -> Result<Self, Error> {
        let normalized = if raw.contains("://") {
            raw.to_owned()
        } else if default_tls {
            format!("https://{raw}")
        } else {
            format!("http://{raw}")
        };
        let uri: Uri = normalized
            .parse()
            .map_err(|e| Error::Config(format!("invalid endpoint URL `{raw}`: {e}")))?;
        let is_tls = match uri.scheme_str() {
            Some("https") => true,
            Some("http") => false,
            Some(other) => {
                return Err(Error::Config(format!(
                    "unsupported endpoint scheme `{other}` in `{raw}`"
                )));
            }
            None => default_tls,
        };
        let authority = uri
            .authority()
            .ok_or_else(|| Error::Config(format!("endpoint `{raw}` missing host")))?;
        let raw_host = authority.host();
        let host = raw_host
            .strip_prefix('[')
            .and_then(|s| s.strip_suffix(']'))
            .unwrap_or(raw_host)
            .to_owned();
        if host.is_empty() {
            return Err(Error::Config(format!("endpoint `{raw}` has empty host")));
        }
        let port = authority
            .port_u16()
            .unwrap_or(if is_tls { 443 } else { 80 });
        let host_header = authority.as_str().to_owned();
        Ok(Self {
            is_tls,
            host,
            port,
            host_header,
        })
    }

    #[doc = "Authority with an explicit TCP port."]
    #[must_use]
    pub fn socket_target(&self) -> String {
        if self.host.contains(':') {
            format!("[{}]:{}", self.host, self.port)
        } else {
            format!("{}:{}", self.host, self.port)
        }
    }

    #[doc = "Expected TLS server identity."]
    #[doc = "# Errors"]
    #[doc = "Fails if the host cannot identify a TLS server."]
    pub fn server_name(&self) -> Result<ServerName<'static>, Error> {
        if let Ok(ip) = self.host.parse::<IpAddr>() {
            return Ok(ServerName::IpAddress(ip.into()));
        }
        ServerName::try_from(self.host.clone())
            .map_err(|e| Error::Tls(format!("invalid TLS server name `{}`: {e}", self.host)))
    }
}

impl ParsedEndpoint {
    #[doc = "Require HTTPS for a WatchHub or enrollment endpoint."]
    #[doc = "# Errors"]
    #[doc = "Rejects malformed or plaintext endpoints."]
    pub fn secure(raw: &str) -> Result<Self, Error> {
        let endpoint = Self::parse(raw, true)?;
        if !endpoint.is_tls {
            return Err(Error::Config(
                "WatchHub and enrollment require HTTPS".into(),
            ));
        }
        Ok(endpoint)
    }
    pub(super) async fn connect(
        &self,
        config: Arc<ClientConfig>,
    ) -> Result<tokio_rustls::client::TlsStream<TcpStream>, Error> {
        let tcp = TcpStream::connect(self.socket_target()).await?;
        TlsConnector::from(config)
            .connect(self.server_name()?, tcp)
            .await
            .map_err(|e| Error::Tls(e.to_string()))
    }
}

#[doc = "Use the cluster TLS policy and configured trust for HTTPS."]
#[doc = "# Errors"]
#[doc = "Rejects invalid CA bundles and unusable TLS providers."]
pub fn build_server_auth_client_config(
    custom_ca_pem: Option<&str>,
) -> Result<Arc<ClientConfig>, Error> {
    let mut roots = RootCertStore::empty();
    if let Some(pem) = custom_ca_pem {
        add_pem_roots(&mut roots, pem)?;
    } else {
        roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
    }

    let mut cfg = ClientConfig::builder_with_provider(cluster_mtls_provider())
        .with_protocol_versions(&[&rustls::version::TLS13])
        .map_err(|e| Error::Tls(format!("TLS protocol version setup failed: {e}")))?
        .with_root_certificates(roots)
        .with_no_client_auth();
    cfg.alpn_protocols = vec![b"http/1.1".to_vec()];
    Ok(Arc::new(cfg))
}

pub(super) fn mtls(
    credentials: &Credentials,
    extra: Option<&str>,
) -> Result<Arc<ClientConfig>, Error> {
    let mut roots = RootCertStore::empty();
    add_pem_roots(&mut roots, &credentials.roots)?;
    if let Some(extra) = extra {
        add_pem_roots(&mut roots, extra)?;
    }
    let certs = credentials.bundle.chain.der()?;
    let key = PrivateKeyDer::from_pem_slice(credentials.bundle.key_pem().as_bytes())
        .map_err(|e| Error::Tls(format!("invalid node key: {e}")))?;
    let mut cfg = ClientConfig::builder_with_provider(cluster_mtls_provider())
        .with_protocol_versions(&[&rustls::version::TLS13])
        .map_err(|e| Error::Tls(format!("TLS protocol version setup failed: {e}")))?
        .with_root_certificates(roots)
        .with_client_auth_cert(certs, key)
        .map_err(|e| Error::Tls(format!("mTLS client credential setup failed: {e}")))?;
    cfg.alpn_protocols = vec![b"h2".to_vec()];
    Ok(Arc::new(cfg))
}

fn add_pem_roots(roots: &mut RootCertStore, pem: &str) -> Result<(), Error> {
    let certs = CertificateDer::pem_slice_iter(pem.as_bytes())
        .collect::<Result<Vec<CertificateDer<'static>>, _>>()
        .map_err(|e| Error::Tls(format!("invalid CA certificate PEM: {e}")))?;
    if certs.is_empty() {
        return Err(Error::Tls("CA certificate PEM is empty".to_owned()));
    }
    for cert in certs {
        roots
            .add(cert)
            .map_err(|e| Error::Tls(format!("failed to add CA root certificate: {e}")))?;
    }
    Ok(())
}
#[cfg(test)]
mod tests {
    use rustls::ServerConfig;
    use rustls::crypto::aws_lc_rs as rustls_aws_lc_rs;
    use rustls::server::WebPkiClientVerifier;
    use std::error::Error;
    use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
    use tokio::net::TcpListener;
    use tokio_rustls::TlsAcceptor;

    use super::*;
    use time::OffsetDateTime;
    use zilliax::{Algorithm, Authority, Enrollment, Identity, Profile};
    #[tokio::test]
    async fn mtls_and_server_auth_configs_enforce_pqc_and_load_ml_dsa_certs()
    -> Result<(), Box<dyn Error + Send + Sync>> {
        let now = OffsetDateTime::now_utc();
        let ca = Authority::generate("Test Cluster", Algorithm::MlDsa87, now)?;
        let ca_pem = ca.root_pem();
        let mut server = Identity::server(["localhost", "127.0.0.1"])?;
        server.algorithm = Algorithm::MlDsa65;
        let hub = ca.issuer.issue(&server, now)?;
        let hub_certs = hub.chain.der()?;
        let hub_key = PrivateKeyDer::from_pem_slice(hub.key_pem().as_bytes())?;
        let dir = tempfile::tempdir()?;
        let client = |algorithm| -> Result<Arc<ClientConfig>, Box<dyn Error + Send + Sync>> {
            let mut id = Identity::new(Profile::Client).with_uri("urn:nozdormu:node:edge-1")?;
            id.algorithm = algorithm;
            let request = Enrollment::prepare(dir.path(), &id)?;
            let credentials = request.stage(ca.issuer.sign(&id, request.csr(), now)?, ca_pem)?;
            request.activate()?;
            Ok(mtls(&credentials, None)?)
        };
        let client_cfg_65 = client(Algorithm::MlDsa65)?;
        let client_cfg_87 = client(Algorithm::MlDsa87)?;
        let _enroll_cfg = build_server_auth_client_config(Some(ca_pem))?;

        let mut roots = RootCertStore::empty();
        add_pem_roots(&mut roots, ca_pem)?;
        let verifier =
            WebPkiClientVerifier::builder_with_provider(Arc::new(roots), cluster_mtls_provider())
                .build()?;

        let mut server_cfg = ServerConfig::builder_with_provider(cluster_mtls_provider())
            .with_protocol_versions(&[&rustls::version::TLS13])?
            .with_client_cert_verifier(verifier)
            .with_single_cert(hub_certs.clone(), hub_key.clone_key())?;
        server_cfg.alpn_protocols = vec![b"h2".to_vec()];

        let listener = TcpListener::bind("127.0.0.1:0").await?;
        let addr = listener.local_addr()?;
        let acceptor = TlsAcceptor::from(Arc::new(server_cfg));

        let srv = tokio::spawn(async move {
            let (tcp, _) = listener.accept().await?;
            let mut tls = acceptor.accept(tcp).await?;
            let mut buf = [0u8; 4];
            tls.read_exact(&mut buf).await?;
            tls.write_all(b"pong").await?;
            Ok::<_, Box<dyn Error + Send + Sync>>(buf)
        });

        let connector = TlsConnector::from(client_cfg_65);
        let tcp = TcpStream::connect(addr).await?;
        let mut tls = connector
            .connect(
                ServerName::IpAddress(IpAddr::from([127, 0, 0, 1]).into()),
                tcp,
            )
            .await?;
        tls.write_all(b"ping").await?;
        let mut reply = [0u8; 4];
        tls.read_exact(&mut reply).await?;
        assert_eq!(&reply, b"pong");
        let got = srv.await.map_err(|e| format!("join error: {e}"))??;
        assert_eq!(&got, b"ping");

        let mut classical_provider = rustls_aws_lc_rs::default_provider();
        classical_provider.kx_groups = vec![
            rustls_aws_lc_rs::kx_group::X25519,
            rustls_aws_lc_rs::kx_group::SECP256R1,
        ];
        let classical_provider = Arc::new(classical_provider);

        let mut roots2 = RootCertStore::empty();
        add_pem_roots(&mut roots2, ca_pem)?;
        let verifier2 = WebPkiClientVerifier::builder_with_provider(
            Arc::new(roots2),
            Arc::clone(&classical_provider),
        )
        .build()?;
        let mut classical_srv_cfg = ServerConfig::builder_with_provider(classical_provider)
            .with_protocol_versions(&[&rustls::version::TLS13])?
            .with_client_cert_verifier(verifier2)
            .with_single_cert(hub_certs, hub_key)?;
        classical_srv_cfg.alpn_protocols = vec![b"h2".to_vec()];

        let listener2 = TcpListener::bind("127.0.0.1:0").await?;
        let addr2 = listener2.local_addr()?;
        let acceptor2 = TlsAcceptor::from(Arc::new(classical_srv_cfg));
        let srv2 = tokio::spawn(async move {
            let (tcp, _) = listener2.accept().await?;
            let _ = acceptor2.accept(tcp).await;
            Ok::<_, std::io::Error>(())
        });

        let connector2 = TlsConnector::from(client_cfg_87);
        let tcp2 = TcpStream::connect(addr2).await?;
        let res = connector2
            .connect(
                ServerName::IpAddress(IpAddr::from([127, 0, 0, 1]).into()),
                tcp2,
            )
            .await;
        assert!(res.is_err(), "classical-only Hub server must be rejected");
        let _ = srv2.await;

        Ok(())
    }
}
