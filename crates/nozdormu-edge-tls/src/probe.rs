use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use nozdormu_proto::tls::pqc_priority_provider;
use quinn::crypto::rustls::{HandshakeData, QuicClientConfig};
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::crypto::{WebPkiSupportedAlgorithms, verify_tls12_signature, verify_tls13_signature};
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::server::ParsedCertificate;
use rustls::sign::CertifiedKey;
use rustls::{ClientConfig, DigitallySignedStruct, Error, SignatureScheme};
use tokio::net::TcpStream;
use tokio_rustls::TlsConnector;
use zilliax::{CertificateInfo, Chain, fingerprint};

use crate::TlsError;

#[doc = "TLS endpoints owned by the current serving worker."]
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ServingListeners {
    #[doc = "Terminating TCP listeners, in redirect preference order."]
    pub https: Vec<SocketAddr>,
    #[doc = "QUIC listeners."]
    pub h3: Vec<SocketAddr>,
}

#[doc = "One endpoint observed after successful probes of all enabled protocols."]
#[derive(Clone, Debug)]
pub struct VerifiedEndpoint {
    #[doc = "Address reached by the client."]
    pub listener: SocketAddr,
    #[doc = "Negotiated application protocol."]
    pub protocol: &'static str,
}

#[doc = "A leaf pinned by an authenticated certificate projection."]
#[derive(Debug)]
pub struct ServingProbe {
    info: CertificateInfo,
    scheme: SignatureScheme,
    algorithms: WebPkiSupportedAlgorithms,
}

impl ServerCertVerifier for ServingProbe {
    fn verify_server_cert(
        &self,
        leaf: &CertificateDer<'_>,
        _: &[CertificateDer<'_>],
        name: &ServerName<'_>,
        _: &[u8],
        now: UnixTime,
    ) -> Result<ServerCertVerified, Error> {
        let now = i64::try_from(now.as_secs()).unwrap_or(i64::MAX);
        if fingerprint(leaf) != self.info.fingerprint
            || !(self.info.not_before..self.info.not_after).contains(&now)
        {
            return Err(Error::General("listener leaf differs from the authorized generation or is outside its validity interval".into()));
        }
        rustls::client::verify_server_name(&ParsedCertificate::try_from(leaf)?, name)?;
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        msg: &[u8],
        cert: &CertificateDer<'_>,
        signature: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, Error> {
        verify_tls12_signature(msg, cert, signature, &self.algorithms)
    }

    fn verify_tls13_signature(
        &self,
        msg: &[u8],
        cert: &CertificateDer<'_>,
        signature: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, Error> {
        verify_tls13_signature(msg, cert, signature, &self.algorithms)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        vec![self.scheme]
    }
}

impl ServingProbe {
    #[doc = "Construct a client pin for the exact projected certificate and signing scheme."]
    #[doc = "# Errors"]
    #[doc = "Rejects malformed certificates or keys unsupported by the Edge provider."]
    pub fn new(key: &CertifiedKey, chain_pem: &str) -> Result<Arc<Self>, TlsError> {
        let algorithms = pqc_priority_provider().signature_verification_algorithms;
        let signer = key
            .key
            .choose_scheme(&algorithms.supported_schemes())
            .ok_or_else(|| TlsError::Probe("unsupported signature scheme".into()))?;
        let info = Chain::from_pem(chain_pem)?.info()?;
        if key
            .cert
            .first()
            .is_none_or(|leaf| fingerprint(leaf) != info.fingerprint)
        {
            return Err(TlsError::Probe("mismatched certificate projection".into()));
        }
        Ok(Arc::new(Self {
            info,
            scheme: signer.scheme(),
            algorithms,
        }))
    }

    #[doc = "Expected certificate generation."]
    #[must_use]
    pub fn info(&self) -> &CertificateInfo {
        &self.info
    }

    #[doc = "Open fresh TLS and QUIC sessions to every serving listener for each binding."]
    #[doc = "# Errors"]
    #[doc = "Returns a failed handshake, timeout, or unexpected ALPN."]
    pub async fn verify(
        self: &Arc<Self>,
        listeners: &ServingListeners,
        subjects: &[String],
    ) -> Result<VerifiedEndpoint, TlsError> {
        let mut config = ClientConfig::builder_with_provider(pqc_priority_provider())
            .with_protocol_versions(&[&rustls::version::TLS13])?
            .dangerous()
            .with_custom_certificate_verifier(self.clone())
            .with_no_client_auth();
        config.resumption = rustls::client::Resumption::disabled();
        let mut first = None;
        for subject in subjects {
            let host = subject.replacen("*.", "zilliax-probe.", 1);
            let endpoints = listeners
                .https
                .iter()
                .flat_map(|addr| [(*addr, "h2"), (*addr, "http/1.1")])
                .chain(listeners.h3.iter().map(|addr| (*addr, "h3")));
            let mut observed = false;
            for (mut listener, protocol) in endpoints {
                if let Ok(ip) = host.parse::<IpAddr>() {
                    if listener.is_ipv4() != ip.is_ipv4()
                        || (!listener.ip().is_unspecified() && listener.ip() != ip)
                    {
                        continue;
                    }
                    if listener.ip().is_unspecified() {
                        std::net::UdpSocket::bind((ip, 0))?;
                        listener.set_ip(ip);
                    }
                } else if listener.ip().is_unspecified() {
                    listener.set_ip(if listener.is_ipv4() {
                        Ipv4Addr::LOCALHOST.into()
                    } else {
                        Ipv6Addr::LOCALHOST.into()
                    });
                }
                config.alpn_protocols = vec![protocol.as_bytes().to_vec()];
                let negotiated = tokio::time::timeout(Duration::from_secs(5), async {
                    if protocol == "h3" {
                        let bind = if listener.is_ipv4() {
                            SocketAddr::from((Ipv4Addr::UNSPECIFIED, 0))
                        } else {
                            SocketAddr::from((Ipv6Addr::UNSPECIFIED, 0))
                        };
                        let endpoint = quinn::Endpoint::client(bind)?;
                        let client = QuicClientConfig::try_from(config.clone())
                            .map_err(|e| TlsError::Probe(e.to_string()))?;
                        let connection = endpoint
                            .connect_with(
                                quinn::ClientConfig::new(Arc::new(client)),
                                listener,
                                &host,
                            )
                            .map_err(|e| TlsError::Probe(e.to_string()))?
                            .await
                            .map_err(|e| TlsError::Probe(e.to_string()))?;
                        let alpn = connection
                            .handshake_data()
                            .and_then(|data| data.downcast::<HandshakeData>().ok())
                            .and_then(|data| data.protocol);
                        connection.close(0u8.into(), b"");
                        Ok::<_, TlsError>(alpn)
                    } else {
                        let server = ServerName::try_from(host.clone())
                            .map_err(|e| TlsError::Probe(e.to_string()))?;
                        let stream = TlsConnector::from(Arc::new(config.clone()))
                            .connect(server, TcpStream::connect(listener).await?)
                            .await?;
                        Ok(stream.get_ref().1.alpn_protocol().map(<[u8]>::to_vec))
                    }
                })
                .await
                .map_err(|_| TlsError::Probe(format!("{listener} {protocol} timed out")))??;
                if negotiated.as_deref() != Some(protocol.as_bytes()) {
                    return Err(TlsError::Probe(format!(
                        "{listener} did not negotiate {protocol}"
                    )));
                }
                first.get_or_insert(VerifiedEndpoint { listener, protocol });
                observed = true;
            }
            if !observed {
                return Err(TlsError::Probe(format!("no local listener for {host}")));
            }
        }
        first.ok_or_else(|| TlsError::Probe("empty certificate binding".into()))
    }
}
