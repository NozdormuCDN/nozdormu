use arc_swap::ArcSwapOption;
use nozdormu_gateway_ir::{ClientMtlsSpec, ClientMtlsVerifyMode};
use nozdormu_proto::tls::provider_for_pqc_strict;
use nozdormu_proto::{ChallengeOp, EdgeCertificateBundle};
use rustls::ServerConfig;
use rustls::crypto::CryptoProvider;
use rustls::crypto::aws_lc_rs::{self, cipher_suite, kx_group};
use rustls::server::WebPkiClientVerifier;
use rustls::server::danger::ClientCertVerifier;
use rustls::sign::CertifiedKey;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::Arc;
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::net::TcpStream;
use tokio_rustls::LazyConfigAcceptor;
use tokio_rustls::rustls::server::Acceptor;
use tokio_rustls::server::TlsStream;
use zilliax::{Challenge, Proof, listener::Challenges};

use crate::error::TlsError;
use crate::router::{CertRoutingTable, SniCertRouter};

const ACME_TLS_ALPN_PROTOCOL: &[u8] = b"acme-tls/1";

/// Returns the public edge ingress [`CryptoProvider`]:
/// - When `pqc_strict` is `true`, delegates strictly to [`provider_for_pqc_strict`].
/// - When `pqc_strict` is `false`, keeps hybrid ML-KEM groups prioritized with classical
///   `X25519` -> `SECP256R1` fallback (omitting `SECP384R1` because `rustls` ranks `secp384r1`
///   above `X25519`, forcing an extra `HelloRetryRequest` RTT on classical `X25519` clients) and
///   prioritizes `TLS13_AES_128_GCM_SHA256` ahead of 256-bit and `ChaCha20` for optimal AES-NI
///   throughput.
#[must_use]
pub fn edge_ingress_provider(pqc_strict: bool) -> Arc<CryptoProvider> {
    if pqc_strict {
        return provider_for_pqc_strict(true);
    }
    let mut provider = aws_lc_rs::default_provider();
    provider.kx_groups = vec![
        kx_group::X25519MLKEM768,
        kx_group::SECP256R1MLKEM768,
        kx_group::MLKEM1024,
        kx_group::MLKEM768,
        kx_group::X25519,
        kx_group::SECP256R1,
    ];
    let mut suites = Vec::with_capacity(provider.cipher_suites.len() + 3);
    suites.push(cipher_suite::TLS13_AES_128_GCM_SHA256);
    suites.push(cipher_suite::TLS13_AES_256_GCM_SHA384);
    suites.push(cipher_suite::TLS13_CHACHA20_POLY1305_SHA256);
    for suite in provider.cipher_suites {
        if !suites.contains(&suite) {
            suites.push(suite);
        }
    }
    provider.cipher_suites = suites;
    Arc::new(provider)
}

struct ProofListeners {
    http: Vec<SocketAddr>,
    https: Vec<SocketAddr>,
}

#[doc = "TLS ingress with host-bound HTTP-01 and TLS-ALPN-01 proofs."]
pub struct TlsIngressState {
    sni_router: Arc<SniCertRouter>,
    server_config: Arc<ServerConfig>,
    crypto_provider: Arc<CryptoProvider>,
    pqc_strict: bool,
    challenges: Challenges,
    has_tls_alpn_challenges: std::sync::atomic::AtomicBool,
    proof_listeners: ArcSwapOption<ProofListeners>,
}

impl std::fmt::Debug for TlsIngressState {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("TlsIngressState")
            .field("sni_router", &self.sni_router)
            .field("pqc_strict", &self.pqc_strict)
            .field("challenges", &self.challenges)
            .finish_non_exhaustive()
    }
}

impl TlsIngressState {
    /// Creates a new [`TlsIngressState`] inside an active Tokio runtime with PQC-prioritized
    /// key exchange and classical fallback (`pqc_strict = false`).
    ///
    /// # Errors
    ///
    /// Returns [`TlsError`] if building the `aws-lc-rs` `rustls::ServerConfig` fails.
    pub fn new(sni_router: Arc<SniCertRouter>) -> Result<Self, TlsError> {
        Self::new_with_pqc(sni_router, false)
    }

    /// Creates a new [`TlsIngressState`] inside an active Tokio runtime with configurable
    /// `pqc_strict` policy.
    ///
    /// When `pqc_strict` is `true`, only post-quantum/hybrid ML-KEM key-exchange groups and TLS 1.3
    /// are permitted. When `false`, post-quantum groups are prioritized with classical ECDHE
    /// fallback.
    ///
    /// # Errors
    ///
    /// Returns [`TlsError`] if building the `aws-lc-rs` `rustls::ServerConfig` fails.
    pub fn new_with_pqc(
        sni_router: Arc<SniCertRouter>,
        pqc_strict: bool,
    ) -> Result<Self, TlsError> {
        Self::new_with_options(sni_router, pqc_strict, &ClientMtlsSpec::default())
    }

    /// Creates a new [`TlsIngressState`] with explicit `pqc_strict` and downstream client mTLS
    /// verification settings.
    ///
    /// # Errors
    ///
    /// Returns [`TlsError`] if the client CA PEM is invalid or building the `rustls::ServerConfig`
    /// fails.
    pub fn new_with_options(
        sni_router: Arc<SniCertRouter>,
        pqc_strict: bool,
        client_mtls: &ClientMtlsSpec,
    ) -> Result<Self, TlsError> {
        let crypto_provider = edge_ingress_provider(pqc_strict);
        let client_verifier = build_client_verifier(client_mtls, &crypto_provider)?;
        let server_config = Arc::new(build_alpn_server_config(
            Arc::clone(&sni_router),
            Arc::clone(&crypto_provider),
            pqc_strict,
            client_verifier,
        )?);
        Ok(Self {
            sni_router,
            server_config,
            crypto_provider,
            pqc_strict,
            challenges: Challenges::default(),
            has_tls_alpn_challenges: std::sync::atomic::AtomicBool::new(false),
            proof_listeners: ArcSwapOption::empty(),
        })
    }

    #[doc = "Build a listener-specific TLS policy sharing the live certificate router."]
    #[doc = "# Errors"]
    #[doc = "Rejects an invalid client verifier or protocol configuration."]
    pub fn build_listener_config(
        &self,
        pqc_strict: bool,
        client_mtls: &ClientMtlsSpec,
    ) -> Result<Arc<ServerConfig>, TlsError> {
        self.build_scoped_server_config(Arc::clone(&self.sni_router), pqc_strict, client_mtls, &[])
    }

    /// Builds a reusable `rustls::ServerConfig` bound to a listener-scoped [`SniCertRouter`] and
    /// optional explicit ALPN protocol list.
    ///
    /// Keeping this `Arc<ServerConfig>` alive across certificate reloads preserves TLS 1.3 session
    /// ticket keys while [`SniCertRouter`] swaps certificate tables atomically via `ArcSwap`.
    ///
    /// # Errors
    ///
    /// Returns [`TlsError`] if building the client verifier or `rustls::ServerConfig` fails.
    pub fn build_scoped_server_config(
        &self,
        router: Arc<SniCertRouter>,
        pqc_strict: bool,
        client_mtls: &ClientMtlsSpec,
        alpn_protocols: &[String],
    ) -> Result<Arc<ServerConfig>, TlsError> {
        let provider = edge_ingress_provider(pqc_strict);
        let client_verifier = build_client_verifier(client_mtls, &provider)?;
        let mut cfg = build_alpn_server_config(router, provider, pqc_strict, client_verifier)?;
        if !alpn_protocols.is_empty() {
            cfg.alpn_protocols = alpn_protocols
                .iter()
                .map(|p| p.as_bytes().to_vec())
                .collect();
        }
        Ok(Arc::new(cfg))
    }

    /// Returns whether strict post-quantum key exchange (`pqc_strict`) is enforced.
    #[must_use]
    pub fn pqc_strict(&self) -> bool {
        self.pqc_strict
    }

    /// Returns the `aws-lc-rs` [`CryptoProvider`] used by this TLS ingress state.
    #[must_use]
    pub fn crypto_provider(&self) -> &Arc<CryptoProvider> {
        &self.crypto_provider
    }

    /// Returns the underlying hot-reloadable [`SniCertRouter`].
    #[must_use]
    pub fn sni_router(&self) -> &Arc<SniCertRouter> {
        &self.sni_router
    }

    #[doc = "TLS configuration for regular connections."]
    #[must_use]
    pub fn server_config(&self) -> &Arc<ServerConfig> {
        &self.server_config
    }

    #[doc = "The shared listener proof table."]
    #[must_use]
    pub fn challenges(&self) -> &Challenges {
        &self.challenges
    }

    /// Reloads the certificate routing table from [`EdgeCertificateBundle`] entries.
    ///
    /// # Errors
    ///
    /// Returns [`TlsError`] if any certificate fails parsing or key verification.
    pub fn reload_certificates(
        &self,
        bundles: &[EdgeCertificateBundle],
        fallback: Option<Arc<CertifiedKey>>,
    ) -> Result<(), TlsError> {
        self.sni_router.reload_from_bundles(bundles, fallback)
    }

    /// Replaces the certificate routing table directly.
    pub fn reload_table(&self, table: CertRoutingTable) {
        self.sni_router.reload(table);
    }

    /// Accepts an incoming TCP stream as TLS, supporting SNI, `acme-tls/1` validation,
    /// wildcard certificates, and local-IP certificates when the client omits SNI.
    ///
    /// # Errors
    ///
    /// Returns [`TlsError`] if the TCP or TLS handshake fails.
    pub async fn accept_tls(&self, stream: TcpStream) -> Result<TlsStream<TcpStream>, TlsError> {
        let local_ip = stream.local_addr().ok().map(|addr| addr.ip());
        self.accept_tls_stream(stream, local_ip).await
    }

    /// Accepts a TLS handshake on an arbitrary async byte stream (e.g. an inherited socket or
    /// `UnixStream` passed from the `Front` process to a `Worker`).
    ///
    /// # Errors
    ///
    /// Returns [`TlsError`] if the TLS handshake fails.
    pub async fn accept_tls_stream<S: AsyncRead + AsyncWrite + Unpin>(
        &self,
        stream: S,
        local_ip: Option<IpAddr>,
    ) -> Result<TlsStream<S>, TlsError> {
        self.accept_tls_stream_with_config(
            stream,
            local_ip,
            self.pqc_strict,
            &self.server_config,
            None,
        )
        .await
    }

    /// Accepts a TLS handshake using listener-specific `pqc_strict` and downstream `client_mtls`
    /// configuration while sharing this state's [`SniCertRouter`] and ACME resolver.
    ///
    /// # Errors
    ///
    /// Returns [`TlsError`] if building the verifier/config or the TLS handshake fails.
    pub async fn accept_tls_stream_with_options<S: AsyncRead + AsyncWrite + Unpin>(
        &self,
        stream: S,
        local_ip: Option<IpAddr>,
        pqc_strict: bool,
        client_mtls: &ClientMtlsSpec,
    ) -> Result<TlsStream<S>, TlsError> {
        let config = if pqc_strict == self.pqc_strict
            && client_mtls.verify_mode == ClientMtlsVerifyMode::None
        {
            Arc::clone(&self.server_config)
        } else {
            self.build_listener_config(pqc_strict, client_mtls)?
        };
        self.accept_tls_stream_with_config(stream, local_ip, pqc_strict, &config, Some(client_mtls))
            .await
    }

    /// Accepts a TLS handshake using a pre-built listener `server_config` and scoped
    /// [`SniCertRouter`], preserving TLS 1.3 session ticket resumption for both SNI and no-SNI
    /// clients.
    ///
    /// # Errors
    ///
    /// Returns [`TlsError`] if the TLS handshake fails.
    pub async fn accept_tls_stream_with_server_config<S: AsyncRead + AsyncWrite + Unpin>(
        &self,
        stream: S,
        local_ip: Option<IpAddr>,
        server_config: &Arc<ServerConfig>,
        router: &Arc<SniCertRouter>,
        pqc_strict: bool,
    ) -> Result<TlsStream<S>, TlsError> {
        if !self
            .has_tls_alpn_challenges
            .load(std::sync::atomic::Ordering::Acquire)
            && router.automatic_https().is_none()
            && !router.has_exact_ip_certs()
        {
            let tls_stream = tokio_rustls::TlsAcceptor::from(Arc::clone(server_config))
                .accept(stream)
                .await?;
            return Ok(tls_stream);
        }
        let start = LazyConfigAcceptor::new(Acceptor::default(), stream).await?;
        let hello = start.client_hello();

        let offers_only_acme_tls = hello.alpn().is_some_and(|mut protocols| {
            protocols.next() == Some(ACME_TLS_ALPN_PROTOCOL) && protocols.next().is_none()
        });

        let config = if offers_only_acme_tls
            && let Some(sni) = hello.server_name()
            && let Some(key) = router
                .automatic_https()
                .and_then(|view| view.tls_alpn(sni))
                .or_else(|| self.challenges.tls_alpn(&sni.to_ascii_lowercase()))
        {
            let mut config = build_fixed_cert_config(
                Some(key),
                edge_ingress_provider(pqc_strict),
                pqc_strict,
                None,
            )?;
            config.alpn_protocols = vec![ACME_TLS_ALPN_PROTOCOL.to_vec()];
            Arc::new(config)
        } else if !offers_only_acme_tls
            && hello.server_name().is_none()
            && let Some(ip) = local_ip
            && router.lookup_exact_ip(ip).is_some()
        {
            let ip_cert = router.lookup_exact_ip_for_schemes(ip, hello.signature_schemes());
            let mut config = (**server_config).clone();
            config.cert_resolver = fixed_cert_resolver(ip_cert);
            Arc::new(config)
        } else {
            Arc::clone(server_config)
        };

        let tls_stream = start.into_stream(config).await?;
        Ok(tls_stream)
    }

    async fn accept_tls_stream_with_config<S: AsyncRead + AsyncWrite + Unpin>(
        &self,
        stream: S,
        local_ip: Option<IpAddr>,
        pqc_strict: bool,
        default_config: &Arc<ServerConfig>,
        client_mtls: Option<&ClientMtlsSpec>,
    ) -> Result<TlsStream<S>, TlsError> {
        let _ = client_mtls;
        self.accept_tls_stream_with_server_config(
            stream,
            local_ip,
            default_config,
            &self.sni_router,
            pqc_strict,
        )
        .await
    }

    #[doc = "Apply a host-scoped listener proof and probe each configured serving address before acknowledging it."]
    #[doc = "# Errors"]
    #[doc = "Returns an error for invalid, expired or unreachable proofs."]
    pub async fn apply_challenge(
        &self,
        challenge_id: &str,
        op: &ChallengeOp,
    ) -> Result<(), TlsError> {
        self.challenges.reap();
        let (method, host, token, authorization, ttl) = match op {
            ChallengeOp::UpsertHttp01 {
                subject,
                token,
                key_authorization,
                ttl_secs,
            } => (
                Challenge::Http01,
                subject,
                token,
                key_authorization,
                *ttl_secs,
            ),
            ChallengeOp::UpsertTlsAlpn01 {
                subject,
                token,
                key_authorization,
                ttl_secs,
            } => (
                Challenge::TlsAlpn01,
                subject,
                token,
                key_authorization,
                *ttl_secs,
            ),
            ChallengeOp::Remove {
                challenge_id: owner,
            } => {
                self.challenges.remove(owner);
                return Ok(());
            }
        };
        let expires = rustls_pki_types::UnixTime::now()
            .as_secs()
            .saturating_add(ttl.min(600));
        let proof = Proof {
            id: challenge_id.to_owned(),
            method,
            host: host.clone(),
            token: token.clone(),
            authorization: authorization.clone(),
            expires: i64::try_from(expires).unwrap_or(i64::MAX),
        };
        if method == Challenge::TlsAlpn01 {
            self.has_tls_alpn_challenges
                .store(true, std::sync::atomic::Ordering::Release);
        }
        self.challenges.present(&proof)?;
        if let Some(listeners) = self.proof_listeners.load_full() {
            let addresses = if method == Challenge::Http01 {
                &listeners.http
            } else {
                &listeners.https
            };
            if addresses.is_empty() {
                self.challenges.remove(challenge_id);
                return Err(zilliax::Error::Challenge("no active challenge listener").into());
            }
            for &address in addresses {
                if let Err(err) = proof
                    .verify_listener(Arc::clone(&self.crypto_provider), address)
                    .await
                {
                    self.challenges.remove(challenge_id);
                    return Err(err.into());
                }
            }
        }
        Ok(())
    }

    #[doc = "Set this epoch's proof endpoints, resolving unspecified binds to loopback."]
    pub fn set_proof_listeners(&self, http: &[SocketAddr], https: &[SocketAddr]) {
        let local = |addresses: &[SocketAddr]| {
            addresses
                .iter()
                .copied()
                .map(|mut addr| {
                    if addr.ip().is_unspecified() {
                        addr.set_ip(if addr.is_ipv4() {
                            Ipv4Addr::LOCALHOST.into()
                        } else {
                            Ipv6Addr::LOCALHOST.into()
                        });
                    }
                    addr
                })
                .collect()
        };
        self.proof_listeners.store(Some(Arc::new(ProofListeners {
            http: local(http),
            https: local(https),
        })));
    }

    #[doc = "Remove all proofs at shutdown."]
    pub fn shutdown(&self) {
        self.has_tls_alpn_challenges
            .store(false, std::sync::atomic::Ordering::Release);
        self.challenges.clear();
    }
}

fn build_client_verifier(
    spec: &ClientMtlsSpec,
    provider: &Arc<CryptoProvider>,
) -> Result<Option<Arc<dyn ClientCertVerifier>>, TlsError> {
    if spec.verify_mode == ClientMtlsVerifyMode::None {
        return Ok(None);
    }
    let Some(ca_pem) = spec.ca_pem.as_deref() else {
        return Err(TlsError::ClientVerifier(
            "client_mtls.ca_pem is required when verify_mode is optional or require".to_owned(),
        ));
    };
    let roots = zilliax::Trust::rustls_roots(ca_pem)
        .map_err(|err| TlsError::ClientVerifier(format!("invalid client CA: {err}")))?;
    let mut builder =
        WebPkiClientVerifier::builder_with_provider(Arc::new(roots), Arc::clone(provider));
    if spec.verify_mode == ClientMtlsVerifyMode::Optional {
        builder = builder.allow_unauthenticated();
    }
    let verifier = builder.build().map_err(|err| {
        TlsError::ClientVerifier(format!("failed to build client verifier: {err}"))
    })?;
    Ok(Some(verifier))
}

fn build_alpn_server_config(
    resolver: Arc<SniCertRouter>,
    provider: Arc<CryptoProvider>,
    pqc_strict: bool,
    client_verifier: Option<Arc<dyn ClientCertVerifier>>,
) -> Result<ServerConfig, TlsError> {
    let resolver_trait: Arc<dyn rustls::server::ResolvesServerCert> = resolver;
    let builder = ServerConfig::builder_with_provider(provider);
    let builder = if pqc_strict {
        builder.with_protocol_versions(&[&rustls::version::TLS13])?
    } else {
        builder.with_safe_default_protocol_versions()?
    };
    let mut cfg = match client_verifier {
        Some(verifier) => builder
            .with_client_cert_verifier(verifier)
            .with_cert_resolver(resolver_trait),
        None => builder
            .with_no_client_auth()
            .with_cert_resolver(resolver_trait),
    };
    cfg.ignore_client_order = true;
    cfg.send_tls13_tickets = 1;
    cfg.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
    Ok(cfg)
}

fn fixed_cert_resolver(
    cert: Option<Arc<CertifiedKey>>,
) -> Arc<dyn rustls::server::ResolvesServerCert> {
    #[derive(Debug)]
    struct FixedCert(Option<Arc<CertifiedKey>>);

    impl rustls::server::ResolvesServerCert for FixedCert {
        fn resolve(
            &self,
            _client_hello: rustls::server::ClientHello<'_>,
        ) -> Option<Arc<CertifiedKey>> {
            self.0.as_ref().map(Arc::clone)
        }
    }

    Arc::new(FixedCert(cert))
}

fn build_fixed_cert_config(
    cert: Option<Arc<CertifiedKey>>,
    provider: Arc<CryptoProvider>,
    pqc_strict: bool,
    client_verifier: Option<Arc<dyn ClientCertVerifier>>,
) -> Result<ServerConfig, TlsError> {
    let builder = ServerConfig::builder_with_provider(provider);
    let builder = if pqc_strict {
        builder.with_protocol_versions(&[&rustls::version::TLS13])?
    } else {
        builder.with_safe_default_protocol_versions()?
    };
    let resolver = fixed_cert_resolver(cert);
    let mut cfg = match client_verifier {
        Some(verifier) => builder
            .with_client_cert_verifier(verifier)
            .with_cert_resolver(resolver),
        None => builder.with_no_client_auth().with_cert_resolver(resolver),
    };
    cfg.ignore_client_order = true;
    cfg.send_tls13_tickets = 1;
    cfg.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
    Ok(cfg)
}

#[cfg(test)]
mod tests {
    use std::net::{IpAddr, Ipv4Addr};
    use std::sync::Arc;

    use rustls::ClientConfig;
    use rustls::crypto::aws_lc_rs;
    use rustls::pki_types::ServerName;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::{TcpListener, TcpStream};
    use tokio_rustls::TlsConnector;
    use zilliax::Algorithm;

    use super::*;
    use crate::pem::test_cert;

    #[derive(Debug)]
    struct AcceptAnyCert;

    impl rustls::client::danger::ServerCertVerifier for AcceptAnyCert {
        fn verify_server_cert(
            &self,
            _end_entity: &rustls_pki_types::CertificateDer<'_>,
            _intermediates: &[rustls_pki_types::CertificateDer<'_>],
            _server_name: &ServerName<'_>,
            _ocsp_response: &[u8],
            _now: rustls_pki_types::UnixTime,
        ) -> Result<rustls::client::danger::ServerCertVerified, rustls::Error> {
            Ok(rustls::client::danger::ServerCertVerified::assertion())
        }

        fn verify_tls12_signature(
            &self,
            _message: &[u8],
            _cert: &rustls_pki_types::CertificateDer<'_>,
            _dss: &rustls::DigitallySignedStruct,
        ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
            Ok(rustls::client::danger::HandshakeSignatureValid::assertion())
        }

        fn verify_tls13_signature(
            &self,
            _message: &[u8],
            _cert: &rustls_pki_types::CertificateDer<'_>,
            _dss: &rustls::DigitallySignedStruct,
        ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
            Ok(rustls::client::danger::HandshakeSignatureValid::assertion())
        }

        fn supported_verify_schemes(&self) -> Vec<rustls::SignatureScheme> {
            aws_lc_rs::default_provider()
                .signature_verification_algorithms
                .supported_schemes()
        }
    }

    fn client_config(alpn: Vec<Vec<u8>>) -> Arc<ClientConfig> {
        let mut cfg = ClientConfig::builder_with_provider(Arc::new(aws_lc_rs::default_provider()))
            .with_safe_default_protocol_versions()
            .expect("protocol versions")
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(AcceptAnyCert))
            .with_no_client_auth();
        cfg.alpn_protocols = alpn;
        Arc::new(cfg)
    }

    #[tokio::test]
    async fn http01_challenge_present_and_remove() {
        let router = Arc::new(SniCertRouter::new());
        let state = Arc::new(TlsIngressState::new(router).expect("tls ingress state"));

        let thumbprint = "A".repeat(43);
        let token = "token_0123456789abcdef012345";
        let ka = format!("{token}.{thumbprint}");

        state
            .apply_challenge(
                "http-1",
                &ChallengeOp::UpsertHttp01 {
                    subject: "app.example.com".to_owned(),
                    token: token.to_owned(),
                    key_authorization: ka.clone(),
                    ttl_secs: 60,
                },
            )
            .await
            .expect("http01 upsert");

        assert_eq!(state.challenges().http("app.example.com", token), Some(ka));
        assert_eq!(state.challenges().http("other.example.com", token), None);
        state
            .apply_challenge(
                "http-1",
                &ChallengeOp::Remove {
                    challenge_id: "http-1".to_owned(),
                },
            )
            .await
            .expect("http01 remove");
        assert!(state.challenges().http("app.example.com", token).is_none());
        state.shutdown();
    }

    #[tokio::test]
    async fn sni_ip_and_tls_alpn01_handshakes() {
        let exact_cert = test_cert("app.example.com", Algorithm::P256);
        let wildcard_cert = test_cert("*.example.com", Algorithm::P256);
        let ip_cert = test_cert("127.0.0.1", Algorithm::P256);

        let mut table = CertRoutingTable::new();
        table
            .insert_subject("app.example.com", Arc::clone(&exact_cert))
            .expect("valid test identity");
        table
            .insert_subject("*.example.com", Arc::clone(&wildcard_cert))
            .expect("valid test identity");
        table
            .insert_subject("127.0.0.1", Arc::clone(&ip_cert))
            .expect("valid test identity");

        let router = Arc::new(SniCertRouter::with_table(table));
        let state = Arc::new(TlsIngressState::new(router).expect("tls ingress state"));

        let thumbprint = "A".repeat(43);
        let token = "token_0123456789abcdef012345";
        let ka = format!("{token}.{thumbprint}");

        state
            .apply_challenge(
                "alpn-1",
                &ChallengeOp::UpsertTlsAlpn01 {
                    subject: "acme.example.org".to_owned(),
                    token: token.to_owned(),
                    key_authorization: ka,
                    ttl_secs: 60,
                },
            )
            .await
            .expect("alpn upsert");

        assert!(
            !state
                .server_config()
                .alpn_protocols
                .contains(&ACME_TLS_ALPN_PROTOCOL.to_vec())
        );
        assert!(state.challenges().tls_alpn("other.example.org").is_none());
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let addr = listener.local_addr().expect("local addr");

        let state_srv = Arc::clone(&state);
        let server_task = tokio::spawn(async move {
            for _ in 0..4 {
                let (tcp, _) = listener.accept().await.expect("accept");
                let mut tls = state_srv.accept_tls(tcp).await.expect("accept tls");
                let mut buf = [0u8; 4];
                let n = tls.read(&mut buf).await.expect("read");
                tls.write_all(&buf[..n]).await.expect("write");
                tls.shutdown().await.expect("shutdown");
            }
        });

        let connector = TlsConnector::from(client_config(vec![b"h2".to_vec()]));
        let mut resp = [0u8; 4];
        for (host, expected) in [
            ("app.example.com", exact_cert),
            ("sub.example.com", wildcard_cert),
            ("127.0.0.1", ip_cert),
        ] {
            let stream = TcpStream::connect(addr).await.expect("connect");
            let mut tls = connector
                .connect(ServerName::try_from(host).expect("host"), stream)
                .await
                .expect("handshake");
            assert_eq!(
                tls.get_ref().1.peer_certificates().expect("certs")[0],
                expected.cert[0]
            );
            assert_eq!(tls.get_ref().1.alpn_protocol(), Some(b"h2".as_slice()));
            tls.write_all(b"ping").await.expect("write");
            tls.read_exact(&mut resp).await.expect("read");
            assert_eq!(&resp, b"ping");
        }
        let acme_connector =
            TlsConnector::from(client_config(vec![ACME_TLS_ALPN_PROTOCOL.to_vec()]));
        let stream = TcpStream::connect(addr).await.expect("connect");
        let mut tls = acme_connector
            .connect(
                ServerName::try_from("acme.example.org").expect("sni"),
                stream,
            )
            .await
            .expect("acme-tls/1 handshake");
        assert_eq!(
            tls.get_ref().1.alpn_protocol(),
            Some(ACME_TLS_ALPN_PROTOCOL)
        );
        tls.write_all(b"acme").await.expect("write");
        tls.read_exact(&mut resp).await.expect("read");
        assert_eq!(&resp, b"acme");

        server_task.await.expect("server task");
        state.shutdown();
    }

    #[derive(Debug)]
    struct ClassicalOnlyAcceptAnyCert;

    impl rustls::client::danger::ServerCertVerifier for ClassicalOnlyAcceptAnyCert {
        fn verify_server_cert(
            &self,
            _end_entity: &rustls_pki_types::CertificateDer<'_>,
            _intermediates: &[rustls_pki_types::CertificateDer<'_>],
            _server_name: &ServerName<'_>,
            _ocsp_response: &[u8],
            _now: rustls_pki_types::UnixTime,
        ) -> Result<rustls::client::danger::ServerCertVerified, rustls::Error> {
            Ok(rustls::client::danger::ServerCertVerified::assertion())
        }

        fn verify_tls12_signature(
            &self,
            message: &[u8],
            cert: &rustls_pki_types::CertificateDer<'_>,
            dss: &rustls::DigitallySignedStruct,
        ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
            rustls::crypto::verify_tls12_signature(
                message,
                cert,
                dss,
                &aws_lc_rs::default_provider().signature_verification_algorithms,
            )
        }

        fn verify_tls13_signature(
            &self,
            message: &[u8],
            cert: &rustls_pki_types::CertificateDer<'_>,
            dss: &rustls::DigitallySignedStruct,
        ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
            rustls::crypto::verify_tls13_signature(
                message,
                cert,
                dss,
                &aws_lc_rs::default_provider().signature_verification_algorithms,
            )
        }

        fn supported_verify_schemes(&self) -> Vec<rustls::SignatureScheme> {
            vec![
                rustls::SignatureScheme::ECDSA_NISTP256_SHA256,
                rustls::SignatureScheme::ECDSA_NISTP384_SHA384,
                rustls::SignatureScheme::RSA_PSS_SHA256,
            ]
        }
    }

    fn pqc_client_config() -> Arc<ClientConfig> {
        let mut cfg =
            ClientConfig::builder_with_provider(nozdormu_proto::tls::pqc_priority_provider())
                .with_safe_default_protocol_versions()
                .unwrap()
                .dangerous()
                .with_custom_certificate_verifier(Arc::new(AcceptAnyCert))
                .with_no_client_auth();
        cfg.alpn_protocols = vec![b"h2".to_vec()];
        Arc::new(cfg)
    }

    fn classical_client_config() -> Arc<ClientConfig> {
        let mut provider = aws_lc_rs::default_provider();
        provider.kx_groups = nozdormu_proto::tls::CLASSICAL_KX_GROUPS.to_vec();
        let mut cfg = ClientConfig::builder_with_provider(Arc::new(provider))
            .with_safe_default_protocol_versions()
            .unwrap()
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(ClassicalOnlyAcceptAnyCert))
            .with_no_client_auth();
        cfg.alpn_protocols = vec![b"h2".to_vec()];
        Arc::new(cfg)
    }

    #[tokio::test]
    #[allow(clippy::too_many_lines)]
    async fn tcp_pqc_kx_dual_cert_and_pqc_strict_policy() {
        let sni_ec = test_cert("dual.example.com", Algorithm::P256);
        let sni_pq = test_cert("dual.example.com", Algorithm::MlDsa65);
        let ip_ec = test_cert("127.0.0.1", Algorithm::P256);
        let ip_pq = test_cert("127.0.0.1", Algorithm::MlDsa65);

        let mut table = CertRoutingTable::new();
        table
            .insert_subject("dual.example.com", Arc::clone(&sni_ec))
            .expect("valid test identity");
        table
            .insert_subject("dual.example.com", Arc::clone(&sni_pq))
            .expect("valid test identity");
        table
            .insert_subject("127.0.0.1", Arc::clone(&ip_ec))
            .expect("valid test identity");
        table
            .insert_subject("127.0.0.1", Arc::clone(&ip_pq))
            .expect("valid test identity");

        let router = Arc::new(SniCertRouter::with_table(table));

        // 1. pqc_strict = false: PQC client gets ML-DSA + X25519MLKEM768; classical client falls back to ECDSA + X25519
        let permissive_state = Arc::new(TlsIngressState::new(Arc::clone(&router)).unwrap());
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();

        let srv_state = Arc::clone(&permissive_state);
        let srv_task = tokio::spawn(async move {
            for _ in 0..4 {
                let (tcp, _) = listener.accept().await.unwrap();
                let mut tls = srv_state.accept_tls(tcp).await.unwrap();
                let _ = tls.shutdown().await;
            }
        });

        let pqc_conn = TlsConnector::from(pqc_client_config());
        let cls_conn = TlsConnector::from(classical_client_config());

        // SNI PQC client
        let tls = pqc_conn
            .connect(
                ServerName::try_from("dual.example.com").unwrap(),
                TcpStream::connect(addr).await.unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(
            tls.get_ref()
                .1
                .negotiated_key_exchange_group()
                .unwrap()
                .name(),
            rustls::NamedGroup::X25519MLKEM768
        );
        assert_eq!(
            tls.get_ref().1.peer_certificates().unwrap()[0],
            sni_pq.cert[0]
        );

        // SNI Classical client fallback
        let tls = cls_conn
            .connect(
                ServerName::try_from("dual.example.com").unwrap(),
                TcpStream::connect(addr).await.unwrap(),
            )
            .await
            .unwrap();
        let cls_kx = tls
            .get_ref()
            .1
            .negotiated_key_exchange_group()
            .unwrap()
            .name();
        assert!(!cls_kx.post_quantum_secure());
        assert_eq!(cls_kx, rustls::NamedGroup::X25519);
        assert_eq!(
            tls.get_ref().1.peer_certificates().unwrap()[0],
            sni_ec.cert[0]
        );

        // IP without SNI: PQC client gets IP ML-DSA cert + X25519MLKEM768
        let tls = pqc_conn
            .connect(
                ServerName::IpAddress(IpAddr::V4(Ipv4Addr::LOCALHOST).into()),
                TcpStream::connect(addr).await.unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(
            tls.get_ref()
                .1
                .negotiated_key_exchange_group()
                .unwrap()
                .name(),
            rustls::NamedGroup::X25519MLKEM768
        );
        assert_eq!(
            tls.get_ref().1.peer_certificates().unwrap()[0],
            ip_pq.cert[0]
        );

        // IP without SNI: Classical client gets IP ECDSA cert + classical KX
        let tls = cls_conn
            .connect(
                ServerName::IpAddress(IpAddr::V4(Ipv4Addr::LOCALHOST).into()),
                TcpStream::connect(addr).await.unwrap(),
            )
            .await
            .unwrap();
        let cls_ip_kx = tls
            .get_ref()
            .1
            .negotiated_key_exchange_group()
            .unwrap()
            .name();
        assert!(!cls_ip_kx.post_quantum_secure());
        assert_eq!(cls_ip_kx, rustls::NamedGroup::X25519);
        assert_eq!(
            tls.get_ref().1.peer_certificates().unwrap()[0],
            ip_ec.cert[0]
        );

        srv_task.await.unwrap();
        permissive_state.shutdown();

        // 2. pqc_strict = true: classical-only client must be rejected (both SNI and IP paths)
        let strict_state = Arc::new(TlsIngressState::new_with_pqc(router, true).unwrap());
        let strict_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let strict_addr = strict_listener.local_addr().unwrap();

        let srv_strict = Arc::clone(&strict_state);
        let strict_task = tokio::spawn(async move {
            for _ in 0..3 {
                let (tcp, _) = strict_listener.accept().await.unwrap();
                let res = srv_strict.accept_tls(tcp).await;
                if let Ok(mut tls) = res {
                    let _ = tls.shutdown().await;
                }
            }
        });

        // PQC client succeeds
        let tls = pqc_conn
            .connect(
                ServerName::try_from("dual.example.com").unwrap(),
                TcpStream::connect(strict_addr).await.unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(
            tls.get_ref()
                .1
                .negotiated_key_exchange_group()
                .unwrap()
                .name(),
            rustls::NamedGroup::X25519MLKEM768
        );

        // Classical SNI rejected
        let cls_sni_err = cls_conn
            .connect(
                ServerName::try_from("dual.example.com").unwrap(),
                TcpStream::connect(strict_addr).await.unwrap(),
            )
            .await;
        assert!(
            cls_sni_err.is_err(),
            "pqc_strict must reject classical KX on SNI"
        );

        // Classical IP (no SNI) rejected
        let cls_ip_err = cls_conn
            .connect(
                ServerName::IpAddress(IpAddr::V4(Ipv4Addr::LOCALHOST).into()),
                TcpStream::connect(strict_addr).await.unwrap(),
            )
            .await;
        assert!(
            cls_ip_err.is_err(),
            "pqc_strict must reject classical KX on IP"
        );

        strict_task.await.unwrap();
        strict_state.shutdown();
    }

    #[tokio::test]
    async fn tcp_tls12_or_classical_rejected_on_pq_only_slot_without_fallback_leak() {
        let pq_sni = test_cert("pq-only.example.com", Algorithm::MlDsa65);
        let pq_ip = test_cert("127.0.0.1", Algorithm::MlDsa65);
        let ec_fallback = test_cert("fallback.local", Algorithm::P256);

        let mut table = CertRoutingTable::new()
            .with_fallback(Some(ec_fallback))
            .expect("valid test identity");
        table
            .insert_subject("pq-only.example.com", pq_sni)
            .expect("valid test identity");
        table
            .insert_subject("127.0.0.1", pq_ip)
            .expect("valid test identity");

        let router = Arc::new(SniCertRouter::with_table(table));
        let state = Arc::new(TlsIngressState::new(router).unwrap());
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();

        let srv_state = Arc::clone(&state);
        let srv_task = tokio::spawn(async move {
            for _ in 0..3 {
                let (tcp, _) = listener.accept().await.unwrap();
                let res = srv_state.accept_tls(tcp).await;
                if let Ok(mut tls) = res {
                    let _ = tls.shutdown().await;
                }
            }
        });

        let cls_conn = TlsConnector::from(classical_client_config());

        // 1. Classical TLS 1.3 client hitting PQ-only SNI slot must fail (no fallback leak)
        let sni_err = cls_conn
            .connect(
                ServerName::try_from("pq-only.example.com").unwrap(),
                TcpStream::connect(addr).await.unwrap(),
            )
            .await;
        assert!(
            sni_err.is_err(),
            "PQ-only SNI slot must reject classical client"
        );

        // 2. Classical TLS 1.3 client hitting PQ-only IP slot (no SNI) must fail (no fallback leak)
        let ip_err = cls_conn
            .connect(
                ServerName::IpAddress(IpAddr::V4(Ipv4Addr::LOCALHOST).into()),
                TcpStream::connect(addr).await.unwrap(),
            )
            .await;
        assert!(
            ip_err.is_err(),
            "PQ-only IP slot must reject classical client"
        );

        // 3. TLS 1.2-only client hitting PQ-only SNI slot must fail
        let mut tls12_provider = aws_lc_rs::default_provider();
        tls12_provider.kx_groups = nozdormu_proto::tls::CLASSICAL_KX_GROUPS.to_vec();
        let tls12_cfg = ClientConfig::builder_with_provider(Arc::new(tls12_provider))
            .with_protocol_versions(&[&rustls::version::TLS12])
            .unwrap()
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(ClassicalOnlyAcceptAnyCert))
            .with_no_client_auth();
        let tls12_conn = TlsConnector::from(Arc::new(tls12_cfg));
        let tls12_err = tls12_conn
            .connect(
                ServerName::try_from("pq-only.example.com").unwrap(),
                TcpStream::connect(addr).await.unwrap(),
            )
            .await;
        assert!(
            tls12_err.is_err(),
            "TLS 1.2 client must be rejected on PQ-only slot"
        );

        srv_task.await.unwrap();
        state.shutdown();
    }
}
