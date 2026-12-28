//! TLS ingress state wrapping [`SniCertRouter`] inside `lers::solver::AcmeResolvesServerCert`,
//! bound exclusively to `aws-lc-rs` via [`nozdormu_proto::tls`].

use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::Arc;
use std::time::{Duration, Instant};

use lers::proto::{ACME_TLS_ALPN_PROTOCOL, ChallengeToken, JwkThumbprint, SubjectId};
use lers::solver::{
    AcmeResolvesServerCert, ChallengeContext, ChallengeLease, ChallengeSolver as _, CleanupReaper,
    Http01Responder, Http01Solver, ReaperOptions, TlsAlpn01Solver,
};
use nozdormu_gateway_ir::{ClientMtlsSpec, ClientMtlsVerifyMode};
use nozdormu_proto::tls::provider_for_pqc_strict;
use nozdormu_proto::{ChallengeOp, EdgeCertificateBundle};
use rustls::crypto::CryptoProvider;
use rustls::pki_types::CertificateDer;
use rustls::pki_types::pem::PemObject as _;
use rustls::server::WebPkiClientVerifier;
use rustls::server::danger::ClientCertVerifier;
use rustls::sign::CertifiedKey;
use rustls::{RootCertStore, ServerConfig};
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::net::TcpStream;
use tokio::sync::Mutex;
use tokio_rustls::LazyConfigAcceptor;
use tokio_rustls::rustls::server::Acceptor;
use tokio_rustls::server::TlsStream;

use crate::error::TlsError;
use crate::router::{CertRoutingTable, SniCertRouter};

struct ActiveChallenge {
    lease: ChallengeLease,
    expires_at: Option<Instant>,
}

/// Unified TLS & ACME ingress state for `nozdormu-edge` listeners.
///
/// - Business TLS handshakes route through [`SniCertRouter`] (exact SNI, single-label wildcard,
///   IP certificates, optional fallback).
/// - `acme-tls/1` ALPN handshakes route through [`AcmeResolvesServerCert`] to [`TlsAlpn01Solver`].
/// - HTTP-01 challenges are served from [`Http01Responder`] populated by [`Http01Solver`].
pub struct TlsIngressState {
    sni_router: Arc<SniCertRouter>,
    acme_resolver: Arc<AcmeResolvesServerCert>,
    server_config: Arc<ServerConfig>,
    crypto_provider: Arc<CryptoProvider>,
    pqc_strict: bool,
    http01_responder: Http01Responder,
    http01_solver: Http01Solver,
    tls_alpn01_solver: TlsAlpn01Solver,
    reaper: CleanupReaper,
    active_leases: Mutex<HashMap<String, ActiveChallenge>>,
}

impl std::fmt::Debug for TlsIngressState {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("TlsIngressState")
            .field("sni_router", &self.sni_router)
            .field("pqc_strict", &self.pqc_strict)
            .field("http01_responder", &self.http01_responder)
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
        let fallback_trait: Arc<dyn rustls::server::ResolvesServerCert> = sni_router.clone();
        let acme_resolver = Arc::new(AcmeResolvesServerCert::new(fallback_trait));
        let crypto_provider = provider_for_pqc_strict(pqc_strict);
        let client_verifier = build_client_verifier(client_mtls, &crypto_provider)?;
        let server_config = Arc::new(build_alpn_server_config(
            Arc::clone(&acme_resolver),
            Arc::clone(&crypto_provider),
            pqc_strict,
            client_verifier,
        )?);
        let reaper = CleanupReaper::spawn(ReaperOptions::default());
        let http01_responder = Http01Responder::new();
        let http01_solver = Http01Solver::new(&http01_responder, reaper.clone());
        let tls_alpn01_solver = TlsAlpn01Solver::new(&acme_resolver, reaper.clone());

        Ok(Self {
            sni_router,
            acme_resolver,
            server_config,
            crypto_provider,
            pqc_strict,
            http01_responder,
            http01_solver,
            tls_alpn01_solver,
            reaper,
            active_leases: Mutex::new(HashMap::new()),
        })
    }

    /// Constructs fresh HTTP-01 and TLS-ALPN-01 solvers sharing this state's responders and reaper
    /// (used by embedded `nozdormu-edge-acme` Auto-TLS).
    #[must_use]
    pub fn build_acme_solvers(&self) -> (Http01Solver, TlsAlpn01Solver) {
        (
            Http01Solver::new(&self.http01_responder, self.reaper.clone()),
            TlsAlpn01Solver::new(&self.acme_resolver, self.reaper.clone()),
        )
    }

    /// Builds a listener-scoped `rustls::ServerConfig` sharing this state's [`SniCertRouter`] and
    /// ACME resolver with listener-specific `pqc_strict` and downstream `client_mtls` settings.
    ///
    /// # Errors
    ///
    /// Returns [`TlsError`] if building the client verifier or `ServerConfig` fails.
    pub fn build_listener_config(
        &self,
        pqc_strict: bool,
        client_mtls: &ClientMtlsSpec,
    ) -> Result<Arc<ServerConfig>, TlsError> {
        let provider = provider_for_pqc_strict(pqc_strict);
        let client_verifier = build_client_verifier(client_mtls, &provider)?;
        Ok(Arc::new(build_alpn_server_config(
            Arc::clone(&self.acme_resolver),
            provider,
            pqc_strict,
            client_verifier,
        )?))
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

    /// Returns the [`AcmeResolvesServerCert`] resolver wrapping [`SniCertRouter`].
    #[must_use]
    pub fn acme_resolver(&self) -> &Arc<AcmeResolvesServerCert> {
        &self.acme_resolver
    }

    /// Returns the `rustls::ServerConfig` configured with `aws-lc-rs` and ALPN
    /// `[b"h2", b"http/1.1", ACME_TLS_ALPN_PROTOCOL]`.
    #[must_use]
    pub fn server_config(&self) -> &Arc<ServerConfig> {
        &self.server_config
    }

    /// Returns a clone of the shared [`Http01Responder`] table for HTTP ingress handlers.
    #[must_use]
    pub fn http01_responder(&self) -> &Http01Responder {
        &self.http01_responder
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

    async fn accept_tls_stream_with_config<S: AsyncRead + AsyncWrite + Unpin>(
        &self,
        stream: S,
        local_ip: Option<IpAddr>,
        pqc_strict: bool,
        default_config: &Arc<ServerConfig>,
        client_mtls: Option<&ClientMtlsSpec>,
    ) -> Result<TlsStream<S>, TlsError> {
        let start = LazyConfigAcceptor::new(Acceptor::default(), stream).await?;
        let hello = start.client_hello();

        let offers_only_acme_tls = hello.alpn().is_some_and(|mut protocols| {
            protocols.next() == Some(ACME_TLS_ALPN_PROTOCOL) && protocols.next().is_none()
        });

        let config = if offers_only_acme_tls
            && let Some(sni) = hello.server_name()
            && let Some(key) = self
                .sni_router
                .automatic_https()
                .and_then(|view| view.tls_alpn(sni))
        {
            let mut config = build_fixed_cert_config(
                Some(key),
                provider_for_pqc_strict(pqc_strict),
                pqc_strict,
                None,
            )?;
            config.alpn_protocols = vec![ACME_TLS_ALPN_PROTOCOL.to_vec()];
            Arc::new(config)
        } else if !offers_only_acme_tls
            && hello.server_name().is_none()
            && let Some(ip) = local_ip
            && self.sni_router.lookup_exact_ip(ip).is_some()
        {
            let ip_cert = self
                .sni_router
                .lookup_exact_ip_for_schemes(ip, hello.signature_schemes());
            let provider = provider_for_pqc_strict(pqc_strict);
            let verifier = match client_mtls {
                Some(spec) => build_client_verifier(spec, &provider)?,
                None => None,
            };
            Arc::new(build_fixed_cert_config(
                ip_cert, provider, pqc_strict, verifier,
            )?)
        } else {
            Arc::clone(default_config)
        };

        let tls_stream = start.into_stream(config).await?;
        Ok(tls_stream)
    }

    /// Applies an ACME [`ChallengeOp`] (`UpsertHttp01`, `UpsertTlsAlpn01`, or `Remove`) via
    /// `lers::solver` and tracks the resulting [`ChallengeLease`] with TTL expiry.
    ///
    /// # Errors
    ///
    /// Returns [`TlsError`] if parameters are invalid or presenting/releasing the challenge fails.
    pub async fn apply_challenge(
        &self,
        challenge_id: &str,
        op: &ChallengeOp,
    ) -> Result<(), TlsError> {
        self.reap_expired_challenges().await;

        match op {
            ChallengeOp::UpsertHttp01 {
                subject,
                token,
                key_authorization,
                ttl_secs,
            } => {
                let ctx = build_challenge_context(challenge_id, subject, token, key_authorization)?;
                let lease = self.http01_solver.present(&ctx).await?;
                self.insert_lease(challenge_id.to_owned(), lease, *ttl_secs)
                    .await;
            }
            ChallengeOp::UpsertTlsAlpn01 {
                subject,
                token,
                key_authorization,
                ttl_secs,
            } => {
                let ctx = build_challenge_context(challenge_id, subject, token, key_authorization)?;
                let lease = self.tls_alpn01_solver.present(&ctx).await?;
                self.insert_lease(challenge_id.to_owned(), lease, *ttl_secs)
                    .await;
            }
            ChallengeOp::Remove {
                challenge_id: target_id,
            } => {
                let removed = {
                    let mut guard = self.active_leases.lock().await;
                    guard.remove(target_id)
                };
                if let Some(entry) = removed {
                    entry.lease.release().await?;
                }
            }
        }
        Ok(())
    }

    /// Releases any challenge leases whose TTL has elapsed.
    pub async fn reap_expired_challenges(&self) -> usize {
        let now = Instant::now();
        let expired = {
            let mut guard = self.active_leases.lock().await;
            let expired_keys: Vec<String> = guard
                .iter()
                .filter_map(|(k, v)| v.expires_at.filter(|exp| *exp <= now).map(|_| k.clone()))
                .collect();
            let mut entries = Vec::with_capacity(expired_keys.len());
            for key in expired_keys {
                if let Some(entry) = guard.remove(&key) {
                    entries.push(entry);
                }
            }
            entries
        };

        let count = expired.len();
        for entry in expired {
            if let Err(err) = entry.lease.release().await {
                tracing::warn!(error = %err, "failed to release expired ACME challenge lease");
            }
        }
        count
    }

    /// Releases all active challenge leases and flushes the background [`CleanupReaper`].
    pub async fn shutdown(&self) {
        let drained: Vec<ActiveChallenge> = {
            let mut guard = self.active_leases.lock().await;
            guard.drain().map(|(_, v)| v).collect()
        };
        for entry in drained {
            if let Err(err) = entry.lease.release().await {
                tracing::warn!(error = %err, "failed to release ACME challenge lease on shutdown");
            }
        }
        self.reaper.flush().await;
    }

    async fn insert_lease(&self, challenge_id: String, lease: ChallengeLease, ttl_secs: u64) {
        let expires_at = (ttl_secs > 0).then(|| Instant::now() + Duration::from_secs(ttl_secs));
        let previous = {
            let mut guard = self.active_leases.lock().await;
            guard.insert(challenge_id, ActiveChallenge { lease, expires_at })
        };
        if let Some(old) = previous
            && let Err(err) = old.lease.release().await
        {
            tracing::warn!(error = %err, "failed to release replaced ACME challenge lease");
        }
    }
}

fn build_challenge_context(
    challenge_id: &str,
    subject: &str,
    token: &str,
    key_authorization: &str,
) -> Result<ChallengeContext, TlsError> {
    let subject_id = SubjectId::try_new(subject)?;
    let challenge_token = ChallengeToken::try_new(token)?;
    let Some((ka_token, ka_thumbprint)) = key_authorization.split_once('.') else {
        return Err(TlsError::ChallengeTokenMismatch {
            challenge_id: challenge_id.to_owned(),
        });
    };
    if ka_token != token {
        return Err(TlsError::ChallengeTokenMismatch {
            challenge_id: challenge_id.to_owned(),
        });
    }
    let thumbprint = JwkThumbprint::try_new(ka_thumbprint)?;
    Ok(ChallengeContext::new(
        subject_id,
        challenge_token,
        &thumbprint,
    ))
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
    let certs: Vec<CertificateDer<'static>> = CertificateDer::pem_slice_iter(ca_pem.as_bytes())
        .collect::<Result<Vec<_>, _>>()
        .map_err(|err| TlsError::ClientVerifier(format!("invalid client CA PEM: {err}")))?;
    if certs.is_empty() {
        return Err(TlsError::ClientVerifier(
            "client_mtls.ca_pem contained no certificates".to_owned(),
        ));
    }
    let mut roots = RootCertStore::empty();
    for cert in certs {
        roots
            .add(cert)
            .map_err(|err| TlsError::ClientVerifier(format!("failed to add client CA: {err}")))?;
    }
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
    resolver: Arc<AcmeResolvesServerCert>,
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
    cfg.alpn_protocols = vec![
        b"h2".to_vec(),
        b"http/1.1".to_vec(),
        ACME_TLS_ALPN_PROTOCOL.to_vec(),
    ];
    Ok(cfg)
}

fn build_fixed_cert_config(
    cert: Option<Arc<CertifiedKey>>,
    provider: Arc<CryptoProvider>,
    pqc_strict: bool,
    client_verifier: Option<Arc<dyn ClientCertVerifier>>,
) -> Result<ServerConfig, TlsError> {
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

    let builder = ServerConfig::builder_with_provider(provider);
    let builder = if pqc_strict {
        builder.with_protocol_versions(&[&rustls::version::TLS13])?
    } else {
        builder.with_safe_default_protocol_versions()?
    };
    let mut cfg = match client_verifier {
        Some(verifier) => builder
            .with_client_cert_verifier(verifier)
            .with_cert_resolver(Arc::new(FixedCert(cert))),
        None => builder
            .with_no_client_auth()
            .with_cert_resolver(Arc::new(FixedCert(cert))),
    };
    cfg.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
    Ok(cfg)
}

#[cfg(test)]
mod tests {
    use std::net::{IpAddr, Ipv4Addr};
    use std::sync::Arc;

    use lers::crypto::{AcmeSigner, KeyAlgorithm};
    use lers::proto::{ACME_TLS_ALPN_PROTOCOL, ChallengeToken, JwkThumbprint};
    use rcgen::{CertifiedKey as RcgenCertifiedKey, generate_simple_self_signed};
    use rustls::ClientConfig;
    use rustls::crypto::aws_lc_rs;
    use rustls::pki_types::ServerName;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::{TcpListener, TcpStream};
    use tokio_rustls::TlsConnector;

    use super::*;
    use crate::pem::certified_key_from_pem_strs;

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

    fn make_cert(san: &str) -> Arc<CertifiedKey> {
        let RcgenCertifiedKey { cert, signing_key } =
            generate_simple_self_signed(vec![san.to_owned()]).expect("self-signed cert");
        certified_key_from_pem_strs(&cert.pem(), &signing_key.serialize_pem())
            .expect("certified key")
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

        let signer = AcmeSigner::generate(KeyAlgorithm::EcP256).expect("signer");
        let thumbprint: JwkThumbprint = signer.thumbprint().clone();
        let token = ChallengeToken::try_new("abcdefghijklmnopqrstuvwxyz012345").expect("token");
        let ka = format!("{token}.{thumbprint}");

        state
            .apply_challenge(
                "http-1",
                &ChallengeOp::UpsertHttp01 {
                    subject: "app.example.com".to_owned(),
                    token: token.as_str().to_owned(),
                    key_authorization: ka.clone(),
                    ttl_secs: 60,
                },
            )
            .await
            .expect("http01 upsert");

        let path = format!("/.well-known/acme-challenge/{token}");
        assert_eq!(
            state
                .http01_responder()
                .respond(&path)
                .expect("http01 present")
                .as_str(),
            ka
        );

        state
            .apply_challenge(
                "http-1",
                &ChallengeOp::Remove {
                    challenge_id: "http-1".to_owned(),
                },
            )
            .await
            .expect("http01 remove");
        assert!(state.http01_responder().respond(&path).is_none());
        state.shutdown().await;
    }

    #[tokio::test]
    async fn sni_ip_and_tls_alpn01_handshakes() {
        let exact_cert = make_cert("app.example.com");
        let wildcard_cert = make_cert("*.example.com");
        let ip_cert = make_cert("127.0.0.1");

        let mut table = CertRoutingTable::new();
        table.insert_subject("app.example.com", Arc::clone(&exact_cert));
        table.insert_subject("*.example.com", Arc::clone(&wildcard_cert));
        table.insert_subject("127.0.0.1", Arc::clone(&ip_cert));

        let router = Arc::new(SniCertRouter::with_table(table));
        let state = Arc::new(TlsIngressState::new(router).expect("tls ingress state"));

        let signer = AcmeSigner::generate(KeyAlgorithm::EcP256).expect("signer");
        let thumbprint: JwkThumbprint = signer.thumbprint().clone();
        let token = ChallengeToken::try_new("abcdefghijklmnopqrstuvwxyz012345").expect("token");
        let ka = format!("{token}.{thumbprint}");

        state
            .apply_challenge(
                "alpn-1",
                &ChallengeOp::UpsertTlsAlpn01 {
                    subject: "acme.example.org".to_owned(),
                    token: token.as_str().to_owned(),
                    key_authorization: ka,
                    ttl_secs: 60,
                },
            )
            .await
            .expect("alpn upsert");

        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let addr = listener.local_addr().expect("local addr");

        let state_srv = Arc::clone(&state);
        let server_task = tokio::spawn(async move {
            for _ in 0..3 {
                let (tcp, _) = listener.accept().await.expect("accept");
                let mut tls = state_srv.accept_tls(tcp).await.expect("accept tls");
                let mut buf = [0u8; 4];
                let n = tls.read(&mut buf).await.expect("read");
                tls.write_all(&buf[..n]).await.expect("write");
                tls.shutdown().await.expect("shutdown");
            }
        });

        // Handshake A: wildcard SNI -> h2 ALPN
        let connector = TlsConnector::from(client_config(vec![b"h2".to_vec()]));
        let stream = TcpStream::connect(addr).await.expect("connect");
        let mut tls = connector
            .connect(
                ServerName::try_from("sub.example.com").expect("sni"),
                stream,
            )
            .await
            .expect("wildcard handshake");
        let peer_cert = tls
            .get_ref()
            .1
            .peer_certificates()
            .expect("certs")
            .first()
            .expect("leaf")
            .clone();
        assert_eq!(peer_cert, wildcard_cert.cert[0]);
        tls.write_all(b"ping").await.expect("write");
        let mut resp = [0u8; 4];
        tls.read_exact(&mut resp).await.expect("read");
        assert_eq!(&resp, b"ping");

        // Handshake B: IP without SNI -> ip_cert
        let stream = TcpStream::connect(addr).await.expect("connect");
        let mut tls = connector
            .connect(
                ServerName::IpAddress(IpAddr::V4(Ipv4Addr::LOCALHOST).into()),
                stream,
            )
            .await
            .expect("ip handshake");
        let peer_cert = tls
            .get_ref()
            .1
            .peer_certificates()
            .expect("certs")
            .first()
            .expect("leaf")
            .clone();
        assert_eq!(peer_cert, ip_cert.cert[0]);
        tls.write_all(b"pong").await.expect("write");
        tls.read_exact(&mut resp).await.expect("read");
        assert_eq!(&resp, b"pong");

        // Handshake C: acme-tls/1 ALPN -> challenge cert (different from wildcard/exact)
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
        state.shutdown().await;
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

    fn make_mldsa65_cert(san: &str) -> Arc<CertifiedKey> {
        let mut params = rcgen::CertificateParams::new(vec![san.to_owned()]).unwrap();
        params.key_usages = vec![rcgen::KeyUsagePurpose::DigitalSignature];
        params.extended_key_usages = vec![rcgen::ExtendedKeyUsagePurpose::ServerAuth];
        let key = rcgen::KeyPair::generate_for(&rcgen::PKCS_ML_DSA_65).unwrap();
        let cert = params.self_signed(&key).unwrap();
        certified_key_from_pem_strs(&cert.pem(), &key.serialize_pem()).unwrap()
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
        let sni_ec = make_cert("dual.example.com");
        let sni_pq = make_mldsa65_cert("dual.example.com");
        let ip_ec = make_cert("127.0.0.1");
        let ip_pq = make_mldsa65_cert("127.0.0.1");

        let mut table = CertRoutingTable::new();
        table.insert_subject("dual.example.com", Arc::clone(&sni_ec));
        table.insert_subject("dual.example.com", Arc::clone(&sni_pq));
        table.insert_subject("127.0.0.1", Arc::clone(&ip_ec));
        table.insert_subject("127.0.0.1", Arc::clone(&ip_pq));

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
        assert_eq!(cls_kx, rustls::NamedGroup::secp384r1);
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
        assert_eq!(cls_ip_kx, rustls::NamedGroup::secp384r1);
        assert_eq!(
            tls.get_ref().1.peer_certificates().unwrap()[0],
            ip_ec.cert[0]
        );

        srv_task.await.unwrap();
        permissive_state.shutdown().await;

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
        strict_state.shutdown().await;
    }

    #[tokio::test]
    async fn tcp_tls12_or_classical_rejected_on_pq_only_slot_without_fallback_leak() {
        let pq_sni = make_mldsa65_cert("pq-only.example.com");
        let pq_ip = make_mldsa65_cert("127.0.0.1");
        let ec_fallback = make_cert("fallback.local");

        let mut table = CertRoutingTable::new().with_fallback(Some(ec_fallback));
        table.insert_subject("pq-only.example.com", pq_sni);
        table.insert_subject("127.0.0.1", pq_ip);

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
        state.shutdown().await;
    }
}
