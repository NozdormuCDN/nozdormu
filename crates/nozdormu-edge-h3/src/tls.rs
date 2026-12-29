//! Pure-Rust `aws-lc-rs` QUIC TLS configuration backed by [`TlsIngressState`].

use std::net::IpAddr;
use std::sync::Arc;

use nozdormu_edge_tls::{SniCertRouter, TlsIngressState};
use nozdormu_proto::tls::provider_for_pqc_strict;
use rustls::server::{ClientHello, ResolvesServerCert};
use rustls::sign::CertifiedKey;

use crate::congestion::{H3TransportOptions, MAX_H3_MAX_WINDOW_BYTES, build_controller_factory};
use crate::error::H3Error;

// Cap server stream_receive_window to 2 MiB because `h3-quinn` uses ordered reads and
// `quinn-proto`'s Assembler aborts connections above `MAX_CHUNKS = 1024` out-of-order gaps.
const MAX_SAFE_QUINN_STREAM_RWND: u64 = 2 * 1024 * 1024;

#[derive(Debug)]
struct H3CertResolver {
    sni_router: Arc<SniCertRouter>,
    local_ip: Option<IpAddr>,
}

impl ResolvesServerCert for H3CertResolver {
    fn resolve(&self, client_hello: ClientHello<'_>) -> Option<Arc<CertifiedKey>> {
        self.sni_router.resolve_with_local_ip_and_schemes(
            client_hello.server_name(),
            self.local_ip,
            client_hello.signature_schemes(),
        )
    }
}

/// Builds a `quinn::ServerConfig` using `aws-lc-rs` (PQC-prioritized with classical fallback,
/// `pqc_strict = false`), TLS 1.3, ALPN `["h3"]`, default [`H3TransportOptions`], and the shared
/// [`TlsIngressState`] certificate router so hot-reloaded certificates take effect immediately.
///
/// # Errors
///
/// Returns [`H3Error`] if constructing the underlying `rustls` or QUIC server configuration fails.
pub fn build_quic_server_config(
    tls_state: &TlsIngressState,
    local_ip: Option<IpAddr>,
) -> Result<quinn::ServerConfig, H3Error> {
    build_quic_server_config_with_options(tls_state, local_ip, false, H3TransportOptions::default())
}

/// Builds a `quinn::ServerConfig` using `aws-lc-rs` with configurable `pqc_strict` policy,
/// default [`H3TransportOptions`], TLS 1.3, ALPN `["h3"]`, and the shared [`TlsIngressState`].
///
/// # Errors
///
/// Returns [`H3Error`] if constructing the underlying `rustls` or QUIC server configuration fails.
pub fn build_quic_server_config_with_pqc(
    tls_state: &TlsIngressState,
    local_ip: Option<IpAddr>,
    pqc_strict: bool,
) -> Result<quinn::ServerConfig, H3Error> {
    build_quic_server_config_with_options(
        tls_state,
        local_ip,
        pqc_strict,
        H3TransportOptions::default(),
    )
}

/// Builds a `quinn::ServerConfig` using `aws-lc-rs` with explicit `pqc_strict` policy and
/// [`H3TransportOptions`] (congestion control algorithm + high-BDP flow-control windows).
///
/// # Errors
///
/// Returns [`H3Error`] if constructing the underlying `rustls` or QUIC server configuration fails.
pub fn build_quic_server_config_with_options(
    tls_state: &TlsIngressState,
    local_ip: Option<IpAddr>,
    pqc_strict: bool,
    options: H3TransportOptions,
) -> Result<quinn::ServerConfig, H3Error> {
    build_quic_server_config_with_router(
        Arc::clone(tls_state.sni_router()),
        local_ip,
        pqc_strict,
        options,
        &[],
    )
}

/// Builds a `quinn::ServerConfig` bound to a listener-scoped [`SniCertRouter`] and optional
/// explicit ALPN list (defaults to `["h3"]`).
///
/// # Errors
///
/// Returns [`H3Error`] if constructing the underlying `rustls` or QUIC server configuration fails.
pub fn build_quic_server_config_with_router(
    sni_router: Arc<SniCertRouter>,
    local_ip: Option<IpAddr>,
    pqc_strict: bool,
    options: H3TransportOptions,
    alpn_protocols: &[String],
) -> Result<quinn::ServerConfig, H3Error> {
    let resolver = Arc::new(H3CertResolver {
        sni_router,
        local_ip,
    });

    let mut tls_config =
        rustls::ServerConfig::builder_with_provider(provider_for_pqc_strict(pqc_strict))
            .with_protocol_versions(&[&rustls::version::TLS13])?
            .with_no_client_auth()
            .with_cert_resolver(resolver);
    tls_config.alpn_protocols = if alpn_protocols.is_empty() {
        vec![b"h3".to_vec()]
    } else {
        alpn_protocols
            .iter()
            .map(|p| p.as_bytes().to_vec())
            .collect()
    };
    tls_config.max_early_data_size = 0;

    let quic_crypto = quinn::crypto::rustls::QuicServerConfig::try_from(tls_config)?;
    let mut server_config = quinn::ServerConfig::with_crypto(Arc::new(quic_crypto));

    let max_window = options
        .max_window_bytes
        .clamp(65_536, MAX_H3_MAX_WINDOW_BYTES);
    let stream_rwnd = (max_window / 4).clamp(1_250_000, MAX_SAFE_QUINN_STREAM_RWND);
    let mut transport = quinn::TransportConfig::default();
    transport.max_concurrent_bidi_streams(128u32.into());
    transport.max_concurrent_uni_streams(32u32.into());
    if let Ok(idle) = quinn::IdleTimeout::try_from(std::time::Duration::from_secs(30)) {
        transport.max_idle_timeout(Some(idle));
    }
    if let Ok(v) = quinn::VarInt::from_u64(stream_rwnd) {
        transport.stream_receive_window(v);
    }
    if let Ok(v) = quinn::VarInt::from_u64(max_window.saturating_mul(2)) {
        transport.receive_window(v);
    }
    transport.send_window(max_window);
    transport.congestion_controller_factory(build_controller_factory(options));
    server_config.transport_config(Arc::new(transport));

    Ok(server_config)
}
