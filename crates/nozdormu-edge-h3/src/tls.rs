//! Pure-Rust `aws-lc-rs` QUIC TLS configuration backed by [`TlsIngressState`].

use std::net::IpAddr;
use std::sync::Arc;

use nozdormu_edge_tls::{SniCertRouter, TlsIngressState, edge_ingress_provider};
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
    build_quic_server_config_pair_with_router(
        sni_router,
        local_ip,
        pqc_strict,
        options,
        alpn_protocols,
    )
    .map(|(cfg, _, _)| cfg)
}

#[inline]
pub(crate) fn compute_loopback_udp_payload(lo_mtu: usize) -> (u16, u16) {
    let v4 = u16::try_from(lo_mtu.saturating_sub(28).clamp(1200, 64_512)).unwrap_or(1200);
    let v6 = u16::try_from(lo_mtu.saturating_sub(48).clamp(1200, 64_512)).unwrap_or(1200);
    (v4, v6)
}

fn read_loopback_mtu() -> usize {
    #[cfg(target_os = "linux")]
    if let Ok(text) = std::fs::read_to_string("/sys/class/net/lo/mtu")
        && let Ok(mtu) = text.trim().parse::<usize>()
        && mtu >= 1280
    {
        return mtu;
    }
    65_536
}

fn build_quic_transport_config(
    options: H3TransportOptions,
    initial_mtu: Option<u16>,
    upper_bound_mtu: u16,
) -> quinn::TransportConfig {
    let max_window = options
        .max_window_bytes
        .clamp(65_536, MAX_H3_MAX_WINDOW_BYTES);
    let stream_rwnd = (max_window / 4).clamp(1_250_000, MAX_SAFE_QUINN_STREAM_RWND);
    let mut transport = quinn::TransportConfig::default();
    transport.max_concurrent_bidi_streams(512u32.into());
    transport.max_concurrent_uni_streams(32u32.into());
    transport.send_fairness(false);
    transport.initial_rtt(std::time::Duration::from_millis(10));
    if let Some(mtu) = initial_mtu {
        transport.initial_mtu(mtu);
    }
    if initial_mtu == Some(upper_bound_mtu) {
        transport.mtu_discovery_config(None);
    } else {
        let mut mtud = quinn::MtuDiscoveryConfig::default();
        mtud.upper_bound(upper_bound_mtu);
        mtud.minimum_change(64);
        transport.mtu_discovery_config(Some(mtud));
    }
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
    let cc_factory: Arc<dyn quinn::congestion::ControllerFactory + Send + Sync + 'static> =
        match options.congestion {
            crate::congestion::H3CongestionAlgo::Prob => Arc::new(
                crate::congestion::ProbConfig::default()
                    .with_max_window(max_window)
                    .with_initial_window_packets(32),
            ),
            crate::congestion::H3CongestionAlgo::Cubic => {
                let mut cubic = quinn::congestion::CubicConfig::default();
                cubic.initial_window(max_window.min(4 * 1024 * 1024));
                Arc::new(cubic)
            }
            crate::congestion::H3CongestionAlgo::NewReno => {
                let mut reno = quinn::congestion::NewRenoConfig::default();
                reno.initial_window(max_window.min(4 * 1024 * 1024));
                Arc::new(reno)
            }
            crate::congestion::H3CongestionAlgo::Bbr => build_controller_factory(options),
        };
    transport.congestion_controller_factory(cc_factory);
    transport
}

/// Builds the standard WAN `quinn::ServerConfig` (`initial_mtu = 1200`) plus loopback IPv4/IPv6
/// `quinn_proto::ServerConfig`s sized directly from `/sys/class/net/lo/mtu` (avoiding black-hole
/// fallback to `1200` on `lo_mtu = 1500` hosts while keeping `64_512` on `lo_mtu = 65536`).
///
/// # Errors
///
/// Returns [`H3Error`] if constructing the underlying `rustls` or QUIC server configuration fails.
pub(crate) fn build_quic_server_config_pair_with_router(
    sni_router: Arc<SniCertRouter>,
    local_ip: Option<IpAddr>,
    pqc_strict: bool,
    options: H3TransportOptions,
    alpn_protocols: &[String],
) -> Result<
    (
        quinn::ServerConfig,
        Arc<quinn_proto::ServerConfig>,
        Arc<quinn_proto::ServerConfig>,
    ),
    H3Error,
> {
    let resolver = Arc::new(H3CertResolver {
        sni_router,
        local_ip,
    });

    let mut tls_config =
        rustls::ServerConfig::builder_with_provider(edge_ingress_provider(pqc_strict))
            .with_protocol_versions(&[&rustls::version::TLS13])?
            .with_no_client_auth()
            .with_cert_resolver(resolver);
    tls_config.ignore_client_order = true;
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
    let strict_crypto: Arc<dyn quinn_proto::crypto::ServerConfig> =
        Arc::new(StrictRfc9001QuicServerConfig(Arc::new(quic_crypto)));

    let (lo_v4_mtu, lo_v6_mtu) = compute_loopback_udp_payload(read_loopback_mtu());

    let mut wan_cfg = quinn::ServerConfig::with_crypto(Arc::clone(&strict_crypto));
    wan_cfg.transport_config(Arc::new(build_quic_transport_config(options, None, 64_512)));

    let mut lo_v4_cfg = quinn_proto::ServerConfig::with_crypto(Arc::clone(&strict_crypto));
    lo_v4_cfg.transport_config(Arc::new(build_quic_transport_config(
        options,
        Some(lo_v4_mtu),
        lo_v4_mtu,
    )));

    let mut lo_v6_cfg = quinn_proto::ServerConfig::with_crypto(strict_crypto);
    lo_v6_cfg.transport_config(Arc::new(build_quic_transport_config(
        options,
        Some(lo_v6_mtu),
        lo_v6_mtu,
    )));

    Ok((wan_cfg, Arc::new(lo_v4_cfg), Arc::new(lo_v6_cfg)))
}

/// Thin wrapper enforcing RFC 9001 §8.2: QUIC v1 `ClientHello` messages MUST carry the finalized
/// `quic_transport_parameters` extension (`0x0039`), never falling back to draft `0xffa5`.
struct StrictRfc9001QuicServerConfig(Arc<quinn::crypto::rustls::QuicServerConfig>);

impl quinn_proto::crypto::ServerConfig for StrictRfc9001QuicServerConfig {
    fn initial_keys(
        &self,
        version: u32,
        dst_cid: &quinn_proto::ConnectionId,
    ) -> Result<quinn_proto::crypto::Keys, quinn_proto::crypto::UnsupportedVersion> {
        self.0.initial_keys(version, dst_cid)
    }

    fn retry_tag(
        &self,
        version: u32,
        orig_dst_cid: &quinn_proto::ConnectionId,
        packet: &[u8],
    ) -> [u8; 16] {
        self.0.retry_tag(version, orig_dst_cid, packet)
    }

    fn start_session(
        self: Arc<Self>,
        version: u32,
        params: &quinn_proto::transport_parameters::TransportParameters,
    ) -> Box<dyn quinn_proto::crypto::Session> {
        let enforce_v1_tp = !matches!(version, 0xff00_001d..=0xff00_0020);
        let inner = Arc::clone(&self.0).start_session(version, params);
        Box::new(StrictRfc9001TlsSession {
            inner,
            enforce_v1_tp,
            ch_checked: !enforce_v1_tp,
            ch_buf: Vec::new(),
        })
    }
}

struct StrictRfc9001TlsSession {
    inner: Box<dyn quinn_proto::crypto::Session>,
    enforce_v1_tp: bool,
    ch_checked: bool,
    ch_buf: Vec<u8>,
}

const MAX_CLIENT_HELLO_INSPECT_BYTES: usize = 65_536;
const TLS_EXT_QUIC_TRANSPORT_PARAMS_V1: u16 = 0x0039;
const TLS_ALERT_MISSING_EXTENSION: u8 = 0x6d;

/// Returns `Some(true)` if `ch_msg` is a complete TLS `ClientHello` lacking extension `0x0039`,
/// `Some(false)` if `0x0039` is present, or `None` if malformed (deferring to `rustls`).
fn client_hello_missing_v1_transport_params(ch_msg: &[u8]) -> Option<bool> {
    if ch_msg.len() < 4 || ch_msg[0] != 0x01 {
        return None;
    }
    let msg_len =
        (usize::from(ch_msg[1]) << 16) | (usize::from(ch_msg[2]) << 8) | usize::from(ch_msg[3]);
    let body = ch_msg.get(4..4usize.checked_add(msg_len)?)?;
    // legacy_version (2B) + random (32B)
    let mut pos = 34usize;
    let sid_len = usize::from(*body.get(pos)?);
    pos = pos.checked_add(1)?.checked_add(sid_len)?;
    let suites_hi = *body.get(pos)?;
    let suites_lo = *body.get(pos.checked_add(1)?)?;
    let suites_len = usize::from(u16::from_be_bytes([suites_hi, suites_lo]));
    pos = pos.checked_add(2)?.checked_add(suites_len)?;
    let comp_len = usize::from(*body.get(pos)?);
    pos = pos.checked_add(1)?.checked_add(comp_len)?;
    if pos == body.len() {
        return Some(true);
    }
    let exts_hi = *body.get(pos)?;
    let exts_lo = *body.get(pos.checked_add(1)?)?;
    let exts_len = usize::from(u16::from_be_bytes([exts_hi, exts_lo]));
    pos = pos.checked_add(2)?;
    let exts_end = pos.checked_add(exts_len)?;
    if exts_end != body.len() {
        return None;
    }
    let exts = &body[pos..exts_end];
    let mut epos = 0usize;
    let mut found_v1 = false;
    while epos < exts.len() {
        let type_hi = *exts.get(epos)?;
        let type_lo = *exts.get(epos.checked_add(1)?)?;
        let len_hi = *exts.get(epos.checked_add(2)?)?;
        let len_lo = *exts.get(epos.checked_add(3)?)?;
        let ext_type = u16::from_be_bytes([type_hi, type_lo]);
        let elen = usize::from(u16::from_be_bytes([len_hi, len_lo]));
        let next = epos.checked_add(4)?.checked_add(elen)?;
        if next > exts.len() {
            return None;
        }
        if ext_type == TLS_EXT_QUIC_TRANSPORT_PARAMS_V1 {
            found_v1 = true;
            break;
        }
        epos = next;
    }
    Some(!found_v1)
}

impl quinn_proto::crypto::Session for StrictRfc9001TlsSession {
    fn initial_keys(
        &self,
        dst_cid: &quinn_proto::ConnectionId,
        side: quinn_proto::Side,
    ) -> quinn_proto::crypto::Keys {
        self.inner.initial_keys(dst_cid, side)
    }

    fn handshake_data(&self) -> Option<Box<dyn std::any::Any>> {
        self.inner.handshake_data()
    }

    fn peer_identity(&self) -> Option<Box<dyn std::any::Any>> {
        self.inner.peer_identity()
    }

    fn early_crypto(
        &self,
    ) -> Option<(
        Box<dyn quinn_proto::crypto::HeaderKey>,
        Box<dyn quinn_proto::crypto::PacketKey>,
    )> {
        self.inner.early_crypto()
    }

    fn early_data_accepted(&self) -> Option<bool> {
        self.inner.early_data_accepted()
    }

    fn is_handshaking(&self) -> bool {
        self.inner.is_handshaking()
    }

    fn read_handshake(&mut self, buf: &[u8]) -> Result<bool, quinn_proto::TransportError> {
        if self.enforce_v1_tp && !self.ch_checked {
            let inspect: Option<&[u8]> = if self.ch_buf.is_empty() {
                if buf.is_empty() {
                    None
                } else if buf[0] != 0x01 {
                    self.ch_checked = true;
                    None
                } else if buf.len() >= 4 {
                    let msg_len = (usize::from(buf[1]) << 16)
                        | (usize::from(buf[2]) << 8)
                        | usize::from(buf[3]);
                    let total = 4usize.saturating_add(msg_len);
                    if total > MAX_CLIENT_HELLO_INSPECT_BYTES {
                        self.ch_checked = true;
                        None
                    } else if buf.len() >= total {
                        Some(&buf[..total])
                    } else {
                        self.ch_buf.extend_from_slice(buf);
                        None
                    }
                } else {
                    self.ch_buf.extend_from_slice(buf);
                    None
                }
            } else if self.ch_buf.len().saturating_add(buf.len()) > MAX_CLIENT_HELLO_INSPECT_BYTES {
                self.ch_checked = true;
                self.ch_buf = Vec::new();
                None
            } else {
                self.ch_buf.extend_from_slice(buf);
                if self.ch_buf[0] != 0x01 {
                    self.ch_checked = true;
                    self.ch_buf = Vec::new();
                    None
                } else if self.ch_buf.len() >= 4 {
                    let msg_len = (usize::from(self.ch_buf[1]) << 16)
                        | (usize::from(self.ch_buf[2]) << 8)
                        | usize::from(self.ch_buf[3]);
                    let total = 4usize.saturating_add(msg_len);
                    if total > MAX_CLIENT_HELLO_INSPECT_BYTES {
                        self.ch_checked = true;
                        self.ch_buf = Vec::new();
                        None
                    } else if self.ch_buf.len() >= total {
                        Some(&self.ch_buf[..total])
                    } else {
                        None
                    }
                } else {
                    None
                }
            };
            if let Some(ch_msg) = inspect {
                let missing = client_hello_missing_v1_transport_params(ch_msg);
                self.ch_checked = true;
                self.ch_buf = Vec::new();
                if missing == Some(true) {
                    return Err(quinn_proto::TransportError {
                        code: quinn_proto::TransportErrorCode::crypto(TLS_ALERT_MISSING_EXTENSION),
                        frame: None,
                        reason: "missing quic_transport_parameters extension".to_owned(),
                    });
                }
            }
        }
        self.inner.read_handshake(buf)
    }

    fn transport_parameters(
        &self,
    ) -> Result<
        Option<quinn_proto::transport_parameters::TransportParameters>,
        quinn_proto::TransportError,
    > {
        self.inner.transport_parameters()
    }

    fn write_handshake(&mut self, buf: &mut Vec<u8>) -> Option<quinn_proto::crypto::Keys> {
        self.inner.write_handshake(buf)
    }

    fn next_1rtt_keys(
        &mut self,
    ) -> Option<quinn_proto::crypto::KeyPair<Box<dyn quinn_proto::crypto::PacketKey>>> {
        self.inner.next_1rtt_keys()
    }

    fn is_valid_retry(
        &self,
        orig_dst_cid: &quinn_proto::ConnectionId,
        header: &[u8],
        payload: &[u8],
    ) -> bool {
        self.inner.is_valid_retry(orig_dst_cid, header, payload)
    }

    fn export_keying_material(
        &self,
        output: &mut [u8],
        label: &[u8],
        context: &[u8],
    ) -> Result<(), quinn_proto::crypto::ExportKeyingMaterialError> {
        self.inner.export_keying_material(output, label, context)
    }
}

#[cfg(test)]
mod tests {
    use super::client_hello_missing_v1_transport_params;

    fn build_client_hello(exts: &[(u16, &[u8])]) -> Vec<u8> {
        let mut body = Vec::new();
        body.extend_from_slice(&[0x03, 0x03]); // legacy_version
        body.extend_from_slice(&[0u8; 32]); // random
        body.push(0); // session_id len
        body.extend_from_slice(&[0x00, 0x02, 0x13, 0x01]); // cipher_suites
        body.extend_from_slice(&[0x01, 0x00]); // compression_methods
        let mut ext_bytes = Vec::new();
        for &(ext_type, val) in exts {
            ext_bytes.extend_from_slice(&ext_type.to_be_bytes());
            ext_bytes.extend_from_slice(&u16::try_from(val.len()).unwrap_or(0).to_be_bytes());
            ext_bytes.extend_from_slice(val);
        }
        body.extend_from_slice(&u16::try_from(ext_bytes.len()).unwrap_or(0).to_be_bytes());
        body.extend_from_slice(&ext_bytes);

        let mut msg = Vec::with_capacity(4 + body.len());
        msg.push(0x01);
        let len_bytes = u32::try_from(body.len()).unwrap_or(0).to_be_bytes();
        msg.extend_from_slice(&len_bytes[1..4]);
        msg.extend_from_slice(&body);
        msg
    }

    #[test]
    fn rejects_draft_only_transport_params_and_accepts_v1() {
        let draft_only = build_client_hello(&[(0xffa5, b"\x01\x02")]);
        assert_eq!(
            client_hello_missing_v1_transport_params(&draft_only),
            Some(true)
        );

        let with_v1 = build_client_hello(&[(0x0039, b"\x01\x02")]);
        assert_eq!(
            client_hello_missing_v1_transport_params(&with_v1),
            Some(false)
        );

        let both = build_client_hello(&[(0xffa5, b""), (0x0039, b"")]);
        assert_eq!(client_hello_missing_v1_transport_params(&both), Some(false));

        let no_exts = build_client_hello(&[]);
        assert_eq!(
            client_hello_missing_v1_transport_params(&no_exts),
            Some(true)
        );
    }

    #[test]
    fn loopback_udp_payload_respects_interface_mtu() {
        assert_eq!(super::compute_loopback_udp_payload(1500), (1472, 1452));
        assert_eq!(
            super::compute_loopback_udp_payload(65_536),
            (64_512, 64_512)
        );
        assert_eq!(super::compute_loopback_udp_payload(1200), (1200, 1200));
    }
}
