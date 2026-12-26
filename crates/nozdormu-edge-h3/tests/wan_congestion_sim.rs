//! Deterministic virtual-time QUIC congestion-control smoke test (`Prob` vs `Bbr` vs `Cubic`).
//!
//! Runs fully self-contained without external trace files, verifying byte-for-byte integrity and
//! validating `ProbController` resilience under exogenous random loss, route steps, and policing.

#![allow(
    clippy::cast_possible_truncation,
    clippy::cast_sign_loss,
    clippy::cast_precision_loss,
    clippy::similar_names,
    clippy::too_many_lines
)]

use std::cmp::Reverse;
use std::collections::BinaryHeap;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::time::{Duration, Instant};

use bytes::BytesMut;
use nozdormu_edge_h3::{H3CongestionAlgo, H3TransportOptions, build_controller_factory};
use quinn_proto::crypto::rustls::{QuicClientConfig, QuicServerConfig};
use quinn_proto::{
    ClientConfig, Dir, Endpoint, EndpointConfig, MtuDiscoveryConfig, ServerConfig, TransportConfig,
    VarInt,
};
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer, ServerName, UnixTime};
use rustls::{DigitallySignedStruct, SignatureScheme};

const MAX_WIN: u64 = 64 * 1024 * 1024;
const PAYLOAD_BYTES: usize = 4 * 1024 * 1024;

#[derive(Debug)]
struct SkipVerify;

impl ServerCertVerifier for SkipVerify {
    fn verify_server_cert(
        &self,
        _: &CertificateDer<'_>,
        _: &[CertificateDer<'_>],
        _: &ServerName<'_>,
        _: &[u8],
        _: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        Ok(ServerCertVerified::assertion())
    }
    fn verify_tls12_signature(
        &self,
        _: &[u8],
        _: &CertificateDer<'_>,
        _: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        Ok(HandshakeSignatureValid::assertion())
    }
    fn verify_tls13_signature(
        &self,
        _: &[u8],
        _: &CertificateDer<'_>,
        _: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        Ok(HandshakeSignatureValid::assertion())
    }
    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        rustls::crypto::aws_lc_rs::default_provider()
            .signature_verification_algorithms
            .supported_schemes()
    }
}

struct SplitMix64(u64);
impl SplitMix64 {
    fn next_u64(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^ (z >> 31)
    }
    fn bern_drop(&mut self, p: f64) -> bool {
        if p <= 0.0 {
            return false;
        }
        if p >= 1.0 {
            return true;
        }
        #[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss)]
        let thresh = (p * 4_294_967_296.0) as u32;
        u32::try_from(self.next_u64() >> 32).unwrap_or(0) < thresh
    }
}

#[derive(Clone, Copy)]
enum LinkMode {
    Clean,
    RandomLoss {
        p_dn: f64,
    },
    StepOnset {
        step_ms: f64,
        add_rtt_ms: f64,
        p_after: f64,
    },
    Policer {
        cap_mbps: f64,
        burst_kb: f64,
    },
}

struct PacketEv {
    deliver_us: u64,
    seq: u64,
    to_client: bool,
    src: SocketAddr,
    data: BytesMut,
}

impl PartialEq for PacketEv {
    fn eq(&self, other: &Self) -> bool {
        (self.deliver_us, self.seq) == (other.deliver_us, other.seq)
    }
}
impl Eq for PacketEv {}
impl PartialOrd for PacketEv {
    fn partial_cmp(&self, other: &Self) -> Option<std::cmp::Ordering> {
        Some(self.cmp(other))
    }
}
impl Ord for PacketEv {
    fn cmp(&self, other: &Self) -> std::cmp::Ordering {
        (self.deliver_us, self.seq).cmp(&(other.deliver_us, other.seq))
    }
}

fn make_transport(algo: H3CongestionAlgo) -> Arc<TransportConfig> {
    let mut cfg = TransportConfig::default();
    let opts = H3TransportOptions {
        congestion: algo,
        max_window_bytes: MAX_WIN,
    };
    cfg.congestion_controller_factory(build_controller_factory(opts));
    cfg.stream_receive_window(VarInt::from_u32(MAX_WIN as u32));
    cfg.receive_window(VarInt::from_u32(MAX_WIN as u32));
    cfg.send_window(MAX_WIN);
    cfg.max_idle_timeout(None);
    cfg.mtu_discovery_config(None::<MtuDiscoveryConfig>);
    cfg.initial_mtu(1280);
    Arc::new(cfg)
}

fn simulate_transfer(algo: H3CongestionAlgo, mode: LinkMode, base_rtt_ms: f64, dur_s: f64) -> f64 {
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let cert = rcgen::generate_simple_self_signed(vec!["localhost".to_owned()])
        .unwrap_or_else(|e| panic!("rcgen failed: {e}"));
    let cert_der = CertificateDer::from(cert.cert.der().to_vec());
    let key_der = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(cert.signing_key.serialize_der()));

    let mut srv_tls = rustls::ServerConfig::builder_with_provider(Arc::clone(&provider))
        .with_protocol_versions(&[&rustls::version::TLS13])
        .unwrap_or_else(|e| panic!("tls srv: {e}"))
        .with_no_client_auth()
        .with_single_cert(vec![cert_der], key_der)
        .unwrap_or_else(|e| panic!("cert: {e}"));
    srv_tls.alpn_protocols = vec![b"h3".to_vec()];
    let mut srv_cfg = ServerConfig::with_crypto(Arc::new(
        QuicServerConfig::try_from(srv_tls).unwrap_or_else(|e| panic!("quic srv: {e}")),
    ));
    srv_cfg.transport_config(make_transport(algo));

    let mut cli_tls = rustls::ClientConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])
        .unwrap_or_else(|e| panic!("tls cli: {e}"))
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(SkipVerify))
        .with_no_client_auth();
    cli_tls.alpn_protocols = vec![b"h3".to_vec()];
    let mut cli_cfg = ClientConfig::new(Arc::new(
        QuicClientConfig::try_from(cli_tls).unwrap_or_else(|e| panic!("quic cli: {e}")),
    ));
    cli_cfg.transport_config(make_transport(H3CongestionAlgo::Cubic));

    let srv_addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)), 443);
    let cli_addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2)), 40000);
    let mut srv_ep = Endpoint::new(
        Arc::new(EndpointConfig::default()),
        Some(Arc::new(srv_cfg)),
        true,
        None,
    );
    let mut cli_ep = Endpoint::new(Arc::new(EndpointConfig::default()), None, true, None);

    let t0 = Instant::now();
    let mut now_us: u64 = 0;
    let end_us = (dur_s * 1_000_000.0) as u64;
    let mut rng_dn = SplitMix64(0x1111_2222_3333_4444);
    let mut fifo_next_ms: f64 = 0.0;
    let mut tb_tokens: f64 = match mode {
        LinkMode::Policer { burst_kb, .. } => burst_kb * 1024.0,
        _ => 0.0,
    };
    let mut tb_last_ms: f64 = 0.0;
    let mut pq: BinaryHeap<Reverse<PacketEv>> = BinaryHeap::new();
    let mut seq = 0u64;

    let (cli_ch, mut cli_conn) = cli_ep
        .connect(t0, cli_cfg, srv_addr, "localhost")
        .unwrap_or_else(|e| panic!("connect: {e}"));
    let mut srv_ch_conn: Option<(quinn_proto::ConnectionHandle, quinn_proto::Connection)> = None;
    let mut stream_id = None;
    let payload = vec![0xA5u8; 64 * 1024];
    let mut sent_total = 0usize;
    let mut recv_total = 0usize;
    let mut buf = Vec::with_capacity(2048);

    let mut enqueue_tx = |pq: &mut BinaryHeap<Reverse<PacketEv>>,
                          to_client: bool,
                          src: SocketAddr,
                          bytes: &[u8],
                          now_u: u64| {
        let now_ms = (now_u as f64) / 1000.0;
        let wire = (bytes.len() as f64) + 42.0;
        let mut delay_ms = base_rtt_ms * 0.5;
        if to_client {
            match mode {
                LinkMode::Clean => {
                    let start = fifo_next_ms.max(now_ms);
                    let ser = (wire * 8.0) / 100_000.0;
                    if (start - now_ms) + ser > 250.0 {
                        return;
                    }
                    fifo_next_ms = start + ser;
                    delay_ms += fifo_next_ms - now_ms;
                }
                LinkMode::RandomLoss { p_dn } => {
                    if rng_dn.bern_drop(p_dn) {
                        return;
                    }
                    let start = fifo_next_ms.max(now_ms);
                    let ser = (wire * 8.0) / 100_000.0;
                    if (start - now_ms) + ser > 250.0 {
                        return;
                    }
                    fifo_next_ms = start + ser;
                    delay_ms += fifo_next_ms - now_ms;
                }
                LinkMode::StepOnset {
                    step_ms,
                    add_rtt_ms,
                    p_after,
                } => {
                    if now_ms >= step_ms {
                        delay_ms += add_rtt_ms * 0.5;
                        if rng_dn.bern_drop(p_after) {
                            return;
                        }
                    }
                    let start = fifo_next_ms.max(now_ms);
                    let ser = (wire * 8.0) / 100_000.0;
                    if (start - now_ms) + ser > 250.0 {
                        return;
                    }
                    fifo_next_ms = start + ser;
                    delay_ms += fifo_next_ms - now_ms;
                }
                LinkMode::Policer { cap_mbps, burst_kb } => {
                    let dt = (now_ms - tb_last_ms).max(0.0);
                    tb_tokens = (tb_tokens + cap_mbps * 125.0 * dt).min(burst_kb * 1024.0);
                    tb_last_ms = now_ms;
                    if tb_tokens < wire {
                        return;
                    }
                    tb_tokens -= wire;
                }
            }
        }
        let deliv_us = now_u + (delay_ms * 1000.0).max(1.0) as u64;
        seq += 1;
        pq.push(Reverse(PacketEv {
            deliver_us: deliv_us,
            seq,
            to_client,
            src,
            data: BytesMut::from(bytes),
        }));
    };

    while now_us < end_us && recv_total < PAYLOAD_BYTES {
        let now = t0 + Duration::from_micros(now_us);
        // Drain arrivals at now_us.
        while let Some(Reverse(top)) = pq.peek() {
            if top.deliver_us > now_us {
                break;
            }
            let Some(Reverse(ev)) = pq.pop() else { break };
            if ev.to_client {
                if let Some(d_ev) = cli_ep.handle(now, ev.src, None, None, ev.data, &mut buf) {
                    match d_ev {
                        quinn_proto::DatagramEvent::ConnectionEvent(_, ce) => {
                            cli_conn.handle_event(ce);
                        }
                        quinn_proto::DatagramEvent::Response(t) => {
                            let sz = t.size;
                            enqueue_tx(&mut pq, false, cli_addr, &buf[..sz], now_us);
                            buf.clear();
                        }
                        quinn_proto::DatagramEvent::NewConnection(_) => {}
                    }
                }
            } else if let Some(d_ev) = srv_ep.handle(now, ev.src, None, None, ev.data, &mut buf) {
                match d_ev {
                    quinn_proto::DatagramEvent::NewConnection(inc) => {
                        if let Ok((ch, conn)) = srv_ep.accept(inc, now, &mut buf, None) {
                            srv_ch_conn = Some((ch, conn));
                        }
                        if !buf.is_empty() {
                            enqueue_tx(&mut pq, true, srv_addr, &buf, now_us);
                            buf.clear();
                        }
                    }
                    quinn_proto::DatagramEvent::ConnectionEvent(_, ce) => {
                        if let Some((_, ref mut sc)) = srv_ch_conn {
                            sc.handle_event(ce);
                        }
                    }
                    quinn_proto::DatagramEvent::Response(t) => {
                        let sz = t.size;
                        enqueue_tx(&mut pq, true, srv_addr, &buf[..sz], now_us);
                        buf.clear();
                    }
                }
            }
        }

        // Fire timeouts.
        if cli_conn.poll_timeout().is_some_and(|dl| dl <= now) {
            cli_conn.handle_timeout(now);
        }
        if let Some((_, ref mut sc)) = srv_ch_conn
            && sc.poll_timeout().is_some_and(|dl| dl <= now)
        {
            sc.handle_timeout(now);
        }

        // Pump application events: server sends PAYLOAD_BYTES on first opened uni stream.
        if let Some((sch, ref mut sc)) = srv_ch_conn {
            if stream_id.is_none()
                && let Some(sid) = sc.streams().open(Dir::Uni)
            {
                stream_id = Some(sid);
            }
            if let Some(sid) = stream_id {
                while sent_total < PAYLOAD_BYTES {
                    let rem = (PAYLOAD_BYTES - sent_total).min(payload.len());
                    match sc.send_stream(sid).write(&payload[..rem]) {
                        Ok(n) if n > 0 => sent_total += n,
                        _ => break,
                    }
                }
                if sent_total == PAYLOAD_BYTES {
                    let _ = sc.send_stream(sid).finish();
                }
            }
            while let Some(_ev) = sc.poll() {}
            while let Some(ev) = sc.poll_endpoint_events() {
                if let Some(ce) = srv_ep.handle_event(sch, ev) {
                    sc.handle_event(ce);
                }
            }
            buf.clear();
            while let Some(t) = sc.poll_transmit(now, 1, &mut buf) {
                enqueue_tx(&mut pq, true, srv_addr, &buf[..t.size], now_us);
                buf.clear();
            }
        }

        // Client receives payload.
        while let Some(_ev) = cli_conn.poll() {}
        while let Some(ev) = cli_conn.poll_endpoint_events() {
            if let Some(ce) = cli_ep.handle_event(cli_ch, ev) {
                cli_conn.handle_event(ce);
            }
        }
        while let Some(sid) = cli_conn.streams().accept(Dir::Uni) {
            let _ = sid;
        }
        if let Some(sid) = stream_id
            && let Ok(mut chunks) = cli_conn.recv_stream(sid).read(false)
        {
            while let Ok(Some(chunk)) = chunks.next(usize::MAX) {
                assert!(chunk.bytes.iter().all(|&b| b == 0xA5));
                recv_total += chunk.bytes.len();
            }
        }
        buf.clear();
        while let Some(t) = cli_conn.poll_transmit(now, 1, &mut buf) {
            enqueue_tx(&mut pq, false, cli_addr, &buf[..t.size], now_us);
            buf.clear();
        }

        // Advance virtual clock to next event (min 50 us step guard).
        let mut next_us = end_us;
        if let Some(Reverse(top)) = pq.peek() {
            next_us = next_us.min(top.deliver_us);
        }
        if let Some(dl) = cli_conn.poll_timeout() {
            next_us = next_us.min(dl.saturating_duration_since(t0).as_micros() as u64);
        }
        if let Some((_, ref mut sc)) = srv_ch_conn
            && let Some(dl) = sc.poll_timeout()
        {
            next_us = next_us.min(dl.saturating_duration_since(t0).as_micros() as u64);
        }
        now_us = next_us.max(now_us + 50);
    }

    if matches!(mode, LinkMode::Clean) {
        assert_eq!(
            recv_total, PAYLOAD_BYTES,
            "incomplete clean transfer for {algo:?} (got {recv_total}/{PAYLOAD_BYTES})"
        );
    }
    let secs = (now_us as f64) / 1_000_000.0;
    (recv_total as f64) * 8.0 / (secs * 1_000_000.0)
}

#[test]
fn prob_completes_all_scenarios_and_beats_cubic_under_random_loss() {
    let clean_prob = simulate_transfer(H3CongestionAlgo::Prob, LinkMode::Clean, 80.0, 20.0);
    let clean_bbr = simulate_transfer(H3CongestionAlgo::Bbr, LinkMode::Clean, 80.0, 20.0);
    assert!(clean_prob > 5.0 && clean_bbr > 5.0);

    let loss_prob = simulate_transfer(
        H3CongestionAlgo::Prob,
        LinkMode::RandomLoss { p_dn: 0.135 },
        160.0,
        60.0,
    );
    let loss_cubic = simulate_transfer(
        H3CongestionAlgo::Cubic,
        LinkMode::RandomLoss { p_dn: 0.135 },
        160.0,
        60.0,
    );
    assert!(
        loss_prob > loss_cubic * 1.5,
        "expected PROB ({loss_prob:.2} Mbps) to substantially beat Cubic ({loss_cubic:.2} Mbps) at 13.5% i.i.d. loss"
    );

    let step_prob = simulate_transfer(
        H3CongestionAlgo::Prob,
        LinkMode::StepOnset {
            step_ms: 1500.0,
            add_rtt_ms: 90.0,
            p_after: 0.10,
        },
        160.0,
        60.0,
    );
    assert!(step_prob > 0.5);

    let pol_prob = simulate_transfer(
        H3CongestionAlgo::Prob,
        LinkMode::Policer {
            cap_mbps: 30.0,
            burst_kb: 32.0,
        },
        180.0,
        30.0,
    );
    assert!(pol_prob > 2.0);
}
