//! Deterministic 29-case real-WAN QUIC congestion-control benchmark (`Prob` vs `Bbr` vs `Cubic`).
//!
//! Usage:
//!   cargo run --release -p nozdormu-edge-h3 --example `wan_baseline_bench` -- \
//!     `/home/ric/dev/NozdormuCDN/SSCP/test/wan_baseline/traces` --out `<dir>`

#![allow(
    clippy::cast_possible_truncation,
    clippy::cast_sign_loss,
    clippy::cast_precision_loss,
    clippy::similar_names,
    clippy::too_many_lines
)]

use std::cmp::Reverse;
use std::collections::BinaryHeap;
use std::fmt::Write as _;
use std::fs;
use std::io::{self, Write as _};
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, Instant};

use bytes::BytesMut;
use nozdormu_edge_h3::{H3CongestionAlgo, H3TransportOptions, build_controller_factory};
use quinn_proto::crypto::rustls::{QuicClientConfig, QuicServerConfig};
use quinn_proto::{
    ClientConfig, Connection, ConnectionHandle, DatagramEvent, Dir, Endpoint, EndpointConfig,
    MtuDiscoveryConfig, ServerConfig, StreamId, TransportConfig, VarInt,
};
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer, ServerName, UnixTime};
use rustls::{DigitallySignedStruct, SignatureScheme};
use serde_json::json;

const MAX_WIN: u64 = 64 * 1024 * 1024;
const INITIAL_MTU: u16 = 1280;
const WIRE_OVERHEAD: f64 = 42.0;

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

#[derive(Clone)]
struct SplitMix64(u64);
impl SplitMix64 {
    fn new(seed: u64) -> Self {
        let mut s = Self(if seed == 0 {
            0x9E37_79B9_7F4A_7C15
        } else {
            seed
        });
        let _ = s.next_u64();
        s
    }
    fn next_u64(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^ (z >> 31)
    }
    #[allow(clippy::cast_precision_loss)]
    fn u01_open(&mut self) -> f64 {
        let v = self.next_u64() >> 11;
        ((v as f64) + 0.5) * (1.0 / 9_007_199_254_740_992.0)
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

#[derive(Clone)]
struct TraceSlot {
    t_ms: f64,
    dn_ms: f64,
    up_ms: f64,
    p_dn: f64,
    p_up: f64,
    blk_dn: bool,
    blk_up: bool,
}

#[derive(Clone)]
struct TraceData {
    slots: Vec<TraceSlot>,
    span_ms: f64,
    seed: u64,
    tau_b_ms: f64,
    p_b: f64,
    p_g: f64,
}

fn parse_header_f64(line: &str, key: &str) -> Option<f64> {
    let pos = line.find(key)?;
    let rest = &line[pos + key.len()..];
    let tok = rest.split_whitespace().next()?;
    tok.parse().ok()
}

fn load_trace(path: &Path) -> Result<TraceData, String> {
    let raw = fs::read_to_string(path).map_err(|e| format!("read {}: {e}", path.display()))?;
    let mut seed = 0x9E37_79B9_7F4A_7C15_u64;
    let mut tau_b_ms = 0.0;
    let mut p_b = 0.85;
    let mut p_g = 0.01;
    let mut slots = Vec::with_capacity(4096);

    for line in raw.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        if trimmed.starts_with('#') {
            if let Some(pos) = trimmed.find("seed=0x") {
                let hex = trimmed[pos + 7..].split_whitespace().next().unwrap_or("");
                if let Ok(v) = u64::from_str_radix(hex, 16) {
                    seed = v;
                }
            }
            if let Some(v) = parse_header_f64(trimmed, "tau_b_ms=") {
                tau_b_ms = v;
            }
            if let Some(v) = parse_header_f64(trimmed, "p_b=") {
                p_b = v;
            }
            if let Some(v) = parse_header_f64(trimmed, "p_g=") {
                p_g = v;
            }
            continue;
        }
        if trimmed.starts_with("t_ms,") {
            continue;
        }
        let mut it = trimmed.split(',');
        let (Some(t_ms), Some(dn_ms), Some(up_ms), Some(p_dn), Some(p_up), Some(bd), Some(bu)) = (
            it.next().and_then(|s| s.parse::<f64>().ok()),
            it.next().and_then(|s| s.parse::<f64>().ok()),
            it.next().and_then(|s| s.parse::<f64>().ok()),
            it.next().and_then(|s| s.parse::<f64>().ok()),
            it.next().and_then(|s| s.parse::<f64>().ok()),
            it.next().and_then(|s| s.parse::<i32>().ok()),
            it.next().and_then(|s| s.parse::<i32>().ok()),
        ) else {
            continue;
        };
        slots.push(TraceSlot {
            t_ms,
            dn_ms: dn_ms.max(0.0),
            up_ms: up_ms.max(0.0),
            p_dn,
            p_up,
            blk_dn: bd != 0,
            blk_up: bu != 0,
        });
    }
    if slots.len() < 2 {
        return Err(format!("trace {} has too few slots", path.display()));
    }
    #[allow(clippy::cast_precision_loss)]
    let mut dt_est = (slots[slots.len() - 1].t_ms - slots[0].t_ms) / ((slots.len() - 1) as f64);
    if dt_est <= 0.0 {
        dt_est = 50.0;
    }
    let span_ms = (slots[slots.len() - 1].t_ms - slots[0].t_ms) + dt_est;
    Ok(TraceData {
        slots,
        span_ms,
        seed,
        tau_b_ms,
        p_b,
        p_g,
    })
}

#[derive(Clone, Copy)]
enum BnMode {
    None,
    Fifo { cap_mbps: f64, max_q_ms: f64 },
    Policer { cap_mbps: f64, burst_kb: f64 },
}

struct CtmcGe {
    enabled: bool,
    tau_b_ms: f64,
    p_b: f64,
    p_g: f64,
    inited: bool,
    bad: bool,
    next_trans_ms: f64,
    rng: SplitMix64,
}

impl CtmcGe {
    fn new(seed: u64, enabled: bool, tau_b_ms: f64, p_b: f64, p_g: f64) -> Self {
        Self {
            enabled: enabled && tau_b_ms > 0.0 && p_b > p_g,
            tau_b_ms,
            p_b,
            p_g,
            inited: false,
            bad: false,
            next_trans_ms: 0.0,
            rng: SplitMix64::new(seed),
        }
    }

    fn prob_at(&mut self, now_ms: f64, p_bar: f64) -> f64 {
        if !self.enabled || p_bar <= self.p_g || p_bar >= self.p_b {
            return p_bar;
        }
        let pi_b = (p_bar - self.p_g) / (self.p_b - self.p_g);
        if pi_b <= 1e-6 || pi_b >= 1.0 - 1e-6 {
            return p_bar;
        }
        let tau_b = self.tau_b_ms;
        let tau_g = tau_b * (1.0 - pi_b) / pi_b;
        if !self.inited {
            self.inited = true;
            self.bad = self.rng.u01_open() < pi_b;
            let mean_h = if self.bad { tau_b } else { tau_g };
            self.next_trans_ms = now_ms - mean_h * self.rng.u01_open().ln();
        }
        let mut guard = 0u32;
        while now_ms >= self.next_trans_ms && guard < 10_000 {
            self.bad = !self.bad;
            let mean_h = if self.bad { tau_b } else { tau_g };
            self.next_trans_ms += -mean_h * self.rng.u01_open().ln();
            guard += 1;
        }
        if guard >= 10_000 {
            self.bad = self.rng.u01_open() < pi_b;
            let mean_h = if self.bad { tau_b } else { tau_g };
            self.next_trans_ms = now_ms - mean_h * self.rng.u01_open().ln();
        }
        if self.bad { self.p_b } else { self.p_g }
    }
}

struct DirChannel {
    pkt_rng: SplitMix64,
    ge: CtmcGe,
    cursor: usize,
    bn: BnMode,
    next_tx_ms: f64,
    tb_tokens: f64,
    tb_last_ms: f64,
    tx_bytes: u64,
    q_drops: u64,
}

impl DirChannel {
    fn new(pkt_seed: u64, ge: CtmcGe, bn: BnMode) -> Self {
        let burst = match bn {
            BnMode::Policer { burst_kb, .. } => burst_kb * 1024.0,
            _ => 0.0,
        };
        Self {
            pkt_rng: SplitMix64::new(pkt_seed),
            ge,
            cursor: 0,
            bn,
            next_tx_ms: 0.0,
            tb_tokens: burst,
            tb_last_ms: 0.0,
            tx_bytes: 0,
            q_drops: 0,
        }
    }

    fn queue_ms(&self, now_ms: f64) -> f64 {
        match self.bn {
            BnMode::Fifo { .. } => (self.next_tx_ms - now_ms).max(0.0),
            BnMode::None | BnMode::Policer { .. } => 0.0,
        }
    }

    fn transmit(
        &mut self,
        trace: Option<&TraceData>,
        is_dn: bool,
        base_rtt_ms: f64,
        now_ms: f64,
        wire_bytes: f64,
    ) -> Option<f64> {
        #[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss)]
        {
            self.tx_bytes = self.tx_bytes.saturating_add(wire_bytes as u64);
        }
        let mut prop_ms = base_rtt_ms * 0.5;
        if let Some(tr) = trace {
            let mut t_rel = now_ms;
            if tr.span_ms > 0.0 && t_rel >= tr.span_ms {
                t_rel %= tr.span_ms;
            }
            t_rel += tr.slots[0].t_ms;
            if self.cursor >= tr.slots.len() || tr.slots[self.cursor].t_ms > t_rel {
                self.cursor = 0;
            }
            while self.cursor + 1 < tr.slots.len() && tr.slots[self.cursor + 1].t_ms <= t_rel {
                self.cursor += 1;
            }
            let s = &tr.slots[self.cursor];
            let (delay, p_bar, blk) = if is_dn {
                (s.dn_ms, s.p_dn, s.blk_dn)
            } else {
                (s.up_ms, s.p_up, s.blk_up)
            };
            prop_ms += delay;
            if blk {
                return None;
            }
            let p_inst = self.ge.prob_at(now_ms, p_bar);
            if self.pkt_rng.bern_drop(p_inst) {
                return None;
            }
        }
        let q_ms = match self.bn {
            BnMode::None => 0.0,
            BnMode::Fifo { cap_mbps, max_q_ms } => {
                let start = self.next_tx_ms.max(now_ms);
                let ser = (wire_bytes * 8.0) / (cap_mbps * 1000.0);
                if max_q_ms > 0.0 && (start - now_ms) + ser > max_q_ms {
                    self.q_drops += 1;
                    return None;
                }
                self.next_tx_ms = start + ser;
                self.next_tx_ms - now_ms
            }
            BnMode::Policer { cap_mbps, burst_kb } => {
                let dt = (now_ms - self.tb_last_ms).max(0.0);
                self.tb_tokens = (self.tb_tokens + cap_mbps * 125.0 * dt).min(burst_kb * 1024.0);
                self.tb_last_ms = now_ms;
                if self.tb_tokens < wire_bytes {
                    return None;
                }
                self.tb_tokens -= wire_bytes;
                0.0
            }
        };
        Some(now_ms + prop_ms + q_ms)
    }
}

struct PktEv {
    deliver_us: u64,
    seq: u64,
    to_client: bool,
    flow_idx: usize,
    src: SocketAddr,
    data: BytesMut,
}
impl PartialEq for PktEv {
    fn eq(&self, o: &Self) -> bool {
        (self.deliver_us, self.seq) == (o.deliver_us, o.seq)
    }
}
impl Eq for PktEv {}
impl PartialOrd for PktEv {
    fn partial_cmp(&self, o: &Self) -> Option<std::cmp::Ordering> {
        Some(self.cmp(o))
    }
}
impl Ord for PktEv {
    fn cmp(&self, o: &Self) -> std::cmp::Ordering {
        (self.deliver_us, self.seq).cmp(&(o.deliver_us, o.seq))
    }
}

struct FlowPair {
    start_us: u64,
    is_short: bool,
    target_bytes: Option<usize>,
    started: bool,
    done: bool,
    done_us: u64,
    sent_bytes: usize,
    rx_all: u64,
    rx_ss: u64,
    srv_addr: SocketAddr,
    cli_addr: SocketAddr,
    srv_ep: Endpoint,
    cli_ep: Endpoint,
    srv_ch: Option<ConnectionHandle>,
    srv_conn: Option<Connection>,
    cli_ch: Option<ConnectionHandle>,
    cli_conn: Option<Connection>,
    stream_id: Option<StreamId>,
}

fn make_transport(algo: H3CongestionAlgo) -> Arc<TransportConfig> {
    let mut cfg = TransportConfig::default();
    let opts = H3TransportOptions {
        congestion: algo,
        max_window_bytes: MAX_WIN,
    };
    cfg.congestion_controller_factory(build_controller_factory(opts));
    if let Ok(v) = VarInt::from_u64(MAX_WIN) {
        cfg.stream_receive_window(v);
        cfg.receive_window(v);
    }
    cfg.send_window(MAX_WIN);
    cfg.max_idle_timeout(None);
    cfg.mtu_discovery_config(None::<MtuDiscoveryConfig>);
    cfg.initial_mtu(INITIAL_MTU);
    Arc::new(cfg)
}

#[derive(Clone)]
enum ScenarioKind {
    Single {
        trace: &'static str,
        dur_s: f64,
        cap_mbps: f64,
    },
    Policer {
        nflows: usize,
        dur_s: f64,
        cap_mbps: f64,
        rtt_ms: f64,
        burst_kb: f64,
    },
    Shallow {
        nflows: usize,
        dur_s: f64,
        cap_mbps: f64,
        rtt_ms: f64,
        maxq_ms: f64,
    },
    Mixed {
        trace: &'static str,
        dur_s: f64,
        cap_mbps: f64,
    },
    Multiflow {
        trace: &'static str,
        nflows: usize,
        dur_s: f64,
        cap_mbps: f64,
    },
}

#[derive(Clone)]
struct Scenario {
    id: &'static str,
    desc: &'static str,
    kind: ScenarioKind,
}

fn all_scenarios() -> Vec<Scenario> {
    vec![
        Scenario {
            id: "R01_clean_5g",
            desc: "Clean 5G (0.0% loss, 195ms)",
            kind: ScenarioKind::Single {
                trace: "R01_clean_5g.csv",
                dur_s: 120.0,
                cap_mbps: 100.0,
            },
        },
        Scenario {
            id: "R19_phone_morning",
            desc: "Phone Hotspot Morning (0.2%)",
            kind: ScenarioKind::Single {
                trace: "R19_phone_morning.csv",
                dur_s: 120.0,
                cap_mbps: 100.0,
            },
        },
        Scenario {
            id: "R14_home_wifi_ripple",
            desc: "Home WiFi 50ms Ripple + Blackout",
            kind: ScenarioKind::Single {
                trace: "R14_home_wifi_ripple.csv",
                dur_s: 120.0,
                cap_mbps: 100.0,
            },
        },
        Scenario {
            id: "R24_subpoisson_7pct",
            desc: "Sub-Poisson 7.5% Dropper",
            kind: ScenarioKind::Single {
                trace: "R24_subpoisson_7pct.csv",
                dur_s: 120.0,
                cap_mbps: 100.0,
            },
        },
        Scenario {
            id: "R32_usb_subpoisson_7pct",
            desc: "USB 5G Sub-Poisson 8.1%",
            kind: ScenarioKind::Single {
                trace: "R32_usb_subpoisson_7pct.csv",
                dur_s: 120.0,
                cap_mbps: 100.0,
            },
        },
        Scenario {
            id: "R26_peak_9pct",
            desc: "Evening Peak 9.4% Fast Lane",
            kind: ScenarioKind::Single {
                trace: "R26_peak_9pct.csv",
                dur_s: 120.0,
                cap_mbps: 100.0,
            },
        },
        Scenario {
            id: "R08_office_wifi_peak",
            desc: "Office WiFi Peak 9.6% bursty",
            kind: ScenarioKind::Single {
                trace: "R08_office_wifi_peak.csv",
                dur_s: 120.0,
                cap_mbps: 100.0,
            },
        },
        Scenario {
            id: "R07_usb_peak",
            desc: "USB 5G Peak 22:00 (~8.5%)",
            kind: ScenarioKind::Single {
                trace: "R07_usb_peak.csv",
                dur_s: 120.0,
                cap_mbps: 100.0,
            },
        },
        Scenario {
            id: "R17_2000_step_onset",
            desc: "20:00 Step-Onset (+89ms, 0->47%)",
            kind: ScenarioKind::Single {
                trace: "R17_2000_step_onset.csv",
                dur_s: 130.0,
                cap_mbps: 100.0,
            },
        },
        Scenario {
            id: "R21_2300_step_off",
            desc: "23:00 Step-Off (-92ms, 47->0%)",
            kind: ScenarioKind::Single {
                trace: "R21_2300_step_off.csv",
                dur_s: 170.0,
                cap_mbps: 100.0,
            },
        },
        Scenario {
            id: "R38_home_wifi_stepoff",
            desc: "Home WiFi 23:00 Step-Off",
            kind: ScenarioKind::Single {
                trace: "R38_home_wifi_stepoff.csv",
                dur_s: 170.0,
                cap_mbps: 100.0,
            },
        },
        Scenario {
            id: "R39_overnight_tier2_to_1",
            desc: "Overnight Step-Down (58->33%)",
            kind: ScenarioKind::Single {
                trace: "R39_overnight_tier2_to_1.csv",
                dur_s: 170.0,
                cap_mbps: 100.0,
            },
        },
        Scenario {
            id: "R55_inverse_step_onset",
            desc: "Inverse Step-Onset (+119ms, 2->38%)",
            kind: ScenarioKind::Single {
                trace: "R55_inverse_step_onset.csv",
                dur_s: 170.0,
                cap_mbps: 100.0,
            },
        },
        Scenario {
            id: "R57_tier1_to_tier2_61pct",
            desc: "Tier1->Tier2 (+80ms, 37->61%)",
            kind: ScenarioKind::Single {
                trace: "R57_tier1_to_tier2_61pct.csv",
                dur_s: 170.0,
                cap_mbps: 100.0,
            },
        },
        Scenario {
            id: "R40_predawn_lowjitter_21pct",
            desc: "Pre-Dawn Low-Jitter 26% Loss",
            kind: ScenarioKind::Single {
                trace: "R40_predawn_lowjitter_21pct.csv",
                dur_s: 120.0,
                cap_mbps: 100.0,
            },
        },
        Scenario {
            id: "R25_usb_1s_bloat",
            desc: "1.0-2.4s Cellular Bufferbloat",
            kind: ScenarioKind::Single {
                trace: "R25_usb_1s_bloat.csv",
                dur_s: 120.0,
                cap_mbps: 100.0,
            },
        },
        Scenario {
            id: "R43_office_wifi_ul_burst",
            desc: "Office WiFi UL Burst Stalls",
            kind: ScenarioKind::Single {
                trace: "R43_office_wifi_ul_burst.csv",
                dur_s: 120.0,
                cap_mbps: 100.0,
            },
        },
        Scenario {
            id: "R44_office_wifi_iid14pct",
            desc: "Office WiFi Pure i.i.d. 13.5%",
            kind: ScenarioKind::Single {
                trace: "R44_office_wifi_iid14pct.csv",
                dur_s: 120.0,
                cap_mbps: 100.0,
            },
        },
        Scenario {
            id: "R46_office_wifi_peak10pct",
            desc: "Office WiFi Peak Low-Jitter 10.1%",
            kind: ScenarioKind::Single {
                trace: "R46_office_wifi_peak10pct.csv",
                dur_s: 120.0,
                cap_mbps: 100.0,
            },
        },
        Scenario {
            id: "R61_bipkt_overnight_blk9s",
            desc: "Bi-Pkt i.i.d. 20% + 9.5s Blackout",
            kind: ScenarioKind::Single {
                trace: "R61_bipkt_overnight_blk9s.csv",
                dur_s: 140.0,
                cap_mbps: 100.0,
            },
        },
        Scenario {
            id: "R63_bipkt_peak_ge24ms",
            desc: "Bi-Pkt CTMC-GE 8.6% (tau=24ms)",
            kind: ScenarioKind::Single {
                trace: "R63_bipkt_peak_ge24ms.csv",
                dur_s: 120.0,
                cap_mbps: 100.0,
            },
        },
        Scenario {
            id: "R64_bipkt_tier1_to_2_exc",
            desc: "Bi-Pkt 36% +/-84ms Excursion",
            kind: ScenarioKind::Single {
                trace: "R64_bipkt_tier1_to_2_exc.csv",
                dur_s: 300.0,
                cap_mbps: 100.0,
            },
        },
        Scenario {
            id: "R67_bipkt_midnight_ge14ms",
            desc: "Bi-Pkt CTMC-GE 8.4% + 3.4s Blk",
            kind: ScenarioKind::Single {
                trace: "R67_bipkt_midnight_ge14ms.csv",
                dur_s: 140.0,
                cap_mbps: 100.0,
            },
        },
        Scenario {
            id: "R69_bipkt_clean_ul_blk3s",
            desc: "Bi-Pkt 0% DL + 3.2s UL Freeze",
            kind: ScenarioKind::Single {
                trace: "R69_bipkt_clean_ul_blk3s.csv",
                dur_s: 140.0,
                cap_mbps: 100.0,
            },
        },
        Scenario {
            id: "P1_policer_1F_30M",
            desc: "Zero-Buffer Policer 1F 30M",
            kind: ScenarioKind::Policer {
                nflows: 1,
                dur_s: 90.0,
                cap_mbps: 30.0,
                rtt_ms: 180.0,
                burst_kb: 32.0,
            },
        },
        Scenario {
            id: "P2_policer_2F_30M",
            desc: "Zero-Buffer Policer 2F 30M",
            kind: ScenarioKind::Policer {
                nflows: 2,
                dur_s: 90.0,
                cap_mbps: 30.0,
                rtt_ms: 180.0,
                burst_kb: 32.0,
            },
        },
        Scenario {
            id: "S1_shallow_8ms_2F",
            desc: "Shallow 8ms Drop-Tail 2F 50M",
            kind: ScenarioKind::Shallow {
                nflows: 2,
                dur_s: 90.0,
                cap_mbps: 50.0,
                rtt_ms: 180.0,
                maxq_ms: 8.0,
            },
        },
        Scenario {
            id: "M1_mixed_fct_R14",
            desc: "Mixed 8 Long + 50x256KiB Short",
            kind: ScenarioKind::Mixed {
                trace: "R14_home_wifi_ripple.csv",
                dur_s: 120.0,
                cap_mbps: 100.0,
            },
        },
        Scenario {
            id: "M2_16f_conv_R14",
            desc: "16-Flow Staggered Convergence",
            kind: ScenarioKind::Multiflow {
                trace: "R14_home_wifi_ripple.csv",
                nflows: 16,
                dur_s: 110.0,
                cap_mbps: 150.0,
            },
        },
    ]
}

struct BenchResult {
    goodput_mbps: f64,
    q50_ms: f64,
    q95_ms: f64,
    wire_amp: f64,
    jain: f64,
    short_comp: usize,
    short_total: usize,
    fct_p50_ms: f64,
    fct_p95_ms: f64,
    q_drops: u64,
}

fn build_tls_configs(
    algo: H3CongestionAlgo,
    cert_der: &CertificateDer<'static>,
    key_der: &[u8],
) -> (Arc<ServerConfig>, ClientConfig) {
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let mut srv_tls = rustls::ServerConfig::builder_with_provider(Arc::clone(&provider))
        .with_protocol_versions(&[&rustls::version::TLS13])
        .unwrap_or_else(|e| panic!("srv tls: {e}"))
        .with_no_client_auth()
        .with_single_cert(
            vec![cert_der.clone()],
            PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(key_der.to_vec())),
        )
        .unwrap_or_else(|e| panic!("cert: {e}"));
    srv_tls.alpn_protocols = vec![b"h3".to_vec()];
    let mut srv_cfg = ServerConfig::with_crypto(Arc::new(
        QuicServerConfig::try_from(srv_tls).unwrap_or_else(|e| panic!("quic srv: {e}")),
    ));
    srv_cfg.transport_config(make_transport(algo));

    let mut cli_tls = rustls::ClientConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])
        .unwrap_or_else(|e| panic!("cli tls: {e}"))
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(SkipVerify))
        .with_no_client_auth();
    cli_tls.alpn_protocols = vec![b"h3".to_vec()];
    let mut cli_cfg = ClientConfig::new(Arc::new(
        QuicClientConfig::try_from(cli_tls).unwrap_or_else(|e| panic!("quic cli: {e}")),
    ));
    cli_cfg.transport_config(make_transport(H3CongestionAlgo::Cubic));
    (Arc::new(srv_cfg), cli_cfg)
}

#[allow(clippy::too_many_lines, clippy::cast_precision_loss)]
fn run_scenario(
    traces_dir: &Path,
    sc: &Scenario,
    algo: H3CongestionAlgo,
    cert_der: &CertificateDer<'static>,
    key_der: &[u8],
) -> BenchResult {
    let (srv_cfg, cli_cfg) = build_tls_configs(algo, cert_der, key_der);
    let (trace_opt, base_rtt_ms, dur_s, bn_dn, n_long, n_short, staggered) = match sc.kind {
        ScenarioKind::Single {
            trace,
            dur_s,
            cap_mbps,
        } => {
            let p = traces_dir.join(trace);
            let tr = load_trace(&p).unwrap_or_else(|e| panic!("{e}"));
            (
                Some(tr),
                180.0,
                dur_s,
                BnMode::Fifo {
                    cap_mbps,
                    max_q_ms: 250.0,
                },
                1usize,
                0usize,
                false,
            )
        }
        ScenarioKind::Policer {
            nflows,
            dur_s,
            cap_mbps,
            rtt_ms,
            burst_kb,
        } => (
            None,
            rtt_ms,
            dur_s,
            BnMode::Policer { cap_mbps, burst_kb },
            nflows,
            0usize,
            false,
        ),
        ScenarioKind::Shallow {
            nflows,
            dur_s,
            cap_mbps,
            rtt_ms,
            maxq_ms,
        } => (
            None,
            rtt_ms,
            dur_s,
            BnMode::Fifo {
                cap_mbps,
                max_q_ms: maxq_ms,
            },
            nflows,
            0usize,
            false,
        ),
        ScenarioKind::Mixed {
            trace,
            dur_s,
            cap_mbps,
        } => {
            let tr = load_trace(&traces_dir.join(trace)).unwrap_or_else(|e| panic!("{e}"));
            (
                Some(tr),
                180.0,
                dur_s,
                BnMode::Fifo {
                    cap_mbps,
                    max_q_ms: 250.0,
                },
                8usize,
                50usize,
                false,
            )
        }
        ScenarioKind::Multiflow {
            trace,
            nflows,
            dur_s,
            cap_mbps,
        } => {
            let tr = load_trace(&traces_dir.join(trace)).unwrap_or_else(|e| panic!("{e}"));
            (
                Some(tr),
                180.0,
                dur_s,
                BnMode::Fifo {
                    cap_mbps,
                    max_q_ms: 250.0,
                },
                nflows,
                0usize,
                true,
            )
        }
    };

    let seed = trace_opt.as_ref().map_or(0x9E37_79B9_7F4A_7C15, |t| t.seed);
    let (ge_en, tau_b, p_b, p_g) = trace_opt.as_ref().map_or((false, 0.0, 0.85, 0.01), |t| {
        (t.tau_b_ms > 0.0, t.tau_b_ms, t.p_b, t.p_g)
    });
    let mut ch_dn = DirChannel::new(
        seed ^ 0x1111_1111_1111_1111,
        CtmcGe::new(seed ^ 0x3333_3333_3333_3333, ge_en, tau_b, p_b, p_g),
        bn_dn,
    );
    let mut ch_up = DirChannel::new(
        seed ^ 0x2222_2222_2222_2222,
        CtmcGe::new(seed ^ 0x4444_4444_4444_4444, false, 0.0, 0.85, 0.01),
        BnMode::None,
    );

    let mut flows = Vec::with_capacity(n_long + n_short);
    for i in 0..n_long {
        let wave = if staggered {
            (i / (n_long / 4).max(1)) as u64 * 15_000_000
        } else {
            0
        };
        flows.push(FlowPair {
            start_us: wave,
            is_short: false,
            target_bytes: None,
            started: false,
            done: false,
            done_us: 0,
            sent_bytes: 0,
            rx_all: 0,
            rx_ss: 0,
            srv_addr: SocketAddr::new(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)), 443),
            cli_addr: SocketAddr::new(
                IpAddr::V4(Ipv4Addr::new(10, 0, 1, (i & 255) as u8)),
                30000 + i as u16,
            ),
            srv_ep: Endpoint::new(
                Arc::new(EndpointConfig::default()),
                Some(Arc::clone(&srv_cfg)),
                true,
                None,
            ),
            cli_ep: Endpoint::new(Arc::new(EndpointConfig::default()), None, true, None),
            srv_ch: None,
            srv_conn: None,
            cli_ch: None,
            cli_conn: None,
            stream_id: None,
        });
    }
    for j in 0..n_short {
        flows.push(FlowPair {
            start_us: (10_000_000_u64) + (j as u64) * 2_000_000,
            is_short: true,
            target_bytes: Some(256 * 1024),
            started: false,
            done: false,
            done_us: 0,
            sent_bytes: 0,
            rx_all: 0,
            rx_ss: 0,
            srv_addr: SocketAddr::new(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)), 443),
            cli_addr: SocketAddr::new(
                IpAddr::V4(Ipv4Addr::new(10, 0, 2, (j & 255) as u8)),
                40000 + j as u16,
            ),
            srv_ep: Endpoint::new(
                Arc::new(EndpointConfig::default()),
                Some(Arc::clone(&srv_cfg)),
                true,
                None,
            ),
            cli_ep: Endpoint::new(Arc::new(EndpointConfig::default()), None, true, None),
            srv_ch: None,
            srv_conn: None,
            cli_ch: None,
            cli_conn: None,
            stream_id: None,
        });
    }

    let t0 = Instant::now();
    let end_us = (dur_s * 1_000_000.0) as u64;
    let m_after_us = if staggered {
        55_000_000.min(end_us / 2)
    } else if n_short > 0 {
        10_000_000.min(end_us / 2)
    } else if end_us > 15_000_000 {
        5_000_000
    } else {
        0
    };

    let mut last_deliv_dn = vec![0u64; n_long + n_short];
    let mut last_deliv_up = vec![0u64; n_long + n_short];
    let mut now_us: u64 = 0;
    let mut seq = 0u64;
    let mut pq: BinaryHeap<Reverse<PktEv>> = BinaryHeap::new();
    let payload = vec![0x5Au8; 64 * 1024];
    let mut buf = Vec::with_capacity(2048);
    let mut next_q_sample_us = m_after_us;
    let mut qs = Vec::with_capacity((dur_s * 100.0) as usize + 16);

    while now_us < end_us {
        let now = t0 + Duration::from_micros(now_us);
        let now_ms = (now_us as f64) / 1000.0;

        // Start scheduled flows.
        for f in &mut flows {
            if !f.started && now_us >= f.start_us {
                if let Ok((ch, conn)) =
                    f.cli_ep
                        .connect(now, cli_cfg.clone(), f.srv_addr, "localhost")
                {
                    f.cli_ch = Some(ch);
                    f.cli_conn = Some(conn);
                }
                f.started = true;
            }
        }

        // Deliver packets due at <= now_us.
        while let Some(Reverse(top)) = pq.peek() {
            if top.deliver_us > now_us {
                break;
            }
            let Some(Reverse(ev)) = pq.pop() else { break };
            let f = &mut flows[ev.flow_idx];
            if f.done {
                continue;
            }
            buf.clear();
            if ev.to_client {
                if let Some(d_ev) = f.cli_ep.handle(now, ev.src, None, None, ev.data, &mut buf) {
                    match d_ev {
                        DatagramEvent::ConnectionEvent(_, ce) => {
                            if let Some(ref mut c) = f.cli_conn {
                                c.handle_event(ce);
                            }
                        }
                        DatagramEvent::Response(t) => {
                            if let Some(ms) = ch_up.transmit(
                                trace_opt.as_ref(),
                                false,
                                base_rtt_ms,
                                now_ms,
                                (t.size as f64) + WIRE_OVERHEAD,
                            ) {
                                seq += 1;
                                let du = ((ms * 1000.0) as u64)
                                    .max(now_us + 1)
                                    .max(last_deliv_up[ev.flow_idx]);
                                last_deliv_up[ev.flow_idx] = du;
                                pq.push(Reverse(PktEv {
                                    deliver_us: du,
                                    seq,
                                    to_client: false,
                                    flow_idx: ev.flow_idx,
                                    src: f.cli_addr,
                                    data: BytesMut::from(&buf[..t.size]),
                                }));
                            }
                        }
                        DatagramEvent::NewConnection(_) => {}
                    }
                }
            } else if let Some(d_ev) = f.srv_ep.handle(now, ev.src, None, None, ev.data, &mut buf) {
                match d_ev {
                    DatagramEvent::NewConnection(inc) => {
                        if let Ok((ch, conn)) = f.srv_ep.accept(inc, now, &mut buf, None) {
                            f.srv_ch = Some(ch);
                            f.srv_conn = Some(conn);
                        }
                        if !buf.is_empty()
                            && let Some(ms) = ch_dn.transmit(
                                trace_opt.as_ref(),
                                true,
                                base_rtt_ms,
                                now_ms,
                                (buf.len() as f64) + WIRE_OVERHEAD,
                            )
                        {
                            seq += 1;
                            let du = ((ms * 1000.0) as u64)
                                .max(now_us + 1)
                                .max(last_deliv_dn[ev.flow_idx]);
                            last_deliv_dn[ev.flow_idx] = du;
                            pq.push(Reverse(PktEv {
                                deliver_us: du,
                                seq,
                                to_client: true,
                                flow_idx: ev.flow_idx,
                                src: f.srv_addr,
                                data: BytesMut::from(&buf[..]),
                            }));
                        }
                    }
                    DatagramEvent::ConnectionEvent(_, ce) => {
                        if let Some(ref mut sc) = f.srv_conn {
                            sc.handle_event(ce);
                        }
                    }
                    DatagramEvent::Response(t) => {
                        if let Some(ms) = ch_dn.transmit(
                            trace_opt.as_ref(),
                            true,
                            base_rtt_ms,
                            now_ms,
                            (t.size as f64) + WIRE_OVERHEAD,
                        ) {
                            seq += 1;
                            let du = ((ms * 1000.0) as u64)
                                .max(now_us + 1)
                                .max(last_deliv_dn[ev.flow_idx]);
                            last_deliv_dn[ev.flow_idx] = du;
                            pq.push(Reverse(PktEv {
                                deliver_us: du,
                                seq,
                                to_client: true,
                                flow_idx: ev.flow_idx,
                                src: f.srv_addr,
                                data: BytesMut::from(&buf[..t.size]),
                            }));
                        }
                    }
                }
            }
        }

        // Pump active flows (timeouts, app writes/reads, transmits).
        for (idx, f) in flows.iter_mut().enumerate() {
            if !f.started || f.done {
                continue;
            }
            if let (Some(sch), Some(sc)) = (f.srv_ch, f.srv_conn.as_mut()) {
                if sc.poll_timeout().is_some_and(|dl| dl <= now) {
                    sc.handle_timeout(now);
                }
                if f.stream_id.is_none()
                    && let Some(sid) = sc.streams().open(Dir::Uni)
                {
                    f.stream_id = Some(sid);
                }
                if let Some(sid) = f.stream_id {
                    let cap = f.target_bytes.unwrap_or(usize::MAX);
                    for _ in 0..8 {
                        if f.sent_bytes >= cap {
                            break;
                        }
                        let rem = (cap - f.sent_bytes).min(payload.len());
                        match sc.send_stream(sid).write(&payload[..rem]) {
                            Ok(n) if n > 0 => f.sent_bytes += n,
                            _ => break,
                        }
                    }
                    if let Some(target) = f.target_bytes
                        && f.sent_bytes >= target
                    {
                        let _ = sc.send_stream(sid).finish();
                    }
                }
                while let Some(_ev) = sc.poll() {}
                while let Some(ee) = sc.poll_endpoint_events() {
                    if let Some(ce) = f.srv_ep.handle_event(sch, ee) {
                        sc.handle_event(ce);
                    }
                }
                buf.clear();
                while let Some(t) = sc.poll_transmit(now, 1, &mut buf) {
                    if let Some(ms) = ch_dn.transmit(
                        trace_opt.as_ref(),
                        true,
                        base_rtt_ms,
                        now_ms,
                        (t.size as f64) + WIRE_OVERHEAD,
                    ) {
                        seq += 1;
                        let du = ((ms * 1000.0) as u64)
                            .max(now_us + 1)
                            .max(last_deliv_dn[idx]);
                        last_deliv_dn[idx] = du;
                        pq.push(Reverse(PktEv {
                            deliver_us: du,
                            seq,
                            to_client: true,
                            flow_idx: idx,
                            src: f.srv_addr,
                            data: BytesMut::from(&buf[..t.size]),
                        }));
                    }
                    buf.clear();
                }
            }
            if let (Some(cch), Some(cc)) = (f.cli_ch, f.cli_conn.as_mut()) {
                if cc.poll_timeout().is_some_and(|dl| dl <= now) {
                    cc.handle_timeout(now);
                }
                while let Some(_ev) = cc.poll() {}
                while let Some(ee) = cc.poll_endpoint_events() {
                    if let Some(ce) = f.cli_ep.handle_event(cch, ee) {
                        cc.handle_event(ce);
                    }
                }
                while let Some(_sid) = cc.streams().accept(Dir::Uni) {}
                if let Some(sid) = f.stream_id
                    && let Ok(mut chunks) = cc.recv_stream(sid).read(f.is_short)
                {
                    while let Ok(Some(chunk)) = chunks.next(usize::MAX) {
                        let n = chunk.bytes.len() as u64;
                        f.rx_all += n;
                        if now_us >= m_after_us {
                            f.rx_ss += n;
                        }
                    }
                }
                if let Some(target) = f.target_bytes
                    && f.rx_all >= target as u64
                {
                    f.done = true;
                    f.done_us = now_us;
                    continue;
                }
                buf.clear();
                while let Some(t) = cc.poll_transmit(now, 1, &mut buf) {
                    if let Some(ms) = ch_up.transmit(
                        trace_opt.as_ref(),
                        false,
                        base_rtt_ms,
                        now_ms,
                        (t.size as f64) + WIRE_OVERHEAD,
                    ) {
                        seq += 1;
                        let du = ((ms * 1000.0) as u64)
                            .max(now_us + 1)
                            .max(last_deliv_up[idx]);
                        last_deliv_up[idx] = du;
                        pq.push(Reverse(PktEv {
                            deliver_us: du,
                            seq,
                            to_client: false,
                            flow_idx: idx,
                            src: f.cli_addr,
                            data: BytesMut::from(&buf[..t.size]),
                        }));
                    }
                    buf.clear();
                }
            }
        }

        if now_us >= next_q_sample_us {
            qs.push(ch_dn.queue_ms(now_ms));
            next_q_sample_us = now_us + 10_000;
        }

        // Advance to next scheduled event.
        let mut next_us = end_us;
        if let Some(Reverse(top)) = pq.peek() {
            next_us = next_us.min(top.deliver_us);
        }
        for f in &mut flows {
            if f.done {
                continue;
            }
            if !f.started {
                next_us = next_us.min(f.start_us);
                continue;
            }
            if let Some(ref mut sc) = f.srv_conn
                && let Some(dl) = sc.poll_timeout()
            {
                next_us = next_us.min(dl.saturating_duration_since(t0).as_micros() as u64);
            }
            if let Some(ref mut cc) = f.cli_conn
                && let Some(dl) = cc.poll_timeout()
            {
                next_us = next_us.min(dl.saturating_duration_since(t0).as_micros() as u64);
            }
        }
        now_us = next_us.max(now_us + 100);
    }

    qs.sort_by(|a, b| a.partial_cmp(b).unwrap_or(std::cmp::Ordering::Equal));
    let q50_ms = if qs.is_empty() { 0.0 } else { qs[qs.len() / 2] };
    let q95_ms = if qs.is_empty() {
        0.0
    } else {
        qs[(qs.len() * 95) / 100]
    };

    let ss_s = ((end_us - m_after_us) as f64) / 1_000_000.0;
    let mut tot_all = 0u64;
    let mut tot_ss = 0u64;
    let mut sum_r = 0.0;
    let mut sum_r2 = 0.0;
    let mut fcts = Vec::new();
    for f in &flows {
        tot_all += f.rx_all;
        if f.is_short {
            if f.done {
                fcts.push((f.done_us.saturating_sub(f.start_us) as f64) / 1000.0);
            }
        } else {
            tot_ss += f.rx_ss;
            let r = (f.rx_ss as f64) * 8.0 / (ss_s * 1_000_000.0);
            sum_r += r;
            sum_r2 += r * r;
        }
    }
    fcts.sort_by(|a, b| a.partial_cmp(b).unwrap_or(std::cmp::Ordering::Equal));
    let fct_p50_ms = if fcts.is_empty() {
        0.0
    } else {
        fcts[fcts.len() / 2]
    };
    let fct_p95_ms = if fcts.is_empty() {
        0.0
    } else {
        fcts[(fcts.len() * 95) / 100]
    };
    let jain = if n_long > 1 && sum_r2 > 1e-12 {
        (sum_r * sum_r) / ((n_long as f64) * sum_r2)
    } else {
        1.0
    };
    let goodput_mbps = (tot_ss as f64) * 8.0 / (ss_s * 1_000_000.0);
    let wire_amp = if tot_all > 0 {
        (ch_dn.tx_bytes as f64) / (tot_all as f64)
    } else {
        0.0
    };

    BenchResult {
        goodput_mbps,
        q50_ms,
        q95_ms,
        wire_amp,
        jain,
        short_comp: fcts.len(),
        short_total: n_short,
        fct_p50_ms,
        fct_p95_ms,
        q_drops: ch_dn.q_drops,
    }
}

fn main() {
    let args: Vec<String> = std::env::args().collect();
    if args.len() < 2 {
        let _ = writeln!(
            io::stderr(),
            "Usage: wan_baseline_bench <traces_dir> [--out <dir>] [--filter <substr>]"
        );
        std::process::exit(2);
    }
    let traces_dir = PathBuf::from(&args[1]);
    let mut out_dir: Option<PathBuf> = None;
    let mut filter: Option<String> = None;
    let mut i = 2;
    while i < args.len() {
        match args[i].as_str() {
            "--out" if i + 1 < args.len() => {
                out_dir = Some(PathBuf::from(&args[i + 1]));
                i += 2;
            }
            "--filter" if i + 1 < args.len() => {
                filter = Some(args[i + 1].clone());
                i += 2;
            }
            _ => i += 1,
        }
    }

    let cert = rcgen::generate_simple_self_signed(vec!["localhost".to_owned()])
        .unwrap_or_else(|e| panic!("rcgen: {e}"));
    let cert_der = CertificateDer::from(cert.cert.der().to_vec());
    let key_der = cert.signing_key.serialize_der();

    let scenarios: Vec<Scenario> = all_scenarios()
        .into_iter()
        .filter(|s| filter.as_deref().is_none_or(|f| s.id.contains(f)))
        .collect();
    let algos = [
        H3CongestionAlgo::Prob,
        H3CongestionAlgo::Bbr,
        H3CongestionAlgo::Cubic,
    ];

    // Wait: fix filename typo for R64_bipkt_tier1_to_2_excursion.csv cleanly via match below.
    let scenarios: Vec<Scenario> = scenarios
        .into_iter()
        .map(|mut s| {
            if let ScenarioKind::Single { ref mut trace, .. } = s.kind
                && *trace == "R64_bipkt_tier1_to_2_exc.csv"
            {
                *trace = "R64_bipkt_tier1_to_2_excursion.csv";
            }
            s
        })
        .collect();

    let tasks: Vec<(usize, H3CongestionAlgo)> = (0..scenarios.len())
        .flat_map(|si| algos.into_iter().map(move |a| (si, a)))
        .collect();

    let mut raw_results: Vec<(usize, H3CongestionAlgo, BenchResult)> =
        Vec::with_capacity(tasks.len());
    let n_threads = std::thread::available_parallelism()
        .map_or(4, std::num::NonZeroUsize::get)
        .min(12);
    let chunk_size = tasks.len().div_ceil(n_threads).max(1);
    std::thread::scope(|scope| {
        let mut handles = Vec::new();
        for chunk in tasks.chunks(chunk_size) {
            let td = &traces_dir;
            let scs = &scenarios;
            let cd = &cert_der;
            let kd = &key_der;
            handles.push(scope.spawn(move || {
                let mut local = Vec::with_capacity(chunk.len());
                for &(si, algo) in chunk {
                    let r = run_scenario(td, &scs[si], algo, cd, kd);
                    local.push((si, algo, r));
                }
                local
            }));
        }
        for h in handles {
            if let Ok(part) = h.join() {
                raw_results.extend(part);
            }
        }
    });

    let mut md = String::new();
    let _ = writeln!(
        md,
        "# QUIC (`quinn-proto`) 29-Case Real-WAN Benchmark: `PROB` vs `BBR` vs `CUBIC`\n"
    );
    let _ = writeln!(
        md,
        "| Scenario | Description | `PROB` (Mbps / q95 / wire) | `BBR` (Mbps / q95 / wire) | `CUBIC` (Mbps / q95 / wire) |"
    );
    let _ = writeln!(md, "| --- | --- | --- | --- | --- |");

    let mut json_rows = Vec::new();
    for (si, sc) in scenarios.iter().enumerate() {
        let find = |a: H3CongestionAlgo| {
            raw_results
                .iter()
                .find(|x| x.0 == si && x.1 == a)
                .map(|x| &x.2)
        };
        let (Some(rp), Some(rb), Some(rc)) = (
            find(H3CongestionAlgo::Prob),
            find(H3CongestionAlgo::Bbr),
            find(H3CongestionAlgo::Cubic),
        ) else {
            continue;
        };
        let fmt = |r: &BenchResult| {
            if r.short_total > 0 {
                format!(
                    "{:.2}M (J={:.3}, {}/{} p50={:.0}ms)",
                    r.goodput_mbps, r.jain, r.short_comp, r.short_total, r.fct_p50_ms
                )
            } else if r.jain < 0.9999 {
                format!(
                    "{:.2}M / q95={:.0}ms / J={:.3}",
                    r.goodput_mbps, r.q95_ms, r.jain
                )
            } else {
                format!(
                    "{:.2}M / q95={:.0}ms / {:.2}x",
                    r.goodput_mbps, r.q95_ms, r.wire_amp
                )
            }
        };
        let _ = writeln!(
            md,
            "| `{}` | {} | {} | {} | {} |",
            sc.id,
            sc.desc,
            fmt(rp),
            fmt(rb),
            fmt(rc)
        );
        json_rows.push(json!({
            "id": sc.id,
            "desc": sc.desc,
            "prob": { "goodput_mbps": rp.goodput_mbps, "q50_ms": rp.q50_ms, "q95_ms": rp.q95_ms, "wire_amp": rp.wire_amp, "jain": rp.jain, "fct_p50_ms": rp.fct_p50_ms, "fct_p95_ms": rp.fct_p95_ms, "short_comp": rp.short_comp, "short_total": rp.short_total, "q_drops": rp.q_drops },
            "bbr":  { "goodput_mbps": rb.goodput_mbps, "q50_ms": rb.q50_ms, "q95_ms": rb.q95_ms, "wire_amp": rb.wire_amp, "jain": rb.jain, "fct_p50_ms": rb.fct_p50_ms, "fct_p95_ms": rb.fct_p95_ms, "short_comp": rb.short_comp, "short_total": rb.short_total, "q_drops": rb.q_drops },
            "cubic":{ "goodput_mbps": rc.goodput_mbps, "q50_ms": rc.q50_ms, "q95_ms": rc.q95_ms, "wire_amp": rc.wire_amp, "jain": rc.jain, "fct_p50_ms": rc.fct_p50_ms, "fct_p95_ms": rc.fct_p95_ms, "short_comp": rc.short_comp, "short_total": rc.short_total, "q_drops": rc.q_drops },
        }));
    }

    let _ = io::stdout().write_all(md.as_bytes());
    if let Some(dir) = out_dir {
        let _ = fs::create_dir_all(&dir);
        let _ = fs::write(dir.join("summary.md"), &md);
        let _ = fs::write(
            dir.join("results.json"),
            serde_json::to_string_pretty(&json_rows).unwrap_or_default(),
        );
    }
}
