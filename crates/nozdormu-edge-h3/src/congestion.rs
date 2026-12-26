//! Pure-Rust HTTP/3 QUIC congestion control configuration and `SSCP-PROB` controller port.
//!
//! `ProbController` adapts the Form B online self-attributed delay model and noise-gated
//! marginal loss derivative `K = (W / (1 - p)) * (dp / dW)` from `SSCP-PROB` onto
//! `quinn_proto::congestion::Controller` with zero `unsafe` code, zero heap allocations on
//! the packet hot path, `app_limited` growth gating, and a 32 MiB default high-BDP window cap.

use std::any::Any;
use std::sync::Arc;
use std::time::{Duration, Instant};

use quinn::congestion::{
    BbrConfig, Controller, ControllerFactory, ControllerMetrics, CubicConfig, NewRenoConfig,
};
use quinn_proto::RttEstimator;
use serde::{Deserialize, Serialize};

/// Default high-BDP maximum congestion window for HTTP/3 QUIC endpoints (32 MiB).
pub const DEFAULT_H3_MAX_WINDOW_BYTES: u64 = 32 * 1024 * 1024;
/// Upper bound on configurable `h3_max_window_bytes` (256 MiB) to keep `VarInt` flow control safe.
pub const MAX_H3_MAX_WINDOW_BYTES: u64 = 256 * 1024 * 1024;

const DEFAULT_INITIAL_WINDOW_PACKETS: u64 = 10;
const MIN_MTU_BYTES: u64 = 576;
// shortcut: fixed 4096-slot ring (~128 KiB/conn) caps per-connection RAM; above 4096 in-flight
// packets Form B falls back to post-ACK `in_flight + acked`.
const SENT_RING_CAP: usize = 4096;
const SENT_RING_MASK: usize = SENT_RING_CAP - 1;

// `SSCP-PROB` fixed-point hysteresis & model constants (ported from `SSCP/sscp.c`).
const Q_LOW_U16: u16 = 26_214; // 0.4 * 65535
const Q_HIGH_U16: u16 = 39_321; // 0.6 * 65535
const Q_HIGH_F: f32 = 0.6_f32;
const CWND_MIN_SEGS: u64 = 2;
const C_INC: f32 = 1.0_f32;
const BETA_DEC: f32 = 0.30_f32;
const BETA_P: f32 = 5.38_f32;
const DP_VAR_INV: f32 = 14.316_f32;
const DP_SIGMA_K: f32 = 3.0_f32;
const JITTER_K: f32 = 1.5_f32;
const LOGIT_46_SPAN_Q16: f64 = 53_145.0_f64;
const BETA_DEFAULT_Q16: i32 = 2_214;
const GAMMA_DEFAULT_Q16: i32 = -39_859;
const SPAN_INIT_MS: f32 = 24.0_f32;
const ALPHA0: f64 = 0.125_f64;
const UPD_RTTS: u64 = 25;
const MIN_SAMPLES: u32 = 10;
const ENV_MIN_US: u64 = 20_000;
const ENV_MAX_US: u64 = 50_000;
const RTO_MIN_US: u64 = 200_000;
const RTT_SAMPLE_MAX_US: u64 = 30_000_000;
const DEFAULT_RTT_BASE_EXPIRE: Duration = Duration::from_secs(10);

/// Selectable QUIC congestion control algorithm for `nozdormu-edge` HTTP/3 endpoints.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum H3CongestionAlgo {
    /// `SSCP-PROB` (Form B self-attributed delay + noise-gated marginal loss derivative).
    #[default]
    #[serde(alias = "sscp-prob")]
    Prob,
    /// `quinn` BBR congestion control.
    Bbr,
    /// RFC 9438 CUBIC congestion control.
    Cubic,
    /// RFC 9002 `NewReno` baseline congestion control.
    #[serde(alias = "newreno")]
    NewReno,
}

impl H3CongestionAlgo {
    /// Returns the canonical kebab-case identifier used in config and Prometheus labels.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Prob => "prob",
            Self::Bbr => "bbr",
            Self::Cubic => "cubic",
            Self::NewReno => "new-reno",
        }
    }
}

/// Transport-level tuning options applied when constructing `quinn::ServerConfig`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct H3TransportOptions {
    /// Selected QUIC congestion control algorithm.
    pub congestion: H3CongestionAlgo,
    /// Maximum congestion / send window in bytes (default: 32 MiB).
    pub max_window_bytes: u64,
}

impl Default for H3TransportOptions {
    fn default() -> Self {
        Self {
            congestion: H3CongestionAlgo::Prob,
            max_window_bytes: DEFAULT_H3_MAX_WINDOW_BYTES,
        }
    }
}

/// Builds a `quinn` [`ControllerFactory`] for `opts`.
#[must_use]
pub fn build_controller_factory(
    opts: H3TransportOptions,
) -> Arc<dyn ControllerFactory + Send + Sync + 'static> {
    let max_window = opts.max_window_bytes.clamp(65_536, MAX_H3_MAX_WINDOW_BYTES);
    match opts.congestion {
        H3CongestionAlgo::Prob => Arc::new(ProbConfig::default().with_max_window(max_window)),
        H3CongestionAlgo::Bbr => Arc::new(BbrConfig::default()),
        H3CongestionAlgo::Cubic => Arc::new(CubicConfig::default()),
        H3CongestionAlgo::NewReno => Arc::new(NewRenoConfig::default()),
    }
}

/// Configuration factory for [`ProbController`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ProbConfig {
    initial_window_packets: u64,
    max_window: u64,
    rtt_base_expire: Duration,
}

impl Default for ProbConfig {
    fn default() -> Self {
        Self {
            initial_window_packets: DEFAULT_INITIAL_WINDOW_PACKETS,
            max_window: DEFAULT_H3_MAX_WINDOW_BYTES,
            rtt_base_expire: DEFAULT_RTT_BASE_EXPIRE,
        }
    }
}

impl ProbConfig {
    /// Sets the initial congestion window in units of current path MTU.
    #[must_use]
    pub const fn with_initial_window_packets(mut self, packets: u64) -> Self {
        self.initial_window_packets = if packets < CWND_MIN_SEGS {
            CWND_MIN_SEGS
        } else {
            packets
        };
        self
    }

    /// Sets the upper bound on congestion window in bytes.
    #[must_use]
    pub const fn with_max_window(mut self, bytes: u64) -> Self {
        self.max_window = if bytes < 65_536 {
            65_536
        } else if bytes > MAX_H3_MAX_WINDOW_BYTES {
            MAX_H3_MAX_WINDOW_BYTES
        } else {
            bytes
        };
        self
    }

    /// Sets the minimum-RTT baseline expiry duration (defaults to 10 seconds).
    #[must_use]
    pub const fn with_rtt_base_expire(mut self, duration: Duration) -> Self {
        self.rtt_base_expire = duration;
        self
    }
}

impl ControllerFactory for ProbConfig {
    fn build(self: Arc<Self>, now: Instant, current_mtu: u16) -> Box<dyn Controller> {
        Box::new(ProbController::new(self, now, current_mtu))
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ProbPhase {
    Inc,
    Dec,
}

#[derive(Debug, Clone, Copy, Default)]
struct SentSample {
    pkt_num: u64,
    sent: Option<Instant>,
    tx_inflight: u64,
}

#[derive(Debug, Clone, Copy, Default)]
struct FormBState {
    next_ts: Option<Instant>,
    n: u32,
    mf: f64,
    mr: f64,
    m2f: f64,
    m2r: f64,
    cfr: f64,
    mr0: f64,
}

impl FormBState {
    fn reset(&mut self) {
        self.n = 0;
        self.mf = 0.0;
        self.mr = 0.0;
        self.m2f = 0.0;
        self.m2r = 0.0;
        self.cfr = 0.0;
        self.mr0 = 0.0;
    }
}

/// Pure-Rust `SSCP-PROB` congestion controller implementing `quinn::congestion::Controller`.
#[derive(Debug, Clone)]
pub struct ProbController {
    config: Arc<ProbConfig>,
    current_mtu: u64,
    initial_window: u64,
    cwnd: u64,
    ssthresh: u64,

    // Packet-send tracking ring to recover `tx_inflight` at send time for Form B.
    sent_ring: Box<[SentSample]>,
    tracked_inflight: u64,
    batch_acked_bytes: u64,
    batch_latest_sent: Option<Instant>,
    max_acked_sent: Option<Instant>,

    // Internal RTT estimation (RFC 6298 + expiring min-RTT base + dual-window envelope).
    quinn_srtt_us: u64,
    srtt_us: u64,
    rtt_jitter_us: u64,
    rtt_base_us: u64,
    rtt_base_ts: Option<Instant>,
    rtt_env_win_ts: Option<Instant>,
    rtt_env_prev_us: u64,
    rtt_env_curr_us: u64,

    // Byte-normalized loss estimator & marginal loss derivative state.
    delivered_bytes: u64,
    lost_bytes: u64,
    last_deliv_bytes: u64,
    last_lost_bytes: u64,
    p: u32,
    p_ema: u32,
    last_p_sample: u32,
    p_diff2_ema: f32,
    loss_wnd_segs: u32,
    w_fast: u64,
    w_slow: u64,
    win_f_sum: u128,
    win_f_cnt: u32,

    // Probabilistic logit model & Schmitt hysteresis phase.
    gamma_q16: i32,
    beta_q16: i32,
    span_ms: f32,
    cong_q: u16,
    cong_q_ema: u16,
    cong_q_delay: u16,
    phase: ProbPhase,
    dec_by_loss: bool,
    dec_until: Instant,

    // Form B online Welford moments.
    form_b: FormBState,
}

impl ProbController {
    /// Constructs a fresh [`ProbController`] starting at `now` with `current_mtu`.
    #[must_use]
    pub fn new(config: Arc<ProbConfig>, now: Instant, current_mtu: u16) -> Self {
        let mtu = u64::from(current_mtu).max(MIN_MTU_BYTES);
        let max_w = config.max_window.max(CWND_MIN_SEGS * mtu);
        let init_w = config
            .initial_window_packets
            .saturating_mul(mtu)
            .clamp(CWND_MIN_SEGS * mtu, max_w);
        let init_q = logistic(GAMMA_DEFAULT_Q16);
        Self {
            config,
            current_mtu: mtu,
            initial_window: init_w,
            cwnd: init_w,
            ssthresh: max_w,
            sent_ring: vec![SentSample::default(); SENT_RING_CAP].into_boxed_slice(),
            tracked_inflight: 0,
            batch_acked_bytes: 0,
            batch_latest_sent: None,
            max_acked_sent: None,
            quinn_srtt_us: 0,
            srtt_us: 0,
            rtt_jitter_us: 0,
            rtt_base_us: 0,
            rtt_base_ts: None,
            rtt_env_win_ts: None,
            rtt_env_prev_us: 0,
            rtt_env_curr_us: 0,
            delivered_bytes: 0,
            lost_bytes: 0,
            last_deliv_bytes: 0,
            last_lost_bytes: 0,
            p: 0,
            p_ema: 0,
            last_p_sample: 0,
            p_diff2_ema: 0.0,
            loss_wnd_segs: 0,
            w_fast: 0,
            w_slow: 0,
            win_f_sum: 0,
            win_f_cnt: 0,
            gamma_q16: GAMMA_DEFAULT_Q16,
            beta_q16: BETA_DEFAULT_Q16,
            span_ms: SPAN_INIT_MS,
            cong_q: init_q,
            cong_q_ema: init_q,
            cong_q_delay: init_q,
            phase: ProbPhase::Inc,
            dec_by_loss: false,
            dec_until: now,
            form_b: FormBState::default(),
        }
    }

    fn record_ack_sample(&mut self, sent: Instant, bytes: u64, quinn_srtt_us: u64) {
        self.batch_acked_bytes = self.batch_acked_bytes.saturating_add(bytes);
        self.batch_latest_sent = Some(self.batch_latest_sent.map_or(sent, |prev| prev.max(sent)));
        self.quinn_srtt_us = quinn_srtt_us;
    }

    fn min_window(&self) -> u64 {
        CWND_MIN_SEGS.saturating_mul(self.current_mtu)
    }

    fn rtt_est_us(&self) -> u64 {
        if self.srtt_us > 0 {
            self.srtt_us
        } else if self.quinn_srtt_us > 0 {
            self.quinn_srtt_us
        } else if self.rtt_base_us > 0 {
            self.rtt_base_us
        } else {
            RTO_MIN_US
        }
    }

    fn rtt_filt_us(&self) -> u64 {
        if self.rtt_env_curr_us == 0 {
            return if self.srtt_us > 0 {
                self.srtt_us
            } else {
                self.quinn_srtt_us
            };
        }
        if self.rtt_env_prev_us > 0 && self.rtt_env_prev_us < self.rtt_env_curr_us {
            self.rtt_env_prev_us
        } else {
            self.rtt_env_curr_us
        }
    }

    fn update_rtt(&mut self, now: Instant, raw_rtt_us: u64) {
        if raw_rtt_us == 0 {
            return;
        }
        let sample = raw_rtt_us.min(RTT_SAMPLE_MAX_US);
        self.update_rtt_envelope(now, sample);
        self.update_rtt_base(now, sample);

        if self.srtt_us == 0 {
            self.srtt_us = sample;
            self.rtt_jitter_us = 0;
            return;
        }
        let sample_i = i64::try_from(sample).unwrap_or(i64::MAX);
        let srtt_i = i64::try_from(self.srtt_us).unwrap_or(i64::MAX);
        let delta = sample_i.saturating_sub(srtt_i);
        self.srtt_us = u64::try_from((srtt_i.saturating_add(delta / 8)).max(1)).unwrap_or(1);

        let abs_delta = delta.unsigned_abs();
        let abs_delta_i = i64::try_from(abs_delta).unwrap_or(i64::MAX);
        let jit_i = i64::try_from(self.rtt_jitter_us).unwrap_or(i64::MAX);
        let next_jit = jit_i.saturating_add(abs_delta_i.saturating_sub(jit_i) / 4);
        self.rtt_jitter_us = u64::try_from(next_jit.max(0)).unwrap_or(0);
    }

    fn update_rtt_envelope(&mut self, now: Instant, rtt_us: u64) {
        let win_us = if self.rtt_base_us > 0 {
            (self.rtt_base_us >> 2).clamp(ENV_MIN_US, ENV_MAX_US)
        } else {
            ENV_MIN_US
        };
        let win = Duration::from_micros(win_us);
        match self.rtt_env_win_ts {
            None => {
                self.rtt_env_prev_us = rtt_us;
                self.rtt_env_curr_us = rtt_us;
                self.rtt_env_win_ts = Some(now);
            }
            Some(ts) if now.saturating_duration_since(ts) >= win => {
                self.rtt_env_prev_us = self.rtt_env_curr_us;
                self.rtt_env_curr_us = rtt_us;
                self.rtt_env_win_ts = Some(now);
            }
            Some(_) => {
                if rtt_us < self.rtt_env_curr_us {
                    self.rtt_env_curr_us = rtt_us;
                }
            }
        }
    }

    fn update_rtt_base(&mut self, now: Instant, rtt_us: u64) {
        if self.rtt_base_us == 0 || rtt_us <= self.rtt_base_us {
            self.rtt_base_us = rtt_us;
            self.rtt_base_ts = Some(now);
            return;
        }
        if let Some(base_ts) = self.rtt_base_ts
            && !self.config.rtt_base_expire.is_zero()
            && now.saturating_duration_since(base_ts) >= self.config.rtt_base_expire
        {
            self.rtt_base_us = rtt_us;
            self.rtt_base_ts = Some(now);
        }
    }

    fn on_sample(&mut self, now: Instant, rtt_us: u64, tx_inflight: u64) {
        if rtt_us == 0 || self.rtt_base_us == 0 {
            return;
        }
        let next_ts = if let Some(ts) = self.form_b.next_ts {
            ts
        } else {
            let win_us = self.rtt_base_us.saturating_mul(UPD_RTTS).max(1_000);
            let ts = now + Duration::from_micros(win_us);
            self.form_b.next_ts = Some(ts);
            ts
        };

        #[allow(clippy::cast_precision_loss)]
        let f_mss = (tx_inflight as f64) / (self.current_mtu as f64);
        self.win_f_sum = self.win_f_sum.saturating_add(u128::from(tx_inflight));
        self.win_f_cnt = self.win_f_cnt.saturating_add(1);

        #[allow(clippy::cast_precision_loss)]
        let rtt_sample_ms = (rtt_us as f64) / 1000.0;
        #[allow(clippy::cast_precision_loss)]
        let rtt_base_ms = (self.rtt_base_us as f64) / 1000.0;

        self.form_b.n = self.form_b.n.saturating_add(1);
        let inv_n = 1.0 / f64::from(self.form_b.n);
        let df = f_mss - self.form_b.mf;
        let dr = rtt_sample_ms - self.form_b.mr;
        self.form_b.mf += df * inv_n;
        self.form_b.mr += dr * inv_n;
        self.form_b.m2f += df * (f_mss - self.form_b.mf);
        self.form_b.m2r += dr * (rtt_sample_ms - self.form_b.mr);
        self.form_b.cfr += df * (rtt_sample_ms - self.form_b.mr);
        self.form_b.mr0 += (rtt_base_ms - self.form_b.mr0) * inv_n;

        if now < next_ts {
            return;
        }
        let win_us = self.rtt_base_us.saturating_mul(UPD_RTTS).max(1_000);
        self.form_b.next_ts = Some(now + Duration::from_micros(win_us));
        self.commit_form_b();
        self.form_b.reset();
    }

    fn commit_form_b(&mut self) {
        if self.form_b.n < MIN_SAMPLES || self.form_b.mr0 <= 0.0 {
            return;
        }
        let p_k = if self.form_b.m2f > 1e-12 && self.form_b.m2r > 1e-12 && self.form_b.cfr > 0.0 {
            ((self.form_b.cfr * self.form_b.cfr) / (self.form_b.m2f * self.form_b.m2r)).min(1.0)
        } else {
            0.0
        };
        let excess = (self.form_b.mr - self.form_b.mr0).max(0.0);
        // Clamp `s_max >= 0.1` so sub-50 us loopback/LAN RTTs never panic in `f64::clamp`.
        let s_max = (2.0 * self.form_b.mr0).max(0.1);
        let s_star = (ALPHA0 * self.form_b.mr0 + (1.0 - p_k) * excess).clamp(0.1, s_max);
        if self.span_ms <= 0.0 || !self.span_ms.is_finite() {
            #[allow(clippy::cast_possible_truncation)]
            {
                self.span_ms = (ALPHA0 * self.form_b.mr0) as f32;
            }
        }
        let s_new = f64::midpoint(f64::from(self.span_ms), s_star).max(0.1);
        #[allow(clippy::cast_possible_truncation)]
        {
            self.span_ms = s_new as f32;
        }
        #[allow(clippy::cast_possible_truncation)]
        let beta_q16 = (LOGIT_46_SPAN_Q16 / s_new + 0.5) as i32;
        self.beta_q16 = beta_q16.max(1);
        self.gamma_q16 = GAMMA_DEFAULT_Q16;
    }

    fn update_loss(&mut self) {
        let deliv = self.delivered_bytes.saturating_sub(self.last_deliv_bytes);
        let lost = self.lost_bytes.saturating_sub(self.last_lost_bytes);
        let total = deliv.saturating_add(lost);

        let mtu = self.current_mtu.max(1);
        let wnd_bytes = (self.cwnd >> 2).clamp(8 * mtu, 512 * mtu);
        if total < wnd_bytes {
            return;
        }

        let p_raw = (u128::from(lost) << 16) / u128::from(total);
        let p_sample = u32::try_from(p_raw.min(65_535)).unwrap_or(65_535);
        self.loss_wnd_segs = u32::try_from((total / mtu).max(8)).unwrap_or(u32::MAX);

        let w_sample = if self.win_f_cnt > 0 {
            u64::try_from(self.win_f_sum / u128::from(self.win_f_cnt))
                .unwrap_or(self.cwnd)
                .max(mtu)
        } else {
            self.cwnd.max(mtu)
        };
        self.win_f_sum = 0;
        self.win_f_cnt = 0;

        if self.w_fast == 0 {
            self.w_fast = w_sample;
            self.w_slow = w_sample;
        } else {
            #[allow(clippy::cast_precision_loss)]
            let dp_s = ((p_sample as f32) - (self.last_p_sample as f32)) / 65_536.0;
            let half_d2 = 0.5 * dp_s * dp_s;
            if self.p_diff2_ema <= 0.0 && half_d2 > 0.0 {
                self.p_diff2_ema = half_d2;
            } else {
                self.p_diff2_ema = (self.p_diff2_ema * 15.0 + half_d2) * (1.0 / 16.0);
            }
            self.w_fast = (self.w_fast.saturating_mul(3).saturating_add(w_sample)) >> 2;
            self.w_slow = (self.w_slow.saturating_mul(15).saturating_add(w_sample)) >> 4;
        }

        self.last_p_sample = p_sample;
        self.p = (self.p.saturating_mul(3).saturating_add(p_sample)) >> 2;
        self.p_ema = (self.p_ema.saturating_mul(15).saturating_add(p_sample)) >> 4;
        self.last_deliv_bytes = self.delivered_bytes;
        self.last_lost_bytes = self.lost_bytes;
    }

    fn loss_deriv(&self) -> u16 {
        if self.w_fast == 0 || self.w_slow == 0 {
            return 0;
        }
        #[allow(clippy::cast_precision_loss)]
        let pf = (self.p as f32) / 65_536.0;
        #[allow(clippy::cast_precision_loss)]
        let ps = (self.p_ema as f32) / 65_536.0;
        #[allow(clippy::cast_precision_loss)]
        let denom_n = self.loss_wnd_segs.max(8) as f32;
        let var_iid = (ps * (1.0 - ps)) / denom_n;
        let gate = DP_SIGMA_K * (var_iid.max(self.p_diff2_ema) / DP_VAR_INV).sqrt();

        #[allow(clippy::cast_precision_loss)]
        let (dp, dw_rel) = if self.w_fast > self.w_slow && self.p > self.p_ema {
            (
                pf - ps,
                ((self.w_fast - self.w_slow) as f32) / (self.w_fast as f32),
            )
        } else if self.dec_by_loss
            && self.last_p_sample > 0
            && self.w_fast < self.w_slow
            && self.p < self.p_ema
        {
            (
                ps - pf,
                ((self.w_slow - self.w_fast) as f32) / (self.w_fast as f32),
            )
        } else {
            return 0;
        };

        if dp <= gate || !dp.is_finite() {
            return 0;
        }
        let q = ((dp / (1.0 - ps).max(0.02)) / dw_rel.max(1e-4)).clamp(0.0, 1.0);
        #[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss)]
        {
            (q * 65_535.0) as u16
        }
    }

    fn eval(&mut self) {
        let rtt_filt_us = self.rtt_filt_us();
        let p_eff = self.p.min(self.p_ema);
        let d_q_ms = if self.rtt_base_us > 0 && rtt_filt_us > self.rtt_base_us {
            #[allow(clippy::cast_precision_loss)]
            let raw_excess = ((rtt_filt_us - self.rtt_base_us) as f32) / 1000.0;
            #[allow(clippy::cast_precision_loss)]
            let jitter_ms = (self.rtt_jitter_us as f32) / 1000.0;
            (raw_excess - JITTER_K * jitter_ms).max(0.0)
        } else {
            0.0
        };

        #[allow(clippy::cast_precision_loss)]
        let gamma = (self.gamma_q16 as f32) / 65_536.0;
        #[allow(clippy::cast_precision_loss)]
        let beta_d = (self.beta_q16 as f32) / 65_536.0;
        #[allow(clippy::cast_precision_loss)]
        let p = ((p_eff as f32) / 65_536.0).min(0.98);

        let z_delay = (gamma + beta_d * d_q_ms).clamp(-20.0, 20.0);
        let z_loss = gamma + BETA_P * ((p * p) / (1.0 - p));
        let z_total = z_delay.max(z_loss).clamp(-20.0, 20.0);

        #[allow(clippy::cast_possible_truncation)]
        {
            self.cong_q_delay = logistic((z_delay * 65_536.0) as i32);
            let q_cap = logistic((z_total * 65_536.0) as i32);
            let q_deriv = self.loss_deriv();
            self.cong_q = q_cap.max(q_deriv);
        }

        if self.cong_q_ema == 0 {
            self.cong_q_ema = self.cong_q;
        } else {
            let ema = (u32::from(self.cong_q_ema) * 7 + u32::from(self.cong_q)) >> 3;
            self.cong_q_ema = u16::try_from(ema.min(u32::from(u16::MAX))).unwrap_or(u16::MAX);
        }
    }

    fn update_phase(&mut self, now: Instant) {
        match self.phase {
            ProbPhase::Inc => {
                if self.cong_q >= Q_HIGH_U16 {
                    self.phase = ProbPhase::Dec;
                    if self.cong_q_delay < Q_HIGH_U16 {
                        self.dec_by_loss = true;
                        self.dec_until = now + Duration::from_micros(self.rtt_est_us());
                    } else {
                        self.dec_by_loss = false;
                        self.dec_until = now;
                    }
                    self.ssthresh = 0;
                }
            }
            ProbPhase::Dec => {
                if self.dec_by_loss {
                    if now >= self.dec_until && self.cong_q < Q_HIGH_U16 {
                        self.dec_by_loss = false;
                        self.phase = ProbPhase::Inc;
                    }
                } else if self.cong_q_delay <= Q_LOW_U16
                    && self.cong_q < Q_HIGH_U16
                    && now >= self.dec_until
                {
                    self.phase = ProbPhase::Inc;
                }
            }
        }
    }

    fn inc_mod(&self, q: f32) -> f32 {
        let q0 = f32::from(logistic(self.gamma_q16)) / 65_535.0;
        let denom = 1.0 - q0;
        if denom > 0.01 {
            ((1.0 - q) / denom).clamp(0.0, 1.0)
        } else {
            1.0
        }
    }

    fn update_cwnd(&mut self, now: Instant, acked: u64, in_flight: u64, app_limited: bool) {
        let q = f32::from(self.cong_q) / 65_535.0;
        #[allow(clippy::cast_precision_loss)]
        let mut w = self.cwnd as f32;
        #[allow(clippy::cast_precision_loss)]
        let w_min = self.min_window() as f32;
        #[allow(clippy::cast_precision_loss)]
        let w_max = self.config.max_window.max(self.min_window()) as f32;
        #[allow(clippy::cast_precision_loss)]
        let acked_f = acked as f32;

        self.update_phase(now);

        match self.phase {
            ProbPhase::Inc => {
                if app_limited {
                    return;
                }
                let m = self.inc_mod(q);
                if self.cwnd < self.ssthresh {
                    w += m * acked_f;
                } else {
                    #[allow(clippy::cast_precision_loss)]
                    let mtu_f = self.current_mtu as f32;
                    w += C_INC * (mtu_f / w.max(1.0)).sqrt() * m * acked_f;
                }
            }
            ProbPhase::Dec => {
                let rate = BETA_DEC * (q / Q_HIGH_F);
                #[allow(clippy::cast_precision_loss)]
                let pipe = in_flight.saturating_add(acked) as f32;
                let mut denom_bytes = pipe.max(w);
                if self.dec_by_loss {
                    #[allow(clippy::cast_precision_loss)]
                    let pf = (self.p as f32) / 65_536.0;
                    denom_bytes *= (1.0 - pf).max(0.25);
                }
                if denom_bytes > 1.0 {
                    w -= rate * w * (acked_f / denom_bytes);
                }
            }
        }

        if !w.is_finite() {
            w = w_min;
        }
        #[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss)]
        {
            self.cwnd = (w.clamp(w_min, w_max) + 0.5) as u64;
        }
    }
}

impl Controller for ProbController {
    fn on_sent(&mut self, now: Instant, bytes: u64, last_packet_number: u64) {
        self.tracked_inflight = self.tracked_inflight.saturating_add(bytes);
        let idx = usize::try_from(last_packet_number).unwrap_or(0) & SENT_RING_MASK;
        self.sent_ring[idx] = SentSample {
            pkt_num: last_packet_number,
            sent: Some(now),
            tx_inflight: self.tracked_inflight,
        };
    }

    fn on_ack(
        &mut self,
        _now: Instant,
        sent: Instant,
        bytes: u64,
        _app_limited: bool,
        rtt: &RttEstimator,
    ) {
        let quinn_srtt_us = u64::try_from(rtt.get().as_micros()).unwrap_or(u64::MAX);
        self.record_ack_sample(sent, bytes, quinn_srtt_us);
    }

    fn on_end_acks(
        &mut self,
        now: Instant,
        in_flight: u64,
        app_limited: bool,
        largest_packet_num_acked: Option<u64>,
    ) {
        self.tracked_inflight = in_flight;
        let acked = std::mem::take(&mut self.batch_acked_bytes);
        let latest_sent = self.batch_latest_sent.take();
        if acked == 0 {
            return;
        }
        self.delivered_bytes = self.delivered_bytes.saturating_add(acked);

        // Gate by `latest_sent` monotonicity (not `pkt_num`) because QUIC resets packet numbers
        // across Initial, Handshake, and Data spaces.
        if let Some(sent_ts) = latest_sent
            && self.max_acked_sent.is_none_or(|prev| sent_ts > prev)
        {
            self.max_acked_sent = Some(sent_ts);
            let tx_inflight = largest_packet_num_acked
                .map(|pkt| self.sent_ring[usize::try_from(pkt).unwrap_or(0) & SENT_RING_MASK])
                .filter(|slot| {
                    Some(slot.pkt_num) == largest_packet_num_acked
                        && slot.tx_inflight > 0
                        && slot.sent == Some(sent_ts)
                })
                .map_or_else(
                    || in_flight.saturating_add(acked).max(self.current_mtu),
                    |slot| slot.tx_inflight,
                );
            let raw_rtt_us = u64::try_from(now.saturating_duration_since(sent_ts).as_micros())
                .unwrap_or(u64::MAX);
            self.update_rtt(now, raw_rtt_us);
            if !app_limited {
                self.on_sample(now, raw_rtt_us, tx_inflight);
            }
        }

        self.update_loss();
        self.eval();
        self.update_cwnd(now, acked, in_flight, app_limited);
    }

    fn on_congestion_event(
        &mut self,
        _now: Instant,
        _sent: Instant,
        is_persistent_congestion: bool,
        lost_bytes: u64,
    ) {
        self.tracked_inflight = self.tracked_inflight.saturating_sub(lost_bytes);
        let penalty_bytes = if lost_bytes > 0 {
            lost_bytes
        } else {
            // Treat ECN CE (`lost_bytes == 0`) as one MTU loss event so ECN signals register.
            self.current_mtu
        };
        self.lost_bytes = self.lost_bytes.saturating_add(penalty_bytes);
        if is_persistent_congestion {
            // Push both fast and slow loss estimates upward (matching `sscp_prob_on_timeout`) so
            // `p_eff = min(p, p_ema)` registers sustained blackouts without wiping cwnd to 2*MTU.
            self.p = (self.p.saturating_mul(7).saturating_add(65_535)) >> 3;
            self.p_ema = (self.p_ema.saturating_mul(7).saturating_add(65_535)) >> 3;
        }
    }

    fn on_mtu_update(&mut self, new_mtu: u16) {
        self.current_mtu = u64::from(new_mtu).max(MIN_MTU_BYTES);
        self.cwnd = self.cwnd.max(self.min_window());
    }

    fn window(&self) -> u64 {
        self.cwnd
    }

    fn metrics(&self) -> ControllerMetrics {
        let mut m = ControllerMetrics::default();
        m.congestion_window = self.cwnd;
        m.ssthresh = (self.ssthresh > 0).then_some(self.ssthresh);
        m.pacing_rate =
            (self.srtt_us > 0).then(|| self.cwnd.saturating_mul(8_000_000) / self.srtt_us);
        m
    }

    fn clone_box(&self) -> Box<dyn Controller> {
        Box::new(self.clone())
    }

    fn initial_window(&self) -> u64 {
        self.initial_window
    }

    fn into_any(self: Box<Self>) -> Box<dyn Any> {
        self
    }
}

fn logistic(z_q16: i32) -> u16 {
    #[allow(clippy::cast_precision_loss)]
    let zf = ((z_q16 as f32) / 65_536.0).clamp(-20.0, 20.0);
    let qf = 1.0_f32 / (1.0_f32 + (-zf).exp());
    #[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss)]
    {
        (qf * 65_535.0_f32).clamp(0.0, 65_535.0) as u16
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn make_prob(now: Instant) -> ProbController {
        ProbController::new(Arc::new(ProbConfig::default()), now, 1280)
    }

    fn ack_one(
        cc: &mut ProbController,
        pkt: u64,
        sent: Instant,
        now: Instant,
        bytes: u64,
        in_flight: u64,
        app_limited: bool,
    ) {
        cc.on_sent(sent, bytes, pkt);
        cc.record_ack_sample(sent, bytes, 100_000);
        cc.on_end_acks(now, in_flight, app_limited, Some(pkt));
    }

    #[test]
    fn slow_start_grows_and_app_limited_holds_window() {
        let t0 = Instant::now();
        let mut cc = make_prob(t0);
        let init = cc.window();
        assert_eq!(init, 10 * 1280);

        for i in 1..=20u64 {
            let sent = t0 + Duration::from_millis(i * 2);
            let now = sent + Duration::from_millis(50);
            let w = cc.window();
            ack_one(&mut cc, i, sent, now, 1280, w, false);
        }
        let after_ss = cc.window();
        assert!(
            after_ss > init,
            "slow start should grow cwnd ({after_ss} <= {init})"
        );

        for i in 21..=40u64 {
            let sent = t0 + Duration::from_millis(i * 2);
            let now = sent + Duration::from_millis(50);
            ack_one(&mut cc, i, sent, now, 1280, 1280, true);
        }
        assert_eq!(
            cc.window(),
            after_ss,
            "app_limited ACKs must not grow cwnd in INC phase"
        );
    }

    #[test]
    fn exogenous_random_loss_does_not_collapse_window() {
        let t0 = Instant::now();
        let mut cc = make_prob(t0);
        // Prime steady window with clean RTTs.
        let mut pkt = 0u64;
        for i in 0..80u64 {
            pkt += 1;
            let sent = t0 + Duration::from_millis(i * 5);
            let now = sent + Duration::from_millis(180);
            ack_one(&mut cc, pkt, sent, now, 1280, 32 * 1280, false);
        }
        let peak = cc.window();
        assert!(peak > 30 * 1280);

        // Inject steady ~13.5% i.i.d. loss at constant 180 ms RTT (like office 5G Wi-Fi R44).
        for i in 80..400u64 {
            pkt += 1;
            let sent = t0 + Duration::from_millis(i * 5);
            let now = sent + Duration::from_millis(180);
            if i % 7 == 0 {
                cc.on_congestion_event(now, sent, false, 1280);
            } else {
                ack_one(&mut cc, pkt, sent, now, 1280, 32 * 1280, false);
            }
        }
        assert!(
            cc.window() > peak / 2,
            "PROB should resist 13.5% exogenous i.i.d. loss (peak={peak}, after={})",
            cc.window()
        );
    }

    #[test]
    fn self_inflicted_delay_inflation_triggers_dec_and_route_step_expires_base() {
        let t0 = Instant::now();
        let mut cc = make_prob(t0);
        let mut pkt = 0u64;
        // Baseline 100 ms RTT.
        for i in 0..60u64 {
            pkt += 1;
            let sent = t0 + Duration::from_millis(i * 20);
            let now = sent + Duration::from_millis(100);
            ack_one(&mut cc, pkt, sent, now, 1280, 40 * 1280, false);
        }
        let before_q = cc.window();
        // Sustained +60 ms self-attributed queueing delay.
        for i in 60..140u64 {
            pkt += 1;
            let sent = t0 + Duration::from_millis(i * 20);
            let now = sent + Duration::from_millis(160);
            ack_one(&mut cc, pkt, sent, now, 1280, 60 * 1280, false);
        }
        assert_eq!(
            cc.phase,
            ProbPhase::Dec,
            "queue buildup must enter DEC phase"
        );
        assert!(cc.window() < before_q, "DEC phase must drain cwnd");

        // Advance past 10 s `rtt_base_expire`: base RTT must refresh upward to new route RTT.
        let t_later = t0 + Duration::from_secs(15);
        pkt += 1;
        ack_one(
            &mut cc,
            pkt,
            t_later,
            t_later + Duration::from_millis(190),
            1280,
            20 * 1280,
            false,
        );
        assert_eq!(
            cc.rtt_base_us, 190_000,
            "rtt_base must expire and adopt new route RTT"
        );
    }

    #[test]
    fn rising_marginal_loss_derivative_triggers_policer_dec() {
        let t0 = Instant::now();
        let mut cc = make_prob(t0);
        // Simulate window growing while loss rises sharply (zero-buffer token-bucket policer).
        cc.w_slow = 20 * 1280;
        cc.w_fast = 40 * 1280;
        cc.p_ema = 1_310; // ~0.02 * 65536
        // Real zero-buffer policer drops excess above rate (~40-50% when W doubles).
        cc.p = 26_214; // ~0.40 * 65536
        cc.loss_wnd_segs = 64;
        cc.p_diff2_ema = 0.0001;
        let q_k = cc.loss_deriv();
        assert!(
            q_k >= Q_HIGH_U16,
            "marginal loss derivative K should trigger DEC on policer surge (got {q_k})"
        );
    }

    #[test]
    fn persistent_congestion_and_mtu_update_stay_safe() {
        let t0 = Instant::now();
        let mut cc = make_prob(t0);
        cc.on_mtu_update(1400);
        assert_eq!(cc.current_mtu, 1400);
        cc.on_congestion_event(t0, t0, true, 1400);
        assert!(cc.p > 0);
        assert!(cc.window() >= 2 * 1400);
        let m = cc.metrics();
        assert_eq!(m.congestion_window, cc.window());
    }

    #[test]
    fn sub_50us_rtt_never_panics_in_form_b() {
        let t0 = Instant::now();
        let mut cc = make_prob(t0);
        for i in 1..=20u64 {
            let sent = t0 + Duration::from_micros(i * 100);
            let now = sent + Duration::from_micros(20);
            ack_one(&mut cc, i, sent, now, 1280, 16 * 1280, false);
        }
        assert!(cc.beta_q16 > 0);
        assert!(cc.span_ms >= 0.1);
    }

    #[test]
    fn quic_space_reset_does_not_suppress_data_space_rtt_samples() {
        let t0 = Instant::now();
        let mut cc = make_prob(t0);
        // Handshake space acks packet numbers 0..=5.
        for pkt in 0..=5u64 {
            let sent = t0 + Duration::from_millis(pkt * 10);
            ack_one(
                &mut cc,
                pkt,
                sent,
                sent + Duration::from_millis(50),
                1280,
                4 * 1280,
                false,
            );
        }
        // Data space restarts at packet number 0 later in time.
        let data_sent = t0 + Duration::from_millis(120);
        ack_one(
            &mut cc,
            0,
            data_sent,
            data_sent + Duration::from_millis(80),
            1280,
            8 * 1280,
            false,
        );
        assert!(
            cc.srtt_us > 50_000,
            "Data space pkt 0 must update RTT (got {})",
            cc.srtt_us
        );
    }
}
