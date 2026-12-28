//! PTP-free baseline-anchored gauge fixing (`BaselineWindow` + `i128`-anchored PCG solver) and
//! non-tautological 4-timestamp `CLOCK_MONOTONIC_RAW` closure verification.

use std::collections::{HashMap, VecDeque};

use nozdormu_proto::NodeId;

/// Number of 60-second buckets in the 24-hour rolling lower-envelope baseline window.
pub const BASELINE_BUCKETS: usize = 1_440;
/// Duration of one baseline bucket (`60 s`).
pub const BUCKET_NS: u64 = 60_000_000_000;
/// Total baseline horizon (`24 h`).
pub const HORIZON_NS: u64 = BUCKET_NS * (BASELINE_BUCKETS as u64);
/// Maximum downward glitch magnitude accepted without 3-sample confirmation (`50 ms`).
pub const GLITCH_DROP_NS: i64 = 50_000_000;
/// Excursion gate holding upward path shifts out of the quiet drift fit (`3 ms`).
pub const QUIET_EXCURSION_NS: i64 = 3_000_000;
/// Maximum allowed crystal oscillator frequency skew (`+-500 ppm`).
pub const MAX_DRIFT_PPM: f64 = 500.0;
/// Maximum allowed cycle closure inconsistency before marking `attribution_valid = false` (`2 ms`).
pub const MAX_CLOSURE_ERROR_NS: i64 = 2_000_000;
/// Maximum time a node may stay disconnected from the quiet anchor before invalidating attribution (`3600 s`).
pub const MAX_ANCHOR_STALE_NS: u64 = 3_600_000_000_000;
/// Loss threshold (`Q0.16`, `10%`) defining the quiet subgraph.
pub const QUIET_LOSS_MAX_Q16: u16 = 6_554;

/// A single `(min_raw_offset_ns, sample_mono_ns)` observation in a 60-second bucket.
#[derive(Debug, Clone, Copy)]
struct EnvelopeBucket {
    bucket_idx: u64,
    min_offset_ns: i64,
    sample_mono_ns: u64,
}

/// Per-directed-incoming-edge 24-hour rolling lower-envelope baseline with robust two-stage
/// linear regression for crystal frequency skew (`+-500 ppm`).
#[derive(Debug, Clone)]
pub struct BaselineWindow {
    buckets: VecDeque<EnvelopeBucket>,
    pending_drop_count: u8,
    pending_drop_min: Option<(i64, u64)>,
    drift_ppm: f64,
    anchor_offset_ns: i64,
    anchor_mono_ns: u64,
    initialized: bool,
}

impl Default for BaselineWindow {
    fn default() -> Self {
        Self::new()
    }
}

impl BaselineWindow {
    /// Creates an empty [`BaselineWindow`].
    #[must_use]
    pub fn new() -> Self {
        Self {
            buckets: VecDeque::with_capacity(64),
            pending_drop_count: 0,
            pending_drop_min: None,
            drift_ppm: 0.0,
            anchor_offset_ns: 0,
            anchor_mono_ns: 0,
            initialized: false,
        }
    }

    /// Returns the estimated crystal frequency skew in parts per million (`[-500, 500]`).
    #[must_use]
    pub const fn drift_ppm(&self) -> f64 {
        self.drift_ppm
    }

    /// Predicts the quiet-period baseline raw offset at `mono_ns` using `i128` arithmetic to avoid
    /// 52-day `f64` ULP stalls.
    #[must_use]
    pub fn baseline_at(&self, mono_ns: u64) -> Option<i64> {
        if !self.initialized {
            return None;
        }
        let dt_ns = i128::from(mono_ns) - i128::from(self.anchor_mono_ns);
        #[allow(clippy::cast_precision_loss, clippy::cast_possible_truncation)]
        let drift_delta = ((dt_ns as f64) * self.drift_ppm * 1e-6).round() as i128;
        let predicted = i128::from(self.anchor_offset_ns).saturating_add(drift_delta);
        i64::try_from(predicted.clamp(i128::from(i64::MIN), i128::from(i64::MAX))).ok()
    }

    /// Feeds one raw one-way offset sample (`rx_mono_ns - tx_mono_ns`) recorded at `sample_mono_ns`.
    pub fn observe(&mut self, raw_offset_ns: i64, sample_mono_ns: u64) {
        self.evict_old(sample_mono_ns);

        if let Some(predicted) = self.baseline_at(sample_mono_ns) {
            if raw_offset_ns < predicted.saturating_sub(GLITCH_DROP_NS) {
                self.pending_drop_count = self.pending_drop_count.saturating_add(1);
                let update_pending = match self.pending_drop_min {
                    Some((prev_off, _)) => raw_offset_ns < prev_off,
                    None => true,
                };
                if update_pending {
                    self.pending_drop_min = Some((raw_offset_ns, sample_mono_ns));
                }
                if self.pending_drop_count < 3 {
                    return;
                }
                // 3 consecutive low samples confirm a real clock step or route shortening.
                if let Some((drop_off, drop_ts)) = self.pending_drop_min.take() {
                    self.buckets.clear();
                    self.insert_bucket(drop_off, drop_ts);
                    self.drift_ppm = 0.0;
                    self.anchor_offset_ns = drop_off;
                    self.anchor_mono_ns = drop_ts;
                    self.pending_drop_count = 0;
                    return;
                }
            } else {
                self.pending_drop_count = 0;
                self.pending_drop_min = None;
            }
        }

        // Excursion gate: hold sustained upward path shifts out of the quiet drift fit once
        // enough buckets exist to estimate crystal drift (`>= 4` buckets), while still letting
        // initial bootstrap absorb up to `+-500 ppm` clock skew across the first 4 minutes.
        if self.buckets.len() >= 4
            && let Some(predicted) = self.baseline_at(sample_mono_ns)
            && raw_offset_ns > predicted.saturating_add(QUIET_EXCURSION_NS)
        {
            return;
        }

        self.insert_bucket(raw_offset_ns, sample_mono_ns);
        self.refit();
    }

    fn evict_old(&mut self, now_mono_ns: u64) {
        while let Some(front) = self.buckets.front() {
            if now_mono_ns.saturating_sub(front.sample_mono_ns) > HORIZON_NS {
                self.buckets.pop_front();
            } else {
                break;
            }
        }
        if self.buckets.is_empty() {
            self.initialized = false;
            self.drift_ppm = 0.0;
        }
    }

    fn insert_bucket(&mut self, raw_offset_ns: i64, sample_mono_ns: u64) {
        let bucket_idx = sample_mono_ns / BUCKET_NS;
        if let Some(back) = self.buckets.back_mut()
            && back.bucket_idx == bucket_idx
        {
            if raw_offset_ns < back.min_offset_ns {
                back.min_offset_ns = raw_offset_ns;
                back.sample_mono_ns = sample_mono_ns;
            }
            return;
        }
        if self.buckets.len() >= BASELINE_BUCKETS {
            self.buckets.pop_front();
        }
        self.buckets.push_back(EnvelopeBucket {
            bucket_idx,
            min_offset_ns: raw_offset_ns,
            sample_mono_ns,
        });
    }

    #[allow(clippy::cast_precision_loss, clippy::cast_possible_truncation)]
    fn refit(&mut self) {
        let Some(first) = self.buckets.front().copied() else {
            self.initialized = false;
            return;
        };
        if self.buckets.len() < 4 {
            let min_b = self
                .buckets
                .iter()
                .min_by_key(|b| b.min_offset_ns)
                .copied()
                .unwrap_or(first);
            self.anchor_offset_ns = min_b.min_offset_ns;
            self.anchor_mono_ns = min_b.sample_mono_ns;
            self.drift_ppm = 0.0;
            self.initialized = true;
            return;
        }

        let t0 = first.sample_mono_ns;
        let y0 = first.min_offset_ns;
        let pts: Vec<(f64, f64)> = self
            .buckets
            .iter()
            .map(|b| {
                let dt_s = (i128::from(b.sample_mono_ns) - i128::from(t0)) as f64 * 1e-9;
                let dy_ns = (i128::from(b.min_offset_ns) - i128::from(y0)) as f64;
                (dt_s, dy_ns)
            })
            .collect();

        // Stage 1: OLS over all quiet buckets.
        let (slope1, intercept1) = fit_ols(&pts);

        // Stage 2: Refit on the lower half of residuals to hug the true lower envelope.
        let mut residuals: Vec<(f64, f64, f64)> = pts
            .iter()
            .map(|&(x, y)| (x, y, y - (intercept1 + slope1 * x)))
            .collect();
        residuals.sort_by(|a, b| a.2.total_cmp(&b.2));
        let keep = (residuals.len() / 2).max(2);
        let lower_pts: Vec<(f64, f64)> =
            residuals[..keep].iter().map(|&(x, y, _)| (x, y)).collect();
        let (slope2, intercept2) = fit_ols(&lower_pts);

        // Convert slope from ns/s to ppm (1 ppm = 1000 ns/s).
        let ppm = (slope2 * 1e-3).clamp(-MAX_DRIFT_PPM, MAX_DRIFT_PPM);
        self.drift_ppm = if ppm.is_finite() { ppm } else { 0.0 };
        self.anchor_mono_ns = t0;
        let intercept_i64 = intercept2.round() as i64;
        self.anchor_offset_ns = y0.saturating_add(intercept_i64);
        self.initialized = true;
    }
}

#[allow(clippy::cast_precision_loss)]
fn fit_ols(pts: &[(f64, f64)]) -> (f64, f64) {
    let n = pts.len() as f64;
    if n < 2.0 {
        return (0.0, pts.first().map_or(0.0, |p| p.1));
    }
    let mean_x = pts.iter().map(|p| p.0).sum::<f64>() / n;
    let mean_y = pts.iter().map(|p| p.1).sum::<f64>() / n;
    let mut num = 0.0;
    let mut den = 0.0;
    for &(x, y) in pts {
        let dx = x - mean_x;
        num += dx * (y - mean_y);
        den += dx * dx;
    }
    if den <= 1e-9 {
        return (0.0, mean_y);
    }
    let slope = num / den;
    let intercept = mean_y - slope * mean_x;
    (slope, intercept)
}

/// Observation for a single directed edge `(src -> dst)` supplied to [`ClusterGaugeSolver`].
#[derive(Debug, Clone)]
pub struct DirectedGaugeObservation {
    /// Sending node.
    pub src: NodeId,
    /// Receiving node.
    pub dst: NodeId,
    /// Raw one-way offset `rx_mono_ns - tx_mono_ns` measured at `dst`.
    pub raw_offset_ns: i64,
    /// Quiet-period baseline offset predicted by `dst`'s [`BaselineWindow`].
    pub baseline_offset_ns: i64,
    /// Receiver-observed 4-timestamp RTT (`CLOCK_MONOTONIC_RAW`) in microseconds.
    pub rtt_4ts_us: u32,
    /// Rolling quiet RTT floor in microseconds.
    pub rtt_floor_us: u32,
    /// Smoothed jitter in microseconds.
    pub jitter_us: u32,
    /// Short-window packet loss in `Q0.16`.
    pub loss_q16: u16,
}

/// Computed directional delay estimate produced by [`ClusterGaugeSolver`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DirectedLinkEstimate {
    /// Estimated upward one-way delay shift above the quiet baseline (`µs`).
    pub owd_shift_us: u32,
    /// Estimated effective one-way delay (`rtt_floor/2 + owd_shift_us`, or `rtt_4ts/2` fallback).
    pub effective_owd_us: u32,
    /// 4-timestamp RTT (`µs`).
    pub rtt_4ts_us: u32,
    /// Rolling quiet RTT floor (`µs`).
    pub rtt_floor_us: u32,
    /// Smoothed jitter (`µs`).
    pub jitter_us: u32,
    /// Short-window packet loss (`Q0.16`).
    pub loss_q16: u16,
    /// `false` if gauge closure failed or anchor became stale (caller falls back to `rtt_4ts/2`).
    pub attribution_valid: bool,
}

#[derive(Debug, Clone, Copy)]
struct NodePotential {
    offset_ns: i128,
    last_solved_ns: u64,
}

/// Cluster-wide RTT-gated `(offset, drift)` gauge solver with `i128`-anchored Jacobi PCG and
/// non-tautological 4-timestamp RTT closure verification.
#[derive(Debug, Default)]
pub struct ClusterGaugeSolver {
    potentials: HashMap<NodeId, NodePotential>,
}

impl ClusterGaugeSolver {
    /// Creates a new [`ClusterGaugeSolver`].
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Computes relative clock potentials over the quiet subgraph and estimates one-way delay
    /// shifts for every observed directed edge.
    #[allow(
        clippy::cast_precision_loss,
        clippy::cast_possible_truncation,
        clippy::cast_sign_loss,
        clippy::too_many_lines
    )]
    pub fn solve(
        &mut self,
        anchor: &NodeId,
        edges: &[DirectedGaugeObservation],
        now_mono_ns: u64,
    ) -> HashMap<(NodeId, NodeId), DirectedLinkEstimate> {
        let mut nodes: Vec<NodeId> = Vec::new();
        let mut node_idx: HashMap<NodeId, usize> = HashMap::new();
        let mut add_node = |id: &NodeId| -> usize {
            if let Some(&idx) = node_idx.get(id) {
                idx
            } else {
                let idx = nodes.len();
                node_idx.insert(id.clone(), idx);
                nodes.push(id.clone());
                idx
            }
        };
        add_node(anchor);
        for e in edges {
            add_node(&e.src);
            add_node(&e.dst);
        }

        // Index directed observations for bidirectional pair lookup.
        let mut by_pair: HashMap<(usize, usize), &DirectedGaugeObservation> =
            HashMap::with_capacity(edges.len());
        for e in edges {
            by_pair.insert((node_idx[&e.src], node_idx[&e.dst]), e);
        }

        // Build quiet bidirectional constraints: delta_theta(u->v) = (m_uv - m_vu) / 2.
        let mut constraints: Vec<(usize, usize, f64, f64)> = Vec::new();
        for (&(u, v), e_uv) in &by_pair {
            if u >= v {
                continue;
            }
            let Some(e_vu) = by_pair.get(&(v, u)) else {
                continue;
            };
            let rtt_floor = e_uv.rtt_floor_us.min(e_vu.rtt_floor_us);
            let rtt_cur = e_uv.rtt_4ts_us.min(e_vu.rtt_4ts_us);
            let is_quiet = rtt_cur <= rtt_floor.saturating_add(3_000)
                && e_uv.loss_q16 <= QUIET_LOSS_MAX_Q16
                && e_vu.loss_q16 <= QUIET_LOSS_MAX_Q16;
            if !is_quiet {
                continue;
            }
            // Work relative to baseline shift so static offset does not kill f64 precision.
            let m_uv = i128::from(e_uv.raw_offset_ns) - i128::from(e_uv.baseline_offset_ns);
            let m_vu = i128::from(e_vu.raw_offset_ns) - i128::from(e_vu.baseline_offset_ns);
            let delta_ns = (m_uv - m_vu) as f64 * 0.5;
            let jitter_ms =
                (f64::from(e_uv.jitter_us.max(e_vu.jitter_us).max(200)) / 1000.0).max(0.2);
            let weight = 1.0 / (jitter_ms * jitter_ms);
            constraints.push((u, v, delta_ns, weight));
        }

        let n = nodes.len();
        let solved_delta = solve_jacobi_pcg(n, &constraints);
        let connected = find_connected_to_anchor(n, &constraints);

        for (i, node) in nodes.iter().enumerate() {
            if connected[i] {
                let d = solved_delta[i].round() as i128;
                self.potentials.insert(
                    node.clone(),
                    NodePotential {
                        offset_ns: d,
                        last_solved_ns: now_mono_ns,
                    },
                );
            }
        }

        // Non-tautological 4-TS RTT closure cross-check across bidirectional pairs.
        let mut closure_ok: HashMap<(NodeId, NodeId), bool> = HashMap::new();
        for (&(u, v), e_uv) in &by_pair {
            if u >= v {
                continue;
            }
            if let Some(e_vu) = by_pair.get(&(v, u)) {
                let m_uv = i128::from(e_uv.raw_offset_ns) - i128::from(e_uv.baseline_offset_ns);
                let m_vu = i128::from(e_vu.raw_offset_ns) - i128::from(e_vu.baseline_offset_ns);
                let sum_shift = m_uv + m_vu;
                let rtt_shift =
                    (i128::from(e_uv.rtt_4ts_us) - i128::from(e_uv.rtt_floor_us)) * 1_000;
                // Only flag severe closure violations on pairs where both raw offsets and RTT agree.
                let err = (sum_shift - rtt_shift).abs();
                let ok = err <= i128::from(MAX_CLOSURE_ERROR_NS)
                    || e_uv.rtt_4ts_us > e_uv.rtt_floor_us.saturating_add(5_000)
                    || e_vu.rtt_4ts_us > e_vu.rtt_floor_us.saturating_add(5_000);
                closure_ok.insert((e_uv.src.clone(), e_uv.dst.clone()), ok);
                closure_ok.insert((e_vu.src.clone(), e_vu.dst.clone()), ok);
            }
        }

        let mut out = HashMap::with_capacity(edges.len());
        for e in edges {
            let src_idx = node_idx[&e.src];
            let dst_idx = node_idx[&e.dst];
            let src_pot = self.potentials.get(&e.src);
            let dst_pot = self.potentials.get(&e.dst);
            let anchor_fresh = src_pot.is_some_and(|p| {
                now_mono_ns.saturating_sub(p.last_solved_ns) <= MAX_ANCHOR_STALE_NS
            }) && dst_pot.is_some_and(|p| {
                now_mono_ns.saturating_sub(p.last_solved_ns) <= MAX_ANCHOR_STALE_NS
            });
            let pair_ok = closure_ok
                .get(&(e.src.clone(), e.dst.clone()))
                .copied()
                .unwrap_or(false);
            let valid = (connected[src_idx] && connected[dst_idx] || anchor_fresh) && pair_ok;

            let raw_shift_ns = i128::from(e.raw_offset_ns) - i128::from(e.baseline_offset_ns);
            let pot_diff = match (src_pot, dst_pot) {
                (Some(ps), Some(pd)) => pd.offset_ns - ps.offset_ns,
                _ => 0,
            };
            let owd_shift_us = if valid {
                let adj_ns = (raw_shift_ns - pot_diff).max(0);
                u32::try_from(adj_ns / 1_000).unwrap_or(u32::MAX)
            } else {
                e.rtt_4ts_us.saturating_sub(e.rtt_floor_us) / 2
            };

            let base_owd = e.rtt_floor_us / 2;
            let effective_owd_us = if valid {
                base_owd.saturating_add(owd_shift_us)
            } else {
                e.rtt_4ts_us / 2
            };

            out.insert(
                (e.src.clone(), e.dst.clone()),
                DirectedLinkEstimate {
                    owd_shift_us,
                    effective_owd_us,
                    rtt_4ts_us: e.rtt_4ts_us,
                    rtt_floor_us: e.rtt_floor_us,
                    jitter_us: e.jitter_us,
                    loss_q16: e.loss_q16,
                    attribution_valid: valid,
                },
            );
        }
        out
    }
}

fn find_connected_to_anchor(n: usize, constraints: &[(usize, usize, f64, f64)]) -> Vec<bool> {
    let mut adj: Vec<Vec<usize>> = vec![Vec::new(); n];
    for &(u, v, _, _) in constraints {
        adj[u].push(v);
        adj[v].push(u);
    }
    let mut visited = vec![false; n];
    let mut queue = VecDeque::new();
    if n > 0 {
        visited[0] = true;
        queue.push_back(0);
    }
    while let Some(u) = queue.pop_front() {
        for &v in &adj[u] {
            if !visited[v] {
                visited[v] = true;
                queue.push_back(v);
            }
        }
    }
    visited
}

fn solve_jacobi_pcg(n: usize, constraints: &[(usize, usize, f64, f64)]) -> Vec<f64> {
    let mut solution = vec![0.0f64; n];
    if n <= 1 || constraints.is_empty() {
        return solution;
    }
    // Build normal equations A x = b with node 0 pinned to 0.
    let mut diag = vec![0.0f64; n];
    let mut rhs = vec![0.0f64; n];
    for &(u, v, delta, w) in constraints {
        // Minimize sum w * ((x_v - x_u) - delta)^2
        if u > 0 {
            diag[u] += w;
            rhs[u] -= w * delta;
        }
        if v > 0 {
            diag[v] += w;
            rhs[v] += w * delta;
        }
    }
    let mut residual = rhs;
    let mut precond: Vec<f64> = (0..n)
        .map(|i| {
            if i > 0 && diag[i] > 1e-12 {
                residual[i] / diag[i]
            } else {
                0.0
            }
        })
        .collect();
    let mut dir = precond.clone();
    let mut rz: f64 = (1..n).map(|i| residual[i] * precond[i]).sum();
    if rz <= 1e-12 {
        return solution;
    }

    let mut a_dir = vec![0.0f64; n];
    for _ in 0..64 {
        a_dir.fill(0.0);
        for &(u, v, _, w) in constraints {
            let diff = dir[v] - dir[u];
            if u > 0 {
                a_dir[u] -= w * diff;
            }
            if v > 0 {
                a_dir[v] += w * diff;
            }
        }
        let pap: f64 = (1..n).map(|i| dir[i] * a_dir[i]).sum();
        if pap <= 1e-18 {
            break;
        }
        let alpha = rz / pap;
        let mut max_step = 0.0f64;
        for i in 1..n {
            let step = alpha * dir[i];
            solution[i] += step;
            residual[i] -= alpha * a_dir[i];
            if step.abs() > max_step {
                max_step = step.abs();
            }
        }
        // Converged when max update < 1 µs (1000 ns).
        if max_step < 1_000.0 {
            break;
        }
        for i in 1..n {
            precond[i] = if diag[i] > 1e-12 {
                residual[i] / diag[i]
            } else {
                0.0
            };
        }
        let rz_new: f64 = (1..n).map(|i| residual[i] * precond[i]).sum();
        if rz_new <= 1e-12 {
            break;
        }
        let beta = rz_new / rz;
        for i in 1..n {
            dir[i] = precond[i] + beta * dir[i];
        }
        rz = rz_new;
    }
    solution
}
