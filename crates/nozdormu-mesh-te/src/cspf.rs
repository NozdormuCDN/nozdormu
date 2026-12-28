//! Three-color directed bounded-hop CSPF solver (`Download`, `Upload`, `Interactive`) with
//! hysteresis, `windlord` `Q0.16` early congestion weighting, `splitmix64` anti-herding confirm
//! jitter, node-disjoint standby pairs, and `Observe / Simulate / Enforce` execution gating.

use std::collections::{HashMap, HashSet};

use nozdormu_proto::{
    MeshEdgeEgressSummaryDto, MeshExecutionMode, MeshRouteColor, NodeId, UpstreamPoolId,
};
use windlord::prob::core::Q_LOW_U16;

/// Default maximum intermediate relay hops (`Edge -> R1 -> R2 -> Origin`).
pub const DEFAULT_MAX_RELAY_HOPS: u8 = 2;
/// Hard ceiling on intermediate relay hops (`<= 3`).
pub const HARD_MAX_RELAY_HOPS: u8 = 3;
/// Minimum absolute improvement required to switch a healthy path (`5 ms`).
pub const MIN_SWITCH_IMPROVEMENT_US: u64 = 5_000;
/// Minimum relative improvement required to switch a healthy path (`12%`).
pub const MIN_SWITCH_IMPROVEMENT_PCT: u64 = 12;
/// Base number of consecutive confirmation ticks before non-fault switching.
pub const BASE_CONFIRM_TICKS: u32 = 3;
/// Minimum hold time before another non-fault switch is allowed (`20 s`).
pub const MIN_HOLD_MS: u64 = 20_000;
/// Loss threshold (`Q0.16`, `15%`) that triggers immediate emergency override.
pub const EMERGENCY_LOSS_Q16: u16 = 9_830;
/// Origin error-rate threshold (basis points, `20%`) that triggers immediate override.
pub const EMERGENCY_ERROR_BPS: u16 = 2_000;

/// Directed peer-to-peer link metrics ingested by [`CspfSolver`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DirectedPeerEdge {
    /// Sending `PoP` node.
    pub src: NodeId,
    /// Receiving `PoP` node.
    pub dst: NodeId,
    /// Effective one-way delay in microseconds (baseline-anchored or `rtt/2` fallback).
    pub effective_owd_us: u32,
    /// Smoothed jitter in microseconds.
    pub jitter_us: u32,
    /// Packet loss in `Q0.16` (`0..=65535`).
    pub loss_q16: u16,
    /// `windlord` smoothed `Q0.16` congestion probability (`0..=65535`).
    pub windlord_q_ema_u16: u16,
    /// Estimated link bandwidth in kbps (`0` if unknown).
    pub est_bw_kbps: u32,
    /// Whether this directed link is currently live.
    pub healthy: bool,
}

/// `PoP`-to-Origin last-mile leg metrics advertised by each egress-capable `PoP`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OriginLegEdge {
    /// Egress `PoP` node identifier.
    pub pop: NodeId,
    /// Target origin upstream pool identifier.
    pub pool_id: UpstreamPoolId,
    /// Whether the `PoP`'s direct leg to the origin pool is healthy.
    pub healthy: bool,
    /// Passive TTFB EWMA in microseconds.
    pub ttfb_ewma_us: u32,
    /// Observed reverse goodput in kbps (`0` if unknown).
    pub rev_goodput_kbps: u32,
    /// Origin error rate in basis points (`0..=10_000`).
    pub error_rate_bps: u16,
    /// `windlord` smoothed `Q0.16` congestion probability on this egress leg.
    pub windlord_q_ema_u16: u16,
}

/// Complete graph snapshot supplied to [`CspfSolver::recompute`].
#[derive(Debug, Clone, Default)]
pub struct MeshTopologySnapshot {
    /// Directed PoP-to-PoP edges.
    pub peer_edges: Vec<DirectedPeerEdge>,
    /// PoP-to-Origin legs.
    pub origin_legs: Vec<OriginLegEdge>,
    /// Nodes allowed to act as intermediate transit relays (missing = allowed).
    pub relay_allowed: HashMap<NodeId, bool>,
}

/// Selected path decision for a single `(UpstreamPoolId, MeshRouteColor)` key.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ComputedRoute {
    /// Ordered intermediate relay `PoPs` + terminal exit `PoP` (empty when direct from `self_node`).
    pub hops: Vec<NodeId>,
    /// Optional node-disjoint backup relay path (populated for [`MeshRouteColor::Interactive`]).
    pub standby_hops: Option<Vec<NodeId>>,
    /// Weighted path cost in microseconds.
    pub cost_us: u64,
    /// Estimated bottleneck bandwidth in kbps (`0` if unknown).
    pub bottleneck_bw_kbps: u32,
    /// Maximum `windlord` `Q0.16` congestion probability along the active direction.
    pub max_cong_q16: u16,
    /// Whether all legs on this path are healthy.
    pub healthy: bool,
}

/// Lock-free compiled route table published via `ArcSwap` for data-plane lookups.
#[derive(Debug, Clone, Default)]
pub struct CompiledMeshRouteTable {
    /// Active execution mode that produced this table.
    pub mode: MeshExecutionMode,
    /// Active enforced routes (empty unless `mode == Enforce`).
    routes: HashMap<(UpstreamPoolId, MeshRouteColor), ComputedRoute>,
    /// Counterfactual optimal routes (populated in `Simulate` and `Enforce`).
    simulated_routes: HashMap<(UpstreamPoolId, MeshRouteColor), ComputedRoute>,
    /// Estimated total latency savings in microseconds compared to direct paths.
    pub simulated_saved_us: u64,
    /// Per-pool egress summaries for telemetry / `GSLB`.
    pub egress_summaries: Vec<MeshEdgeEgressSummaryDto>,
}

impl CompiledMeshRouteTable {
    /// Creates an empty route table stamped with `mode`.
    #[must_use]
    pub fn empty(mode: MeshExecutionMode) -> Self {
        Self {
            mode,
            ..Self::default()
        }
    }

    /// Returns the active enforced relay hops for `(pool_id, color)` (`None` means use direct local pool).
    #[must_use]
    pub fn lookup_enforced(
        &self,
        pool_id: &UpstreamPoolId,
        color: MeshRouteColor,
    ) -> Option<&ComputedRoute> {
        if !self.mode.enforces_routes() {
            return None;
        }
        let route = self.routes.get(&(pool_id.clone(), color))?;
        (!route.hops.is_empty()).then_some(route)
    }

    /// Returns the counterfactual/computed route for diagnostics regardless of mode.
    #[must_use]
    pub fn lookup_simulated(
        &self,
        pool_id: &UpstreamPoolId,
        color: MeshRouteColor,
    ) -> Option<&ComputedRoute> {
        self.simulated_routes.get(&(pool_id.clone(), color))
    }

    /// Returns the number of enforced non-direct routes currently installed.
    #[must_use]
    pub fn active_relay_count(&self) -> usize {
        if !self.mode.enforces_routes() {
            return 0;
        }
        self.routes.values().filter(|r| !r.hops.is_empty()).count()
    }
}

/// Deterministic `splitmix64` hash used to stagger route confirmation ticks across busy `PoPs`.
#[must_use]
pub const fn splitmix64(mut x: u64) -> u64 {
    x = x.wrapping_add(0x9e37_79b9_7f4a_7c15);
    x = (x ^ (x >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
    x = (x ^ (x >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
    x ^ (x >> 31)
}

/// Computes the deterministic anti-herding confirm-tick jitter bit (`0` or `1`) when any local
/// first hop is experiencing `windlord` queuing pressure (`>= Q_LOW_U16`).
#[must_use]
pub const fn confirm_jitter_bit(
    node_hash: u64,
    pool_hash: u64,
    tick: u64,
    any_first_hop_busy: bool,
) -> u32 {
    if !any_first_hop_busy {
        return 0;
    }
    (splitmix64(node_hash ^ pool_hash.rotate_left(17) ^ tick.rotate_left(31)) & 1) as u32
}

#[derive(Debug, Clone)]
struct PolicyState {
    active: ComputedRoute,
    last_switch_ms: u64,
    candidate_hops: Option<Vec<NodeId>>,
    confirm_count: u32,
}

/// Stateful per-node three-color directional CSPF solver with hysteresis and anti-herding jitter.
#[derive(Debug)]
pub struct CspfSolver {
    self_node: NodeId,
    max_relay_hops: u8,
    min_bw_kbps: u32,
    tick: u64,
    reroutes_total: u64,
    states: HashMap<(UpstreamPoolId, MeshRouteColor), PolicyState>,
}

impl CspfSolver {
    /// Creates a new [`CspfSolver`] rooted at `self_node`.
    #[must_use]
    pub fn new(self_node: NodeId, max_relay_hops: u8) -> Self {
        Self {
            self_node,
            max_relay_hops: max_relay_hops.min(HARD_MAX_RELAY_HOPS),
            min_bw_kbps: 0,
            tick: 0,
            reroutes_total: 0,
            states: HashMap::new(),
        }
    }

    /// Configures an optional minimum bottleneck bandwidth threshold (widest-then-shortest filter).
    pub const fn set_min_bw_kbps(&mut self, min_bw_kbps: u32) {
        self.min_bw_kbps = min_bw_kbps;
    }

    /// Updates `max_relay_hops` (clamped to `0..=3`).
    pub fn set_max_relay_hops(&mut self, max_relay_hops: u8) {
        self.max_relay_hops = max_relay_hops.min(HARD_MAX_RELAY_HOPS);
    }

    /// Clears cached hysteresis state when transitioning into [`MeshExecutionMode::Enforce`] so
    /// operators see immediate adoption of the best computed route.
    pub fn reset_hysteresis_states(&mut self) {
        self.states.clear();
    }

    /// Total number of route switches committed since startup.
    #[must_use]
    pub const fn reroutes_total(&self) -> u64 {
        self.reroutes_total
    }

    /// Recomputes optimal paths for all known pools and colors and emits a [`CompiledMeshRouteTable`].
    #[allow(clippy::too_many_lines)]
    pub fn recompute(
        &mut self,
        topology: &MeshTopologySnapshot,
        mode: MeshExecutionMode,
        now_ms: u64,
    ) -> CompiledMeshRouteTable {
        self.tick = self.tick.saturating_add(1);
        if mode == MeshExecutionMode::Off {
            return CompiledMeshRouteTable {
                mode,
                ..CompiledMeshRouteTable::default()
            };
        }

        let mut peer_map: HashMap<(&NodeId, &NodeId), &DirectedPeerEdge> =
            HashMap::with_capacity(topology.peer_edges.len());
        let mut adj: HashMap<&NodeId, Vec<&NodeId>> = HashMap::new();
        let mut any_first_hop_busy = false;
        for edge in &topology.peer_edges {
            peer_map.insert((&edge.src, &edge.dst), edge);
            if edge.healthy {
                adj.entry(&edge.src).or_default().push(&edge.dst);
            }
            if edge.src == self.self_node && edge.windlord_q_ema_u16 >= Q_LOW_U16 {
                any_first_hop_busy = true;
            }
        }
        let mut pools: Vec<UpstreamPoolId> = Vec::new();
        let mut pool_seen: HashSet<&UpstreamPoolId> = HashSet::new();
        let mut origin_map: HashMap<(&NodeId, &UpstreamPoolId), &OriginLegEdge> =
            HashMap::with_capacity(topology.origin_legs.len());
        for leg in &topology.origin_legs {
            origin_map.insert((&leg.pop, &leg.pool_id), leg);
            if pool_seen.insert(&leg.pool_id) {
                pools.push(leg.pool_id.clone());
            }
        }
        pools.sort();

        let node_hash = fnv1a_64(self.self_node.as_str().as_bytes());
        let mut routes = HashMap::new();
        let mut simulated_routes = HashMap::new();
        let mut simulated_saved_us = 0u64;
        let mut egress_summaries = Vec::with_capacity(pools.len());

        for pool_id in &pools {
            let pool_hash = fnv1a_64(pool_id.as_str().as_bytes());
            let direct_origin = origin_map.get(&(&self.self_node, pool_id)).copied();
            let direct_healthy =
                direct_origin.is_some_and(|l| l.healthy && l.error_rate_bps < EMERGENCY_ERROR_BPS);

            let mut dl_active_route: Option<ComputedRoute> = None;

            for color in [
                MeshRouteColor::Download,
                MeshRouteColor::Upload,
                MeshRouteColor::Interactive,
            ] {
                let candidates = self.enumerate_candidates(
                    pool_id,
                    color,
                    &peer_map,
                    &adj,
                    &origin_map,
                    &topology.relay_allowed,
                    None,
                );
                let best_raw = select_best_candidate(&candidates, self.min_bw_kbps);
                let Some(mut best) = best_raw else {
                    continue;
                };

                if color == MeshRouteColor::Interactive && !best.hops.is_empty() {
                    let excluded: HashSet<NodeId> = best.hops.iter().cloned().collect();
                    let backups = self.enumerate_candidates(
                        pool_id,
                        color,
                        &peer_map,
                        &adj,
                        &origin_map,
                        &topology.relay_allowed,
                        Some(&excluded),
                    );
                    if let Some(backup) = select_best_candidate(&backups, 0) {
                        best.standby_hops = Some(backup.hops);
                    }
                }

                // Track counterfactual savings versus direct leg.
                if let Some(direct) = candidates.iter().find(|c| c.hops.is_empty())
                    && best.cost_us < direct.cost_us
                {
                    simulated_saved_us =
                        simulated_saved_us.saturating_add(direct.cost_us - best.cost_us);
                }

                let key = (pool_id.clone(), color);
                simulated_routes.insert(key.clone(), best.clone());

                let chosen = self.apply_hysteresis(
                    &key,
                    &candidates,
                    best,
                    node_hash,
                    pool_hash,
                    any_first_hop_busy,
                    now_ms,
                );

                if color == MeshRouteColor::Download {
                    dl_active_route = Some(chosen.clone());
                }
                if mode == MeshExecutionMode::Enforce {
                    routes.insert(key, chosen);
                }
            }

            if let Some(dl) = dl_active_route {
                let active_path = if mode == MeshExecutionMode::Enforce {
                    dl.hops.clone()
                } else {
                    Vec::new()
                };
                let relay_rescued = !direct_healthy && dl.healthy && !dl.hops.is_empty();
                egress_summaries.push(MeshEdgeEgressSummaryDto {
                    pool_id: pool_id.clone(),
                    direct_healthy,
                    relay_rescued,
                    effective_cost_ms: u32::try_from(dl.cost_us / 1_000).unwrap_or(u32::MAX),
                    bottleneck_bw_kbps: dl.bottleneck_bw_kbps,
                    egress_cong_q16: dl.max_cong_q16,
                    active_relay_path: active_path,
                });
            }
        }

        CompiledMeshRouteTable {
            mode,
            routes,
            simulated_routes,
            simulated_saved_us,
            egress_summaries,
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn apply_hysteresis(
        &mut self,
        key: &(UpstreamPoolId, MeshRouteColor),
        candidates: &[ComputedRoute],
        best: ComputedRoute,
        node_hash: u64,
        pool_hash: u64,
        any_first_hop_busy: bool,
        now_ms: u64,
    ) -> ComputedRoute {
        let Some(state) = self.states.get_mut(key) else {
            self.states.insert(
                key.clone(),
                PolicyState {
                    active: best.clone(),
                    last_switch_ms: now_ms,
                    candidate_hops: None,
                    confirm_count: 0,
                },
            );
            return best;
        };

        // Refresh the cost/health of the currently active path against the latest topology.
        let current_fresh = candidates
            .iter()
            .find(|c| c.hops == state.active.hops)
            .cloned();
        let active_is_healthy = current_fresh.as_ref().is_some_and(|c| c.healthy);

        // Emergency override: immediate switch when active path dies or is severely impaired.
        if !active_is_healthy && best.healthy {
            state.active = best.clone();
            state.last_switch_ms = now_ms;
            state.candidate_hops = None;
            state.confirm_count = 0;
            self.reroutes_total = self.reroutes_total.saturating_add(1);
            return best;
        }

        if let Some(fresh) = current_fresh {
            state.active = fresh;
        } else {
            state.active.healthy = false;
        }

        if best.hops == state.active.hops {
            state.candidate_hops = None;
            state.confirm_count = 0;
            return state.active.clone();
        }

        // Check hold-down timer and improvement hysteresis threshold for non-fault switches.
        let held_ms = now_ms.saturating_sub(state.last_switch_ms);
        let pct_threshold = state
            .active
            .cost_us
            .saturating_mul(MIN_SWITCH_IMPROVEMENT_PCT)
            / 100;
        let required_gain = MIN_SWITCH_IMPROVEMENT_US.max(pct_threshold);
        let actual_gain = state.active.cost_us.saturating_sub(best.cost_us);

        if held_ms < MIN_HOLD_MS || actual_gain < required_gain {
            state.candidate_hops = None;
            state.confirm_count = 0;
            return state.active.clone();
        }

        let needed = BASE_CONFIRM_TICKS.saturating_add(confirm_jitter_bit(
            node_hash,
            pool_hash,
            self.tick,
            any_first_hop_busy,
        ));
        if state.candidate_hops.as_ref() == Some(&best.hops) {
            state.confirm_count = state.confirm_count.saturating_add(1);
        } else {
            state.candidate_hops = Some(best.hops.clone());
            state.confirm_count = 1;
        }

        if state.confirm_count >= needed {
            state.active = best.clone();
            state.last_switch_ms = now_ms;
            state.candidate_hops = None;
            state.confirm_count = 0;
            self.reroutes_total = self.reroutes_total.saturating_add(1);
        }
        state.active.clone()
    }

    #[allow(clippy::too_many_arguments)]
    fn enumerate_candidates(
        &self,
        pool_id: &UpstreamPoolId,
        color: MeshRouteColor,
        peer_map: &HashMap<(&NodeId, &NodeId), &DirectedPeerEdge>,
        adj: &HashMap<&NodeId, Vec<&NodeId>>,
        origin_map: &HashMap<(&NodeId, &UpstreamPoolId), &OriginLegEdge>,
        relay_allowed: &HashMap<NodeId, bool>,
        excluded: Option<&HashSet<NodeId>>,
    ) -> Vec<ComputedRoute> {
        let mut out = Vec::new();
        let mut path: Vec<NodeId> = Vec::with_capacity(usize::from(self.max_relay_hops));
        self.dfs_paths(
            &self.self_node,
            pool_id,
            color,
            peer_map,
            adj,
            origin_map,
            relay_allowed,
            excluded,
            &mut path,
            &mut out,
        );
        out
    }

    #[allow(clippy::too_many_arguments)]
    fn dfs_paths(
        &self,
        cur: &NodeId,
        pool_id: &UpstreamPoolId,
        color: MeshRouteColor,
        peer_map: &HashMap<(&NodeId, &NodeId), &DirectedPeerEdge>,
        adj: &HashMap<&NodeId, Vec<&NodeId>>,
        origin_map: &HashMap<(&NodeId, &UpstreamPoolId), &OriginLegEdge>,
        relay_allowed: &HashMap<NodeId, bool>,
        excluded: Option<&HashSet<NodeId>>,
        path: &mut Vec<NodeId>,
        out: &mut Vec<ComputedRoute>,
    ) {
        if let Some(leg) = origin_map.get(&(cur, pool_id)).copied() {
            out.push(score_path(&self.self_node, path, leg, color, peer_map));
        }

        if path.len() >= usize::from(self.max_relay_hops) {
            return;
        }
        let Some(neighbors) = adj.get(cur) else {
            return;
        };
        for &next in neighbors {
            if next == &self.self_node || path.contains(next) {
                continue;
            }
            if excluded.is_some_and(|ex| ex.contains(next)) {
                continue;
            }
            if !relay_allowed.get(next).copied().unwrap_or(true) {
                continue;
            }
            // Also require reverse peer edge metadata to exist so both directions are accounted for.
            if !peer_map.contains_key(&(next, cur)) {
                continue;
            }
            path.push(next.clone());
            self.dfs_paths(
                next,
                pool_id,
                color,
                peer_map,
                adj,
                origin_map,
                relay_allowed,
                excluded,
                path,
                out,
            );
            path.pop();
        }
    }
}

fn select_best_candidate(candidates: &[ComputedRoute], min_bw_kbps: u32) -> Option<ComputedRoute> {
    let healthy: Vec<&ComputedRoute> = candidates.iter().filter(|c| c.healthy).collect();
    if !healthy.is_empty() {
        if min_bw_kbps > 0 {
            let wide: Vec<&ComputedRoute> = healthy
                .iter()
                .copied()
                .filter(|c| c.bottleneck_bw_kbps == 0 || c.bottleneck_bw_kbps >= min_bw_kbps)
                .collect();
            if let Some(best) = wide.into_iter().min_by_key(|c| (c.cost_us, c.hops.len())) {
                return Some(best.clone());
            }
        }
        return healthy
            .into_iter()
            .min_by_key(|c| (c.cost_us, c.hops.len()))
            .cloned();
    }
    candidates
        .iter()
        .min_by_key(|c| (c.cost_us, c.hops.len()))
        .cloned()
}

#[allow(clippy::too_many_lines)]
fn score_path(
    self_node: &NodeId,
    hops: &[NodeId],
    origin_leg: &OriginLegEdge,
    color: MeshRouteColor,
    peer_map: &HashMap<(&NodeId, &NodeId), &DirectedPeerEdge>,
) -> ComputedRoute {
    let mut fwd_delay_us = 0u64;
    let mut rev_delay_us = 0u64;
    let mut fwd_penalty_us = 0u64;
    let mut rev_penalty_us = 0u64;
    let mut jitter_us = 0u64;
    let mut max_cong_q16 = origin_leg.windlord_q_ema_u16;
    let mut bottleneck_bw = origin_leg.rev_goodput_kbps;
    let mut healthy = origin_leg.healthy && origin_leg.error_rate_bps < EMERGENCY_ERROR_BPS;

    let mut prev = self_node;
    for hop in hops {
        let fwd = peer_map.get(&(prev, hop)).copied();
        let rev = peer_map.get(&(hop, prev)).copied();
        if let (Some(f), Some(r)) = (fwd, rev) {
            if !f.healthy
                || !r.healthy
                || f.loss_q16 >= EMERGENCY_LOSS_Q16
                || r.loss_q16 >= EMERGENCY_LOSS_Q16
            {
                healthy = false;
            }
            fwd_delay_us = fwd_delay_us.saturating_add(u64::from(f.effective_owd_us));
            rev_delay_us = rev_delay_us.saturating_add(u64::from(r.effective_owd_us));
            fwd_penalty_us = fwd_penalty_us
                .saturating_add(loss_penalty_us(f.loss_q16))
                .saturating_add(prob_penalty_us(f.windlord_q_ema_u16));
            rev_penalty_us = rev_penalty_us
                .saturating_add(loss_penalty_us(r.loss_q16))
                .saturating_add(prob_penalty_us(r.windlord_q_ema_u16));
            jitter_us = jitter_us
                .saturating_add(u64::from(f.jitter_us))
                .saturating_add(u64::from(r.jitter_us));

            let dir_q = match color {
                MeshRouteColor::Download => r.windlord_q_ema_u16,
                MeshRouteColor::Upload => f.windlord_q_ema_u16,
                MeshRouteColor::Interactive => f.windlord_q_ema_u16.max(r.windlord_q_ema_u16),
            };
            max_cong_q16 = max_cong_q16.max(dir_q);

            let leg_bw = match color {
                MeshRouteColor::Download => r.est_bw_kbps,
                MeshRouteColor::Upload => f.est_bw_kbps,
                MeshRouteColor::Interactive => {
                    if f.est_bw_kbps > 0 && r.est_bw_kbps > 0 {
                        f.est_bw_kbps.min(r.est_bw_kbps)
                    } else {
                        f.est_bw_kbps.max(r.est_bw_kbps)
                    }
                }
            };
            if leg_bw > 0 {
                bottleneck_bw = if bottleneck_bw == 0 {
                    leg_bw
                } else {
                    bottleneck_bw.min(leg_bw)
                };
            }
        } else {
            healthy = false;
            fwd_delay_us = fwd_delay_us.saturating_add(5_000_000);
            rev_delay_us = rev_delay_us.saturating_add(5_000_000);
        }
        prev = hop;
    }

    let origin_goodput_penalty_us =
        if color == MeshRouteColor::Download && origin_leg.rev_goodput_kbps > 0 {
            1_000_000_000 / u64::from(origin_leg.rev_goodput_kbps)
        } else {
            0
        };
    let origin_cost_us = u64::from(origin_leg.ttfb_ewma_us)
        .saturating_add(prob_penalty_us(origin_leg.windlord_q_ema_u16))
        .saturating_add(u64::from(origin_leg.error_rate_bps) * 20)
        .saturating_add(origin_goodput_penalty_us);
    // Small fixed transit overhead per relay hop so ties cleanly prefer Direct.
    let hop_overhead_us = (hops.len() as u64).saturating_mul(500);

    let mut cost_us = match color {
        MeshRouteColor::Download => {
            (rev_delay_us.saturating_mul(85) + fwd_delay_us.saturating_mul(15)) / 100
                + rev_penalty_us
                + origin_cost_us
                + hop_overhead_us
        }
        MeshRouteColor::Upload => {
            (fwd_delay_us.saturating_mul(85) + rev_delay_us.saturating_mul(15)) / 100
                + fwd_penalty_us
                + origin_cost_us
                + hop_overhead_us
        }
        MeshRouteColor::Interactive => fwd_delay_us
            .saturating_add(rev_delay_us)
            .saturating_add(jitter_us)
            .saturating_add(fwd_penalty_us)
            .saturating_add(rev_penalty_us)
            .saturating_add(origin_cost_us)
            .saturating_add(hop_overhead_us),
    };
    if !healthy {
        cost_us = cost_us.saturating_add(10_000_000);
    }

    ComputedRoute {
        hops: hops.to_vec(),
        standby_hops: None,
        cost_us,
        bottleneck_bw_kbps: bottleneck_bw,
        max_cong_q16,
        healthy,
    }
}

const fn loss_penalty_us(loss_q16: u16) -> u64 {
    // 1% loss (655 Q16) adds ~6.5 ms effective penalty; 10% adds ~65 ms.
    (loss_q16 as u64).saturating_mul(10)
}

const fn prob_penalty_us(q_ema_u16: u16) -> u64 {
    // Early windlord congestion penalty starting above Q_LOW_U16 (0.40) so traffic shifts
    // before packet loss occurs.
    if q_ema_u16 < Q_LOW_U16 {
        0
    } else {
        ((q_ema_u16 - Q_LOW_U16) as u64).saturating_mul(2)
    }
}

fn fnv1a_64(bytes: &[u8]) -> u64 {
    let mut h = 0xcbf2_9ce4_8422_2325u64;
    for &b in bytes {
        h ^= u64::from(b);
        h = h.wrapping_mul(0x0100_0000_01b3);
    }
    h
}
