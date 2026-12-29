//! Authenticated UDP one-way probes, `Fast-Attack` step detection, replay-guarded P2P
//! `PopLsaV1` flooding, and the live `tokio` probing/CSPF runtime.

use std::collections::{HashMap, VecDeque};
use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

use arc_swap::ArcSwap;
use nozdormu_proto::{
    MeshExecutionMode, MeshNodeTelemetryDto, MeshPeerEndpointDto, NodeId, UpstreamPoolId,
};
use parking_lot::{Mutex, RwLock};
use serde::{Deserialize, Serialize};
use tokio::net::UdpSocket;
use tokio::sync::watch;
use tokio::task::JoinHandle;
use tracing::{debug, warn};

use crate::clock_gauge::{BaselineWindow, ClusterGaugeSolver, DirectedGaugeObservation};
use crate::crypto::{derive_lsa_origin_key, derive_pair_probe_key, sign_hmac_128, verify_hmac_128};
use crate::cspf::{
    CompiledMeshRouteTable, CspfSolver, DirectedPeerEdge, MeshTopologySnapshot, OriginLegEdge,
};
use crate::error::MeshError;
use crate::liveness::{DataLivenessTracker, LivenessVerdict};

/// Wire frame magic header (`"NZM1"`).
pub const FRAME_MAGIC: [u8; 4] = *b"NZM1";
/// Frame kind byte for authenticated UDP one-way probes.
pub const FRAME_KIND_PROBE: u8 = 0x01;
/// Frame kind byte for authenticated P2P link-state advertisements.
pub const FRAME_KIND_LSA: u8 = 0x02;
/// Truncated HMAC-SHA256 tag length in bytes.
pub const HMAC_TAG_LEN: usize = 16;
/// Maximum allowed UDP probe/LSA frame size (`<= 1,232 B` safe IPv6 MTU).
pub const MAX_WIRE_FRAME_LEN: usize = 1_232;
/// Fast-attack upward delay step threshold (`20 ms`).
pub const FAST_ATTACK_STEP_US: u32 = 20_000;
/// Rate limit between urgent Fast-Attack LSAs (`250 ms`).
pub const FAST_ATTACK_MIN_INTERVAL_NS: u64 = 250_000_000;
/// Active / degraded probe interval (`50 ms`).
pub const PROBE_INTERVAL_FAST: Duration = Duration::from_millis(50);
/// Quiet stable probe interval (`500 ms`).
pub const PROBE_INTERVAL_QUIET: Duration = Duration::from_millis(500);

/// Authenticated UDP probe payload (`0x01`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProbeFrameV1 {
    /// Sending `PoP` identifier.
    pub sender: NodeId,
    /// Sender boot epoch (random/monotonic per process start).
    pub boot_epoch: u64,
    /// Sender monotonic sequence number.
    pub seq: u64,
    /// Sender monotonic transmit timestamp (`ns` relative to sender start).
    pub tx_mono_ns: u64,
    /// Echoed sequence number of the last probe received from the peer.
    pub echo_seq: u64,
    /// Echoed peer transmit timestamp (`ns`).
    pub echo_peer_tx_ns: u64,
    /// Local dwell time (`ns`) between receiving the echoed probe and sending this reply.
    pub echo_dwell_ns: u64,
    /// Sender's observed `windlord` `Q0.16` congestion probability toward the peer.
    pub windlord_q_ema_u16: u16,
    /// Sender's estimated bandwidth toward the peer in kbps (`0` if unknown).
    pub est_bw_kbps: u32,
}

/// Directed peer edge summary carried inside [`PopLsaV1`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DirectedPeerEdgeV1 {
    /// Peer receiving traffic from `originator` (or sending traffic to `originator`).
    pub peer: NodeId,
    /// Raw offset `rx_mono_ns - tx_mono_ns` observed on incoming edge `peer -> originator`.
    pub raw_offset_ns: i64,
    /// Quiet-period baseline offset predicted on `peer -> originator`.
    pub baseline_offset_ns: i64,
    /// Estimated upward one-way delay shift (`µs`).
    pub owd_shift_us: u32,
    /// Receiver 4-timestamp RTT (`µs`).
    pub rtt_4ts_us: u32,
    /// Rolling quiet RTT floor (`µs`).
    pub rtt_floor_us: u32,
    /// Smoothed jitter (`µs`).
    pub jitter_us: u32,
    /// Short-window loss in `Q0.16`.
    pub loss_q16: u16,
    /// `windlord` smoothed `Q0.16` congestion probability.
    pub windlord_q_ema_u16: u16,
    /// Estimated bandwidth in kbps (`0` if unknown).
    pub est_bw_kbps: u32,
    /// Whether this edge is live (`ProbeHealthy` or `SavedByData`).
    pub healthy: bool,
    /// Whether gauge attribution is valid (false falls back to `rtt_4ts/2`).
    pub attribution_valid: bool,
}

/// PoP-to-Origin last-mile leg summary carried inside [`PopLsaV1`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OriginLegEdgeV1 {
    /// Target origin upstream pool identifier.
    pub pool_id: UpstreamPoolId,
    /// Whether the `PoP`'s direct leg to the pool is healthy.
    pub healthy: bool,
    /// Passive TTFB EWMA in microseconds.
    pub ttfb_ewma_us: u32,
    /// Observed reverse goodput in kbps.
    pub rev_goodput_kbps: u32,
    /// Origin error rate in basis points (`0..=10_000`).
    pub error_rate_bps: u16,
    /// `windlord` smoothed `Q0.16` congestion probability on egress.
    pub windlord_q_ema_u16: u16,
}

/// Authenticated P2P link-state advertisement (`0x02`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PopLsaV1 {
    /// Originating `PoP` identifier.
    pub originator: NodeId,
    /// Originator boot epoch.
    pub boot_epoch: u64,
    /// Monotonic LSA sequence number.
    pub lsa_seq: u64,
    /// Remaining flood hop count (`0` stops forwarding).
    pub ttl_hops: u8,
    /// Directed incoming edges observed by `originator` (`peer -> originator`).
    pub peers: Vec<DirectedPeerEdgeV1>,
    /// Direct origin pool legs observed by `originator`.
    pub origins: Vec<OriginLegEdgeV1>,
}

/// Decoded and HMAC-verified wire frame.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DecodedMeshFrame {
    /// Verified probe frame.
    Probe(ProbeFrameV1),
    /// Verified LSA frame.
    Lsa(PopLsaV1),
}

/// Encodes and signs a [`ProbeFrameV1`] into a compact UDP datagram.
///
/// # Errors
///
/// Returns [`MeshError::Wire`] on serialization failure or MTU overflow.
pub fn encode_signed_probe(key: &[u8; 32], probe: &ProbeFrameV1) -> Result<Vec<u8>, MeshError> {
    encode_signed_frame(FRAME_KIND_PROBE, key, probe)
}

/// Encodes and signs a [`PopLsaV1`] into a compact UDP datagram.
///
/// # Errors
///
/// Returns [`MeshError::Wire`] on serialization failure or MTU overflow.
pub fn encode_signed_lsa(key: &[u8; 32], lsa: &PopLsaV1) -> Result<Vec<u8>, MeshError> {
    encode_signed_frame(FRAME_KIND_LSA, key, lsa)
}

fn encode_signed_frame<T: Serialize>(
    kind: u8,
    key: &[u8; 32],
    body: &T,
) -> Result<Vec<u8>, MeshError> {
    let encoded_body =
        postcard::to_stdvec(body).map_err(|e| MeshError::Wire(format!("postcard encode: {e}")))?;
    let total = FRAME_MAGIC.len() + 1 + encoded_body.len() + HMAC_TAG_LEN;
    if total > MAX_WIRE_FRAME_LEN {
        return Err(MeshError::Wire(format!(
            "frame size {total} exceeds MTU limit {MAX_WIRE_FRAME_LEN}"
        )));
    }
    let mut out = Vec::with_capacity(total);
    out.extend_from_slice(&FRAME_MAGIC);
    out.push(kind);
    out.extend_from_slice(&encoded_body);
    let tag = sign_hmac_128(key, &out);
    out.extend_from_slice(&tag);
    Ok(out)
}

/// Decodes the outer frame envelope and verifies its `HMAC-SHA256-128` tag using `key_fn`.
///
/// `key_fn` receives `(kind, sender_or_originator_id)` after parsing the unauthenticated body
/// solely to look up the sender's derived key, and verification runs strictly in constant time
/// before returning any trusted frame.
///
/// # Errors
///
/// Returns [`MeshError::Wire`] on malformed headers, bad magic, or invalid HMAC.
pub fn decode_and_verify_frame<F>(raw: &[u8], key_fn: F) -> Result<DecodedMeshFrame, MeshError>
where
    F: FnOnce(u8, &NodeId) -> Option<[u8; 32]>,
{
    let min_len = FRAME_MAGIC.len() + 1 + HMAC_TAG_LEN;
    if raw.len() < min_len || raw.len() > MAX_WIRE_FRAME_LEN {
        return Err(MeshError::Wire("invalid frame length".to_owned()));
    }
    if raw[..4] != FRAME_MAGIC {
        return Err(MeshError::Wire("bad frame magic".to_owned()));
    }
    let kind = raw[4];
    let body_end = raw.len() - HMAC_TAG_LEN;
    let signed_region = &raw[..body_end];
    let body_bytes = &raw[5..body_end];
    let mut tag = [0u8; HMAC_TAG_LEN];
    tag.copy_from_slice(&raw[body_end..]);

    match kind {
        FRAME_KIND_PROBE => {
            let probe: ProbeFrameV1 = postcard::from_bytes(body_bytes)
                .map_err(|e| MeshError::Wire(format!("decode probe: {e}")))?;
            let Some(key) = key_fn(kind, &probe.sender) else {
                return Err(MeshError::Wire("unknown probe sender".to_owned()));
            };
            if !verify_hmac_128(&key, signed_region, &tag) {
                return Err(MeshError::Wire("probe HMAC verification failed".to_owned()));
            }
            Ok(DecodedMeshFrame::Probe(probe))
        }
        FRAME_KIND_LSA => {
            let lsa: PopLsaV1 = postcard::from_bytes(body_bytes)
                .map_err(|e| MeshError::Wire(format!("decode lsa: {e}")))?;
            let Some(key) = key_fn(kind, &lsa.originator) else {
                return Err(MeshError::Wire("unknown lsa originator".to_owned()));
            };
            if !verify_hmac_128(&key, signed_region, &tag) {
                return Err(MeshError::Wire("lsa HMAC verification failed".to_owned()));
            }
            Ok(DecodedMeshFrame::Lsa(lsa))
        }
        other => Err(MeshError::Wire(format!("unknown frame kind 0x{other:02x}"))),
    }
}

/// 64-sequence anti-replay sliding window bound to a sender `boot_epoch`.
#[derive(Debug, Clone, Default)]
pub struct ReplayWindow {
    boot_epoch: u64,
    max_seq: u64,
    bitmap: u64,
    initialized: bool,
}

impl ReplayWindow {
    /// Returns `true` and records `(boot_epoch, seq)` if fresh; `false` if replayed or stale.
    pub fn accept(&mut self, boot_epoch: u64, seq: u64) -> bool {
        if !self.initialized || boot_epoch > self.boot_epoch {
            self.boot_epoch = boot_epoch;
            self.max_seq = seq;
            self.bitmap = 1;
            self.initialized = true;
            return true;
        }
        if boot_epoch < self.boot_epoch {
            return false;
        }
        if seq > self.max_seq {
            let shift = seq - self.max_seq;
            self.bitmap = if shift >= 64 {
                1
            } else {
                (self.bitmap << shift) | 1
            };
            self.max_seq = seq;
            return true;
        }
        let delta = self.max_seq - seq;
        if delta >= 64 {
            return false;
        }
        let bit = 1u64 << delta;
        if (self.bitmap & bit) != 0 {
            return false;
        }
        self.bitmap |= bit;
        true
    }
}

/// Upward-only RTT-gated fast-attack detector inspecting the last 8 probes.
#[derive(Debug, Clone, Default)]
pub struct FastAttackDetector {
    recent: VecDeque<(u32, u32)>,
    last_emit_ns: Option<u64>,
}

impl FastAttackDetector {
    /// Feeds `(owd_shift_us, rtt_shift_us)` and returns `true` when a sudden upward shift warrants
    /// an immediate rate-limited (`250 ms`) urgent `PopLsaV1`.
    pub fn observe(&mut self, owd_shift_us: u32, rtt_shift_us: u32, now_ns: u64) -> bool {
        if self.recent.len() >= 8 {
            self.recent.pop_front();
        }
        self.recent.push_back((owd_shift_us, rtt_shift_us));
        if self.recent.len() < 2 {
            return false;
        }
        let jump_detected =
            owd_shift_us >= FAST_ATTACK_STEP_US && rtt_shift_us >= FAST_ATTACK_STEP_US;
        let rate_ok = self
            .last_emit_ns
            .is_none_or(|prev| now_ns.saturating_sub(prev) >= FAST_ATTACK_MIN_INTERVAL_NS);
        if jump_detected && rate_ok {
            self.last_emit_ns = Some(now_ns);
            return true;
        }
        false
    }
}

/// Per-peer incoming probe state maintained by [`MeshEngineState`].
#[derive(Debug, Clone)]
pub struct PeerProbeState {
    /// Peer address for UDP probes/LSAs.
    pub probe_addr: SocketAddr,
    /// Peer address for QUIC relay traffic.
    pub relay_addr: SocketAddr,
    relay_fingerprint: Option<String>,
    /// Whether this peer permits transit relay forwarding.
    pub can_relay: bool,
    /// Pre-derived symmetric probe HMAC key.
    pub probe_key: [u8; 32],
    /// Anti-replay window for probes from this peer.
    pub probe_replay: ReplayWindow,
    /// 24-hour baseline lower-envelope window for `peer -> self`.
    pub baseline: BaselineWindow,
    /// Last echoed probe info from this peer.
    pub last_rx_seq: u64,
    /// Sender transmit timestamp of the last received probe.
    pub last_rx_tx_ns: u64,
    /// Local monotonic timestamp when the last probe was received.
    pub last_rx_local_ns: u64,
    /// Latest raw offset `rx_mono_ns - tx_mono_ns`.
    pub last_raw_offset_ns: i64,
    /// Smoothed 4-timestamp RTT in microseconds.
    pub rtt_4ts_ewma_us: u32,
    /// Rolling quiet RTT floor in microseconds.
    pub rtt_floor_us: u32,
    /// Smoothed jitter in microseconds.
    pub jitter_us: u32,
    /// Short-window loss in `Q0.16`.
    pub loss_q16: u16,
    /// Latest `windlord` `Q0.16` congestion signal from peer or local relay.
    pub windlord_q_ema_u16: u16,
    /// Latest estimated bandwidth in kbps.
    pub est_bw_kbps: u32,
    /// Fast-attack detector for sudden upward delay jumps.
    pub fast_attack: FastAttackDetector,
    /// Whether the peer link is currently declared healthy.
    pub healthy: bool,
    /// Next monotonic probe sequence number transmitted to this peer.
    pub next_tx_seq: u64,
    /// Consecutive send count without received probes.
    pub sent_since_rx: u32,
}

impl PeerProbeState {
    /// Creates a new peer probe tracker initialized as healthy pending first probes.
    #[must_use]
    pub fn new(
        probe_addr: SocketAddr,
        relay_addr: SocketAddr,
        can_relay: bool,
        probe_key: [u8; 32],
        now_ns: u64,
    ) -> Self {
        Self {
            probe_addr,
            relay_addr,
            relay_fingerprint: None,
            can_relay,
            probe_key,
            probe_replay: ReplayWindow::default(),
            baseline: BaselineWindow::new(),
            last_rx_seq: 0,
            last_rx_tx_ns: 0,
            last_rx_local_ns: now_ns,
            last_raw_offset_ns: 0,
            rtt_4ts_ewma_us: 0,
            rtt_floor_us: 0,
            jitter_us: 0,
            loss_q16: 0,
            windlord_q_ema_u16: 0,
            est_bw_kbps: 0,
            fast_attack: FastAttackDetector::default(),
            healthy: true,
            next_tx_seq: 1,
            sent_since_rx: 0,
        }
    }
}

/// Callback returning current direct origin leg snapshots from `UpstreamPoolManager`.
pub type OriginLegsCallback = Arc<dyn Fn() -> Vec<OriginLegEdgeV1> + Send + Sync>;
/// Callback returning current observed payload `rx_bytes` for a peer node.
pub type PeerRxBytesCallback = Arc<dyn Fn(&NodeId) -> u64 + Send + Sync>;

/// In-memory control & topology engine shared by probe task, QUIC relay, and admin endpoints.
pub struct MeshEngineState {
    self_node: NodeId,
    boot_epoch: u64,
    mode: RwLock<MeshExecutionMode>,
    cluster_secret: RwLock<[u8; 32]>,
    peers: RwLock<HashMap<NodeId, PeerProbeState>>,
    roster_tx: watch::Sender<()>,
    lsas: RwLock<HashMap<NodeId, (ReplayWindow, PopLsaV1)>>,
    local_origins: RwLock<Vec<OriginLegEdgeV1>>,
    liveness: Mutex<DataLivenessTracker<NodeId>>,
    gauge: Mutex<ClusterGaugeSolver>,
    solver: Mutex<CspfSolver>,
    route_table: ArcSwap<CompiledMeshRouteTable>,
    lsa_seq: AtomicU64,
    start_instant: Instant,
    region: RwLock<Option<String>>,
    advertise_probe_addr: RwLock<Option<String>>,
    advertise_relay_addr: RwLock<Option<String>>,
    origin_cb: RwLock<Option<OriginLegsCallback>>,
    peer_rx_cb: RwLock<Option<PeerRxBytesCallback>>,
}

impl std::fmt::Debug for MeshEngineState {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("MeshEngineState")
            .field("self_node", &self.self_node)
            .field("boot_epoch", &self.boot_epoch)
            .field("mode", &*self.mode.read())
            .finish_non_exhaustive()
    }
}

impl MeshEngineState {
    /// Creates a new [`MeshEngineState`] rooted at `self_node`.
    #[must_use]
    pub fn new(
        self_node: NodeId,
        boot_epoch: u64,
        cluster_secret: [u8; 32],
        mode: MeshExecutionMode,
        max_relay_hops: u8,
    ) -> Self {
        let solver = CspfSolver::new(self_node.clone(), max_relay_hops);
        Self {
            self_node,
            boot_epoch,
            mode: RwLock::new(mode),
            cluster_secret: RwLock::new(cluster_secret),
            peers: RwLock::new(HashMap::new()),
            roster_tx: watch::Sender::new(()),
            lsas: RwLock::new(HashMap::new()),
            local_origins: RwLock::new(Vec::new()),
            liveness: Mutex::new(DataLivenessTracker::new()),
            gauge: Mutex::new(ClusterGaugeSolver::new()),
            solver: Mutex::new(solver),
            route_table: ArcSwap::from_pointee(CompiledMeshRouteTable::empty(mode)),
            lsa_seq: AtomicU64::new(1),
            start_instant: Instant::now(),
            region: RwLock::new(None),
            advertise_probe_addr: RwLock::new(None),
            advertise_relay_addr: RwLock::new(None),
            origin_cb: RwLock::new(None),
            peer_rx_cb: RwLock::new(None),
        }
    }

    /// Returns this node's [`NodeId`].
    #[must_use]
    pub fn self_node(&self) -> &NodeId {
        &self.self_node
    }

    /// Returns monotonic nanoseconds since engine initialization.
    #[must_use]
    pub fn now_mono_ns(&self) -> u64 {
        u64::try_from(self.start_instant.elapsed().as_nanos()).unwrap_or(u64::MAX)
    }

    /// Returns the currently loaded [`MeshExecutionMode`].
    #[must_use]
    pub fn mode(&self) -> MeshExecutionMode {
        *self.mode.read()
    }

    /// Updates the operational mode and immediately refreshes the active route table.
    pub fn set_mode(&self, mode: MeshExecutionMode) {
        let prev = {
            let mut guard = self.mode.write();
            let prev = *guard;
            *guard = mode;
            prev
        };
        if !prev.enforces_routes() && mode.enforces_routes() {
            self.solver.lock().reset_hysteresis_states();
        }
        let _ = self.recompute_routes();
    }

    /// Sets advertised addresses and region for periodic control-plane telemetry.
    pub fn set_advertised_info(
        &self,
        probe_addr: Option<String>,
        relay_addr: Option<String>,
        region: Option<String>,
    ) {
        *self.advertise_probe_addr.write() = probe_addr;
        *self.advertise_relay_addr.write() = relay_addr;
        *self.region.write() = region;
    }

    /// Installs a callback that supplies live direct origin leg snapshots.
    pub fn set_origin_legs_callback(&self, cb: OriginLegsCallback) {
        *self.origin_cb.write() = Some(cb);
    }

    /// Installs a callback that supplies live payload `rx_bytes` per peer node.
    pub fn set_peer_rx_bytes_callback(&self, cb: PeerRxBytesCallback) {
        *self.peer_rx_cb.write() = Some(cb);
    }

    /// Updates the local direct origin pool leg snapshots directly (useful in tests and adapters).
    pub fn update_local_origins(&self, legs: Vec<OriginLegEdgeV1>) {
        *self.local_origins.write() = legs;
    }

    /// Updates the cluster secret, mode, max relay hops, and peer roster atomically.
    ///
    /// # Errors
    ///
    /// Returns [`MeshError`] if any peer address cannot be parsed or key derivation fails.
    pub fn apply_roster(
        &self,
        cluster_secret: Option<[u8; 32]>,
        peers: &[MeshPeerEndpointDto],
        mode: MeshExecutionMode,
        max_relay_hops: u8,
    ) -> Result<(), MeshError> {
        let mut current_secret = self.cluster_secret.write();
        let secret = cluster_secret.unwrap_or(*current_secret);
        let mut next = HashMap::with_capacity(peers.len());
        for peer in peers {
            if !peer.node_id.is_valid()
                || peer
                    .relay_fingerprint
                    .as_deref()
                    .is_some_and(|value| !nozdormu_proto::mesh::valid_relay_fingerprint(value))
            {
                return Err(MeshError::Config(format!(
                    "invalid mesh peer identity for {}",
                    peer.node_id
                )));
            }
            let probe_addr: SocketAddr = peer.probe_addr.parse().map_err(|e| {
                MeshError::Config(format!("invalid probe_addr `{}`: {e}", peer.probe_addr))
            })?;
            let relay_addr: SocketAddr = peer.relay_addr.parse().map_err(|e| {
                MeshError::Config(format!("invalid relay_addr `{}`: {e}", peer.relay_addr))
            })?;
            let key =
                derive_pair_probe_key(&secret, self.self_node.as_str(), peer.node_id.as_str())?;
            if next
                .insert(&peer.node_id, (peer, probe_addr, relay_addr, key))
                .is_some()
            {
                return Err(MeshError::Config(format!(
                    "duplicate mesh peer {}",
                    peer.node_id
                )));
            }
        }
        next.remove(&self.self_node);
        let now_ns = self.now_mono_ns();
        let mut current = self.peers.write();
        current.retain(|id, _| next.contains_key(id));
        self.lsas.write().retain(|id, _| next.contains_key(id));
        for (id, (peer, probe, relay, key)) in next {
            let state = current
                .entry(id.clone())
                .or_insert_with(|| PeerProbeState::new(probe, relay, peer.can_relay, key, now_ns));
            state.probe_addr = probe;
            state.relay_addr = relay;
            state.relay_fingerprint.clone_from(&peer.relay_fingerprint);
            state.can_relay = peer.can_relay;
            state.probe_key = key;
        }
        *current_secret = secret;
        *self.mode.write() = mode;
        self.solver.lock().set_max_relay_hops(max_relay_hops);
        drop(current);
        drop(current_secret);
        self.roster_tx.send_replace(());
        let _ = self.recompute_routes();
        Ok(())
    }

    /// Returns a lock-free handle to the latest [`CompiledMeshRouteTable`].
    #[must_use]
    pub fn route_table(&self) -> arc_swap::Guard<Arc<CompiledMeshRouteTable>> {
        self.route_table.load()
    }

    /// Returns the QUIC relay socket address for `peer`, if registered in the roster.
    #[must_use]
    pub fn peer_relay_addr(&self, peer: &NodeId) -> Option<SocketAddr> {
        self.peers
            .read()
            .get(peer)
            .filter(|p| p.can_relay)
            .map(|p| p.relay_addr)
    }

    pub(crate) fn roster_changes(&self) -> watch::Receiver<()> {
        self.roster_tx.subscribe()
    }

    pub(crate) fn authorizes_peer(
        &self,
        node: &NodeId,
        fingerprint: &str,
        target: Option<SocketAddr>,
    ) -> bool {
        self.peers.read().get(node).is_some_and(|peer| {
            target.is_none_or(|addr| peer.can_relay && peer.relay_addr == addr)
                && peer
                    .relay_fingerprint
                    .as_deref()
                    .is_none_or(|expected| expected == fingerprint)
        })
    }

    pub(crate) fn relay_at(&self, addr: SocketAddr) -> Option<NodeId> {
        let peers = self.peers.read();
        let mut matches = peers
            .iter()
            .filter(|(_, peer)| peer.can_relay && peer.relay_addr == addr);
        let (node, _) = matches.next()?;
        matches.next().is_none().then(|| node.clone())
    }

    /// Returns the total times `DataLiveness` suppressed a false `LinkDown` verdict.
    #[must_use]
    pub fn data_liveness_saves_total(&self) -> u64 {
        self.liveness.lock().saves_total()
    }

    /// Returns the total number of committed route switches.
    #[must_use]
    pub fn reroutes_total(&self) -> u64 {
        self.solver.lock().reroutes_total()
    }

    /// Records a peer's `windlord` `Q0.16` congestion sample and optional estimated bandwidth.
    pub fn update_peer_windlord(&self, peer: &NodeId, q_ema_u16: u16, est_bw_kbps: u32) {
        if let Some(st) = self.peers.write().get_mut(peer) {
            st.windlord_q_ema_u16 = q_ema_u16;
            if est_bw_kbps > 0 {
                st.est_bw_kbps = est_bw_kbps;
            }
        }
    }

    /// Handles a verified incoming [`ProbeFrameV1`] and returns `true` if a `Fast-Attack` urgent
    /// LSA should be flooded immediately.
    pub fn handle_verified_probe(&self, probe: &ProbeFrameV1, rx_mono_ns: u64) -> bool {
        let mut peers = self.peers.write();
        let Some(st) = peers.get_mut(&probe.sender) else {
            return false;
        };
        if !st.probe_replay.accept(probe.boot_epoch, probe.seq) {
            return false;
        }
        let prev_seq = st.last_rx_seq;
        let was_healthy = st.healthy;
        let raw_offset_ns = i128::from(rx_mono_ns) - i128::from(probe.tx_mono_ns);
        let raw_offset_i64 =
            i64::try_from(raw_offset_ns.clamp(i128::from(i64::MIN), i128::from(i64::MAX)))
                .unwrap_or(0);
        st.baseline.observe(raw_offset_i64, rx_mono_ns);
        st.last_raw_offset_ns = raw_offset_i64;
        st.last_rx_seq = probe.seq;
        st.last_rx_tx_ns = probe.tx_mono_ns;
        st.last_rx_local_ns = rx_mono_ns;
        st.sent_since_rx = 0;
        st.healthy = true;
        if probe.windlord_q_ema_u16 > 0 {
            st.windlord_q_ema_u16 = probe.windlord_q_ema_u16;
        }
        if probe.est_bw_kbps > 0 {
            st.est_bw_kbps = probe.est_bw_kbps;
        }
        // Sequence-gap loss accounting with clean recovery once a verified live probe arrives.
        if !was_healthy || prev_seq == 0 || probe.seq <= prev_seq {
            st.loss_q16 = 0;
        } else {
            let delta = probe.seq - prev_seq;
            let missed = delta.saturating_sub(1);
            let sample_loss =
                u32::try_from((missed.saturating_mul(65_535)) / delta).unwrap_or(65_535);
            st.loss_q16 =
                u16::try_from((u32::from(st.loss_q16) * 3 + sample_loss) / 4).unwrap_or(u16::MAX);
        }

        let mut urgent = false;
        if probe.echo_peer_tx_ns > 0 && rx_mono_ns >= probe.echo_peer_tx_ns {
            let rtt_nanos = rx_mono_ns
                .saturating_sub(probe.echo_peer_tx_ns)
                .saturating_sub(probe.echo_dwell_ns);
            let rtt_micros = u32::try_from(rtt_nanos / 1_000).unwrap_or(u32::MAX).max(1);
            if st.rtt_floor_us == 0 || rtt_micros < st.rtt_floor_us {
                st.rtt_floor_us = rtt_micros;
            }
            if st.rtt_4ts_ewma_us == 0 {
                st.rtt_4ts_ewma_us = rtt_micros;
                st.jitter_us = 0;
            } else {
                let diff = st.rtt_4ts_ewma_us.abs_diff(rtt_micros);
                st.jitter_us = (st.jitter_us * 3 + diff) / 4;
                let baseline_pred = st
                    .baseline
                    .baseline_at(rx_mono_ns)
                    .unwrap_or(raw_offset_i64);
                let owd_shift_us =
                    u32::try_from((raw_offset_i64.saturating_sub(baseline_pred)).max(0) / 1_000)
                        .unwrap_or(u32::MAX);
                let rtt_shift_us = rtt_micros.saturating_sub(st.rtt_floor_us);
                if st
                    .fast_attack
                    .observe(owd_shift_us, rtt_shift_us, rx_mono_ns)
                {
                    st.rtt_4ts_ewma_us = rtt_micros;
                    urgent = true;
                } else {
                    st.rtt_4ts_ewma_us = u32::try_from(
                        (u64::from(st.rtt_4ts_ewma_us) * 7 + u64::from(rtt_micros)) / 8,
                    )
                    .unwrap_or(u32::MAX);
                }
            }
        }
        urgent
    }

    /// Handles a verified incoming [`PopLsaV1`]. Returns `true` if fresh and should be re-flooded.
    pub fn handle_verified_lsa(&self, lsa: PopLsaV1) -> bool {
        if lsa.originator == self.self_node {
            return false;
        }
        let mut lsas = self.lsas.write();
        let entry = lsas
            .entry(lsa.originator.clone())
            .or_insert_with(|| (ReplayWindow::default(), lsa.clone()));
        if !entry.0.accept(lsa.boot_epoch, lsa.lsa_seq) {
            return false;
        }
        entry.1 = lsa;
        true
    }

    /// Evaluates `DataLiveness` for all peers whose active probes are overdue/silent.
    pub fn evaluate_liveness(&self, now_ns: u64, probe_interval_ns: u64) {
        let quiet_ns = u64::try_from(PROBE_INTERVAL_QUIET.as_nanos()).unwrap_or(500_000_000);
        let rx_cb = self.peer_rx_cb.read().clone();
        let mut peers = self.peers.write();
        let mut liveness = self.liveness.lock();
        for (id, st) in peers.iter_mut() {
            if let Some(cb) = &rx_cb {
                liveness.observe_rx_bytes(id.clone(), cb(id), now_ns);
            }
            // Adaptive peers can downshift from 50 ms to 500 ms without negotiation.
            let peer_interval_ns = probe_interval_ns.max(quiet_ns);
            match liveness.evaluate(id, st.last_rx_local_ns, peer_interval_ns, now_ns) {
                LivenessVerdict::ProbeHealthy | LivenessVerdict::SavedByData => {
                    st.healthy = true;
                }
                LivenessVerdict::LinkDown => {
                    st.healthy = false;
                    st.loss_q16 = 65_535;
                }
            }
        }
    }

    /// Builds this node's current [`PopLsaV1`] snapshot for P2P flooding.
    #[must_use]
    pub fn build_local_lsa(&self) -> PopLsaV1 {
        let now_ns = self.now_mono_ns();
        let origins = self
            .origin_cb
            .read()
            .as_ref()
            .map_or_else(|| self.local_origins.read().clone(), |cb| cb());
        let peers_guard = self.peers.read();
        let peers = peers_guard
            .iter()
            .map(|(peer_id, st)| {
                let baseline_offset_ns = st
                    .baseline
                    .baseline_at(now_ns)
                    .unwrap_or(st.last_raw_offset_ns);
                let owd_shift_us = u32::try_from(
                    st.last_raw_offset_ns
                        .saturating_sub(baseline_offset_ns)
                        .max(0)
                        / 1_000,
                )
                .unwrap_or(u32::MAX);
                DirectedPeerEdgeV1 {
                    peer: peer_id.clone(),
                    raw_offset_ns: st.last_raw_offset_ns,
                    baseline_offset_ns,
                    owd_shift_us,
                    rtt_4ts_us: st.rtt_4ts_ewma_us,
                    rtt_floor_us: st.rtt_floor_us,
                    jitter_us: st.jitter_us,
                    loss_q16: st.loss_q16,
                    windlord_q_ema_u16: st.windlord_q_ema_u16,
                    est_bw_kbps: st.est_bw_kbps,
                    healthy: st.healthy,
                    attribution_valid: true,
                }
            })
            .collect();
        PopLsaV1 {
            originator: self.self_node.clone(),
            boot_epoch: self.boot_epoch,
            lsa_seq: self.lsa_seq.fetch_add(1, Ordering::Relaxed),
            ttl_hops: 4,
            peers,
            origins,
        }
    }

    /// Runs the gauge solver + CSPF over local observations and received LSAs, updating the
    /// lock-free [`CompiledMeshRouteTable`].
    pub fn recompute_routes(&self) -> Arc<CompiledMeshRouteTable> {
        let now_nanos = self.now_mono_ns();
        let now_millis = now_nanos / 1_000_000;
        let mode = *self.mode.read();

        let local_lsa = self.build_local_lsa();
        let mut all_lsas: Vec<PopLsaV1> =
            self.lsas.read().values().map(|(_, l)| l.clone()).collect();
        all_lsas.push(local_lsa);

        // Gather directed incoming observations for the gauge solver.
        let mut gauge_obs = Vec::new();
        for lsa in &all_lsas {
            for e in &lsa.peers {
                gauge_obs.push(DirectedGaugeObservation {
                    src: e.peer.clone(),
                    dst: lsa.originator.clone(),
                    raw_offset_ns: e.raw_offset_ns,
                    baseline_offset_ns: e.baseline_offset_ns,
                    rtt_4ts_us: e.rtt_4ts_us,
                    rtt_floor_us: e.rtt_floor_us,
                    jitter_us: e.jitter_us,
                    loss_q16: e.loss_q16,
                });
            }
        }
        let estimates = self
            .gauge
            .lock()
            .solve(&self.self_node, &gauge_obs, now_nanos);

        let mut topo = MeshTopologySnapshot::default();
        for (peer_id, st) in self.peers.read().iter() {
            topo.relay_allowed.insert(peer_id.clone(), st.can_relay);
        }
        topo.relay_allowed.insert(self.self_node.clone(), true);

        for lsa in &all_lsas {
            for e in &lsa.peers {
                let key = (e.peer.clone(), lsa.originator.clone());
                let (effective_owd_us, jitter_us, loss_q16) = estimates.get(&key).map_or_else(
                    || (e.rtt_4ts_us / 2, e.jitter_us, e.loss_q16),
                    |est| (est.effective_owd_us, est.jitter_us, est.loss_q16),
                );
                topo.peer_edges.push(DirectedPeerEdge {
                    src: key.0,
                    dst: key.1,
                    effective_owd_us,
                    jitter_us,
                    loss_q16,
                    windlord_q_ema_u16: e.windlord_q_ema_u16,
                    est_bw_kbps: e.est_bw_kbps,
                    healthy: e.healthy,
                });
            }
            for o in &lsa.origins {
                topo.origin_legs.push(OriginLegEdge {
                    pop: lsa.originator.clone(),
                    pool_id: o.pool_id.clone(),
                    healthy: o.healthy,
                    ttfb_ewma_us: o.ttfb_ewma_us,
                    rev_goodput_kbps: o.rev_goodput_kbps,
                    error_rate_bps: o.error_rate_bps,
                    windlord_q_ema_u16: o.windlord_q_ema_u16,
                });
            }
        }

        let table = Arc::new(self.solver.lock().recompute(&topo, mode, now_millis));
        self.route_table.store(Arc::clone(&table));
        table
    }

    /// Builds a [`MeshNodeTelemetryDto`] suitable for sending over `WatchHub` to `nozdormu-ctrl`.
    #[must_use]
    pub fn build_telemetry_report(&self, timestamp_ms: u64) -> MeshNodeTelemetryDto {
        let table = self.route_table.load();
        let peers_guard = self.peers.read();
        let active_peer_links =
            u32::try_from(peers_guard.values().filter(|p| p.healthy).count()).unwrap_or(u32::MAX);
        drop(peers_guard);

        let pools = table.egress_summaries.clone();
        let max_egress_cong_q16 = pools.iter().map(|p| p.egress_cong_q16).max().unwrap_or(0);
        let min_bottleneck_bw_kbps = pools
            .iter()
            .filter(|p| p.bottleneck_bw_kbps > 0)
            .map(|p| p.bottleneck_bw_kbps)
            .min()
            .unwrap_or(0);
        let all_egress_isolated =
            !pools.is_empty() && pools.iter().all(|p| !p.direct_healthy && !p.relay_rescued);

        MeshNodeTelemetryDto {
            node_id: self.self_node.clone(),
            timestamp_ms,
            probe_addr: self.advertise_probe_addr.read().clone(),
            relay_addr: self.advertise_relay_addr.read().clone(),
            relay_fingerprint: None,
            region: self.region.read().clone(),
            active_peer_links,
            max_egress_cong_q16,
            min_bottleneck_bw_kbps,
            all_egress_isolated,
            pools,
        }
    }

    /// Returns a compact human-readable snapshot of peer probe health and cached LSAs.
    #[must_use]
    pub fn debug_state_summary(&self) -> String {
        use std::fmt::Write as _;
        let mut out = format!("self={} peers=[", self.self_node.as_str());
        for (i, (id, st)) in self.peers.read().iter().enumerate() {
            if i > 0 {
                out.push_str(", ");
            }
            let _ = write!(
                out,
                "{}(healthy={},loss={},rtt_us={},jitter_us={},rx_seq={},tx_seq={})",
                id.as_str(),
                st.healthy,
                st.loss_q16,
                st.rtt_4ts_ewma_us,
                st.jitter_us,
                st.last_rx_seq,
                st.next_tx_seq
            );
        }
        out.push_str("] lsas=[");
        for (i, (_, lsa)) in self.lsas.read().values().enumerate() {
            if i > 0 {
                out.push_str(", ");
            }
            let _ = write!(
                out,
                "{}(seq={},peers={},origins={:?})",
                lsa.originator.as_str(),
                lsa.lsa_seq,
                lsa.peers.len(),
                lsa.origins
            );
        }
        out.push(']');
        out
    }

    fn key_for_incoming(&self, kind: u8, sender: &NodeId) -> Option<[u8; 32]> {
        match kind {
            FRAME_KIND_PROBE => self.peers.read().get(sender).map(|st| st.probe_key),
            FRAME_KIND_LSA if self.peers.read().contains_key(sender) => {
                let secret = *self.cluster_secret.read();
                derive_lsa_origin_key(&secret, sender.as_str()).ok()
            }
            _ => None,
        }
    }

    fn next_probe_for(&self, peer: &NodeId) -> Option<(SocketAddr, Vec<u8>)> {
        let now_ns = self.now_mono_ns();
        let mut peers = self.peers.write();
        let st = peers.get_mut(peer)?;
        let echo_dwell_ns = if st.last_rx_local_ns > 0 && st.last_rx_seq > 0 {
            now_ns.saturating_sub(st.last_rx_local_ns)
        } else {
            0
        };
        let seq = st.next_tx_seq;
        st.next_tx_seq = st.next_tx_seq.saturating_add(1);
        let probe = ProbeFrameV1 {
            sender: self.self_node.clone(),
            boot_epoch: self.boot_epoch,
            seq,
            tx_mono_ns: now_ns,
            echo_seq: st.last_rx_seq,
            echo_peer_tx_ns: st.last_rx_tx_ns,
            echo_dwell_ns,
            windlord_q_ema_u16: st.windlord_q_ema_u16,
            est_bw_kbps: st.est_bw_kbps,
        };
        st.sent_since_rx = st.sent_since_rx.saturating_add(1);
        let bytes = encode_signed_probe(&st.probe_key, &probe).ok()?;
        Some((st.probe_addr, bytes))
    }

    fn peer_ids_and_addrs(&self) -> Vec<(NodeId, SocketAddr)> {
        self.peers
            .read()
            .iter()
            .map(|(id, st)| (id.clone(), st.probe_addr))
            .collect()
    }

    fn encode_local_lsa(&self) -> Result<Vec<u8>, MeshError> {
        let lsa = self.build_local_lsa();
        let secret = *self.cluster_secret.read();
        let key = derive_lsa_origin_key(&secret, self.self_node.as_str())?;
        encode_signed_lsa(&key, &lsa)
    }

    fn encode_forwarded_lsa(&self, lsa: &PopLsaV1) -> Result<Vec<u8>, MeshError> {
        let secret = *self.cluster_secret.read();
        let key = derive_lsa_origin_key(&secret, lsa.originator.as_str())?;
        encode_signed_lsa(&key, lsa)
    }

    fn is_any_peer_degraded(&self) -> bool {
        self.peers
            .read()
            .values()
            .any(|p| !p.healthy || p.loss_q16 > 0 || p.jitter_us > 5_000)
    }
}

/// Handle to the running UDP probe + LSA flooding + CSPF background task.
pub struct MeshProbeHandle {
    local_addr: SocketAddr,
    shutdown_tx: watch::Sender<bool>,
    task: Option<JoinHandle<()>>,
}

impl std::fmt::Debug for MeshProbeHandle {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("MeshProbeHandle")
            .field("local_addr", &self.local_addr)
            .finish_non_exhaustive()
    }
}

impl MeshProbeHandle {
    /// Returns the actual bound UDP socket address.
    #[must_use]
    pub const fn local_addr(&self) -> SocketAddr {
        self.local_addr
    }

    /// Gracefully stops the probe task and waits for exit.
    pub async fn shutdown(mut self) {
        let _ = self.shutdown_tx.send(true);
        if let Some(task) = self.task.take() {
            let _ = task.await;
        }
    }
}

impl Drop for MeshProbeHandle {
    fn drop(&mut self) {
        let _ = self.shutdown_tx.send(true);
    }
}

/// Binds `listen_addr` and spawns the authenticated UDP probe, LSA flood, and CSPF loop.
///
/// # Errors
///
/// Returns [`MeshError::Io`] if binding the UDP socket fails.
#[allow(clippy::too_many_lines)]
pub async fn spawn_mesh_probe_runtime(
    state: Arc<MeshEngineState>,
    listen_addr: SocketAddr,
) -> Result<MeshProbeHandle, MeshError> {
    let socket = Arc::new(UdpSocket::bind(listen_addr).await?);
    let local_addr = socket.local_addr()?;
    let (shutdown_tx, mut shutdown_rx) = watch::channel(false);

    let task = tokio::spawn(async move {
        let mut buf = vec![0u8; MAX_WIRE_FRAME_LEN + 64];
        let mut fast_probe_tick = tokio::time::interval(PROBE_INTERVAL_FAST);
        fast_probe_tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        let mut lsa_tick = tokio::time::interval(Duration::from_millis(500));
        lsa_tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        let mut quiet_divider = 0u32;

        loop {
            if *shutdown_rx.borrow() {
                break;
            }
            tokio::select! {
                recv = socket.recv_from(&mut buf) => {
                    let Ok((n, _src)) = recv else {
                        continue;
                    };
                    if !state.mode().is_active() {
                        continue;
                    }
                    let rx_ns = state.now_mono_ns();
                    match decode_and_verify_frame(&buf[..n], |kind, id| state.key_for_incoming(kind, id)) {
                        Ok(DecodedMeshFrame::Probe(probe)) => {
                            let urgent = state.handle_verified_probe(&probe, rx_ns);
                            if urgent {
                                if let Ok(pkt) = state.encode_local_lsa() {
                                    for (_, addr) in state.peer_ids_and_addrs() {
                                        let _ = socket.send_to(&pkt, addr).await;
                                    }
                                }
                                let _ = state.recompute_routes();
                            }
                        }
                        Ok(DecodedMeshFrame::Lsa(mut lsa)) => {
                            let origin = lsa.originator.clone();
                            if state.handle_verified_lsa(lsa.clone()) {
                                if lsa.ttl_hops > 1 {
                                    lsa.ttl_hops -= 1;
                                    if let Ok(pkt) = state.encode_forwarded_lsa(&lsa) {
                                        for (pid, addr) in state.peer_ids_and_addrs() {
                                            if pid != origin {
                                                let _ = socket.send_to(&pkt, addr).await;
                                            }
                                        }
                                    }
                                }
                                let _ = state.recompute_routes();
                            }
                        }
                        Err(err) => {
                            debug!(error = %err, "dropped unauthenticated/malformed mesh UDP frame");
                        }
                    }
                }
                _ = fast_probe_tick.tick() => {
                    if !state.mode().is_active() {
                        continue;
                    }
                    quiet_divider = quiet_divider.wrapping_add(1);
                    let fast_mode = state.is_any_peer_degraded();
                    let interval_ns = if fast_mode {
                        u64::try_from(PROBE_INTERVAL_FAST.as_nanos()).unwrap_or(50_000_000)
                    } else {
                        u64::try_from(PROBE_INTERVAL_QUIET.as_nanos()).unwrap_or(500_000_000)
                    };
                    if fast_mode || quiet_divider <= 20 || quiet_divider.is_multiple_of(10) {
                        for (pid, _) in state.peer_ids_and_addrs() {
                            if let Some((addr, pkt)) = state.next_probe_for(&pid) {
                                let _ = socket.send_to(&pkt, addr).await;
                            }
                        }
                    }
                    state.evaluate_liveness(state.now_mono_ns(), interval_ns);
                    let _ = state.recompute_routes();
                }
                _ = lsa_tick.tick() => {
                    if !state.mode().is_active() {
                        continue;
                    }
                    match state.encode_local_lsa() {
                        Ok(pkt) => {
                            for (_, addr) in state.peer_ids_and_addrs() {
                                let _ = socket.send_to(&pkt, addr).await;
                            }
                        }
                        Err(err) => {
                            warn!(error = %err, "failed to encode local PopLsaV1");
                        }
                    }
                }
                changed = shutdown_rx.changed() => {
                    if changed.is_err() || *shutdown_rx.borrow() {
                        break;
                    }
                }
            }
        }
    });

    Ok(MeshProbeHandle {
        local_addr,
        shutdown_tx,
        task: Some(task),
    })
}
