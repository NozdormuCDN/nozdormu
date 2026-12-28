//! [`WatchHub`] core state, session registry, delta broadcaster, telemetry retention, and
//! distributed ACME challenge coordination.

use std::collections::{HashMap, HashSet, VecDeque};
use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::time::Duration;

use nozdormu_ctrl_pki::{ClusterCa, RenewedNodeCert};
use nozdormu_ctrl_store::{CtrlStore, DeltaResult, DnsDeltaResult, EnvelopeCipher, now_unix_ms};
use nozdormu_proto::{
    CAP_GATEWAY_V3, CAP_MESH_GSLB_V1, CAP_MESH_ROUTE_V1, ChallengeOp, CtrlToDnsFrame,
    CtrlToEdgeFrame, Dns01ChallengeOp, DnsClusterSnapshot, DnsRevisionEvent, DnsToCtrlFrame,
    EdgeToCtrlFrame, EnrollRequest, EnrollResponse, GslbEndpointHealth, GslbHealthSnapshot,
    GslbPoolId, MeshExecutionMode, MeshGslbHealthSnapshotV1, MeshGslbNodeHealthDto,
    MeshNodeTelemetryDto, MeshPeerEndpointDto, MeshRosterPayloadV1, NodeId, NodeStatusDto,
    ObservationSessionRegistry, Revision, SecretBytes, SiteId, SiteMetricsSummary,
    check_delta_batch_wire_limit, current_open_fds,
};
use tokio::net::TcpStream;
use tokio::sync::{Mutex, Notify, RwLock, broadcast, mpsc, oneshot, watch};
use tokio::task::JoinHandle;
use tokio::time::Instant;
use tracing::{debug, warn};

use crate::config::{ChallengeQuorumPolicy, WatchHubConfig};
use crate::error::HubError;

/// Latest metrics summary reported by a single edge node for a single site.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NodeSiteMetrics {
    /// Reporting edge node identifier.
    pub node_id: NodeId,
    /// Reporting aggregation window in seconds.
    pub window_secs: u64,
    /// Control-plane reception timestamp in Unix milliseconds.
    pub received_at_ms: u64,
    /// Aggregated site metrics reported by the node.
    pub summary: SiteMetricsSummary,
}

/// Stored OCSF `class_uid: 4002` WAF audit event forwarded by an edge node.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StoredWafAuditEvent {
    /// Edge node identifier that emitted the event.
    pub node_id: NodeId,
    /// Control-plane reception timestamp in Unix milliseconds.
    pub received_at_ms: u64,
    /// Raw serialized OCSF JSON payload.
    pub ocsf_json: Vec<u8>,
}

/// Extension hook allowing an in-process authoritative DNS engine (such as `embedded-dns`) to
/// receive configuration snapshots, incremental delta batches, `GSLB` health updates, and ACME
/// `DNS-01` challenge commands directly from [`WatchHub`] without network serialization.
pub trait DnsSyncSink: Send + Sync {
    /// Applies a full DNS/`GSLB`/`DNSSEC` configuration snapshot.
    fn apply_snapshot(&self, snapshot: DnsClusterSnapshot);

    /// Applies an ordered batch of incremental DNS delta events.
    fn apply_delta_batch(
        &self,
        from_rev: Revision,
        to_rev: Revision,
        events: Vec<DnsRevisionEvent>,
    );

    /// Applies an updated `GSLB` endpoint health snapshot.
    fn apply_health_snapshot(&self, health: GslbHealthSnapshot);

    /// Applies condensed mesh `GSLB` egress health summaries (default no-op for older sinks).
    fn apply_mesh_gslb_health(&self, _snapshot: MeshGslbHealthSnapshotV1) {}

    /// Applies or removes an ephemeral ACME `DNS-01` challenge lease.
    ///
    /// # Errors
    ///
    /// Returns an error description if the local engine rejects the challenge operation.
    fn apply_dns01_challenge(
        &self,
        challenge_id: &str,
        op: &Dns01ChallengeOp,
    ) -> Result<(), String>;
}

/// Handle to the background configuration revision watcher task.
#[derive(Debug)]
pub struct RevisionWatcherHandle {
    shutdown_tx: watch::Sender<bool>,
    task: Option<JoinHandle<()>>,
}

impl RevisionWatcherHandle {
    /// Signals the revision watcher to stop and waits for it to exit.
    pub async fn shutdown(mut self) {
        let _ = self.shutdown_tx.send(true);
        if let Some(task) = self.task.take() {
            let _ = task.await;
        }
    }
}

impl Drop for RevisionWatcherHandle {
    fn drop(&mut self) {
        let _ = self.shutdown_tx.send(true);
    }
}

#[derive(Debug, Clone)]
struct NodeSession {
    session_id: u64,
    tx: mpsc::Sender<CtrlToEdgeFrame>,
    last_seen_ms: u64,
    applied_rev: Revision,
    queued_rev: Revision,
    uptime_secs: u64,
    active_conns: u64,
    capabilities: Vec<String>,
}

#[derive(Debug, Clone)]
struct DnsNodeSession {
    session_id: u64,
    tx: mpsc::Sender<CtrlToDnsFrame>,
    last_seen_ms: u64,
    applied_rev: Revision,
    queued_rev: Revision,
    uptime_secs: u64,
    queries_total: u64,
    capabilities: Vec<String>,
}

#[derive(Debug)]
struct PendingAckWaiter {
    recipients: HashSet<NodeId>,
    required_acks: usize,
    acked_nodes: HashSet<NodeId>,
    rejected_nodes: HashSet<NodeId>,
    first_rejection: Option<(NodeId, String)>,
    completion: Option<oneshot::Sender<Result<(), HubError>>>,
}

#[derive(Debug)]
struct PendingDnsAckWaiter {
    expected_total: usize,
    required_acks: usize,
    acked_nodes: HashSet<NodeId>,
    rejected_nodes: HashSet<NodeId>,
    local_acks: usize,
    local_rejections: usize,
    first_rejection: Option<(NodeId, String)>,
    completion: Option<oneshot::Sender<Result<(), HubError>>>,
}

#[derive(Debug, Clone, Copy)]
struct GslbProbeState {
    healthy: bool,
    rtt_ms: u32,
    checked_at_ms: u64,
    consecutive_failures: u32,
    consecutive_successes: u32,
}

#[derive(Debug, Clone)]
struct Http01ChallengeEntry {
    challenge_id: String,
    key_authorization: String,
    expires_at: Instant,
}

#[derive(Debug, Default)]
struct MetricsBuffer {
    latest: HashMap<(NodeId, SiteId), NodeSiteMetrics>,
    insertion_order: VecDeque<(NodeId, SiteId)>,
}

impl MetricsBuffer {
    fn record(&mut self, entry: NodeSiteMetrics, max_entries: usize) {
        if max_entries == 0 {
            return;
        }
        let key = (entry.node_id.clone(), entry.summary.site_id.clone());
        let is_new = !self.latest.contains_key(&key);
        self.latest.insert(key.clone(), entry);
        if is_new {
            self.insertion_order.push_back(key);
            while self.latest.len() > max_entries {
                if let Some(oldest) = self.insertion_order.pop_front() {
                    self.latest.remove(&oldest);
                } else {
                    break;
                }
            }
        }
    }
}

type CachedV3Snapshot = (u64, u64, Vec<u8>);

#[derive(Debug, Clone)]
struct MeshNodeState {
    probe_addr: Option<String>,
    relay_addr: Option<String>,
    region: Option<String>,
    can_relay: bool,
    latest_telemetry: Option<MeshNodeTelemetryDto>,
}

#[derive(Debug, Clone)]
struct MeshClusterState {
    cluster_secret: [u8; 32],
    generation: u64,
    mode: MeshExecutionMode,
    max_relay_hops: u8,
    nodes: HashMap<NodeId, MeshNodeState>,
}

impl MeshClusterState {
    fn new_random() -> Self {
        let mut cluster_secret = [0u8; 32];
        let _ = aws_lc_rs::rand::fill(&mut cluster_secret);
        Self {
            cluster_secret,
            generation: 1,
            mode: MeshExecutionMode::Enforce,
            max_relay_hops: 2,
            nodes: HashMap::new(),
        }
    }

    fn build_roster(&self) -> MeshRosterPayloadV1 {
        let mut peers: Vec<MeshPeerEndpointDto> = self
            .nodes
            .iter()
            .filter_map(|(id, st)| {
                let probe_addr = st.probe_addr.clone()?;
                let relay_addr = st.relay_addr.clone()?;
                Some(MeshPeerEndpointDto {
                    node_id: id.clone(),
                    probe_addr,
                    relay_addr,
                    region: st.region.clone(),
                    can_relay: st.can_relay,
                })
            })
            .collect();
        peers.sort_by(|a, b| a.node_id.cmp(&b.node_id));
        MeshRosterPayloadV1 {
            generation: self.generation,
            cluster_secret: SecretBytes::new(self.cluster_secret.to_vec()),
            peers,
            mode: self.mode,
            max_relay_hops: self.max_relay_hops,
        }
    }

    fn build_gslb_snapshot(&self, timestamp_ms: u64) -> MeshGslbHealthSnapshotV1 {
        let mut nodes: Vec<MeshGslbNodeHealthDto> = self
            .nodes
            .values()
            .filter_map(|st| {
                let t = st.latest_telemetry.as_ref()?;
                let relay_rescued = t.pools.iter().any(|p| p.relay_rescued);
                let effective_origin_cost_ms = t
                    .pools
                    .iter()
                    .map(|p| p.effective_cost_ms)
                    .min()
                    .unwrap_or(0);
                Some(MeshGslbNodeHealthDto {
                    node_id: t.node_id.clone(),
                    relay_rescued,
                    all_egress_isolated: t.all_egress_isolated,
                    effective_origin_cost_ms,
                    bottleneck_bw_kbps: t.min_bottleneck_bw_kbps,
                    egress_cong_q16: t.max_egress_cong_q16,
                })
            })
            .collect();
        nodes.sort_by(|a, b| a.node_id.cmp(&b.node_id));
        MeshGslbHealthSnapshotV1 {
            timestamp_ms,
            nodes,
        }
    }
}

/// Control-plane `WatchHub` coordinating edge node enrollment, mTLS HTTP/2 configuration sync,
/// distributed ACME challenges, node certificate rotation, and edge telemetry ingestion.
#[derive(Clone)]
pub struct WatchHub {
    store: Arc<dyn CtrlStore>,
    cipher: Arc<EnvelopeCipher>,
    cluster_ca: Arc<ClusterCa>,
    config: WatchHubConfig,
    sessions: Arc<RwLock<HashMap<NodeId, NodeSession>>>,
    ack_waiters: Arc<Mutex<HashMap<String, PendingAckWaiter>>>,
    dns_sessions: Arc<RwLock<HashMap<NodeId, DnsNodeSession>>>,
    dns_ack_waiters: Arc<Mutex<HashMap<String, PendingDnsAckWaiter>>>,
    http01_challenges: Arc<RwLock<HashMap<String, Http01ChallengeEntry>>>,
    metrics: Arc<RwLock<MetricsBuffer>>,
    waf_audit_events: Arc<RwLock<VecDeque<StoredWafAuditEvent>>>,
    last_pushed_rev: Arc<Mutex<Option<Revision>>>,
    last_pushed_dns_rev: Arc<Mutex<Option<Revision>>>,
    latest_v3_snapshot: Arc<RwLock<Option<CachedV3Snapshot>>>,
    next_session_id: Arc<AtomicU64>,
    watcher_started: Arc<AtomicBool>,
    dns_watcher_started: Arc<AtomicBool>,
    rev_notify: Arc<Notify>,
    dns_rev_notify: Arc<Notify>,
    gslb_probe_results: Arc<RwLock<HashMap<(GslbPoolId, String), GslbProbeState>>>,
    dns_sinks: Arc<RwLock<Vec<Arc<dyn DnsSyncSink>>>>,
    dns_frame_tx: broadcast::Sender<CtrlToDnsFrame>,
    obs: Arc<ObservationSessionRegistry>,
    mesh: Arc<RwLock<MeshClusterState>>,
}

impl std::fmt::Debug for WatchHub {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("WatchHub")
            .field("config", &self.config)
            .finish_non_exhaustive()
    }
}

impl WatchHub {
    /// Creates a new [`WatchHub`] backed by `store`, `cipher`, and `cluster_ca`.
    #[must_use]
    pub fn new(
        store: Arc<dyn CtrlStore>,
        cipher: Arc<EnvelopeCipher>,
        cluster_ca: Arc<ClusterCa>,
        config: WatchHubConfig,
    ) -> Self {
        let (dns_frame_tx, _) = broadcast::channel(256);
        Self {
            store,
            cipher,
            cluster_ca,
            config,
            sessions: Arc::new(RwLock::new(HashMap::new())),
            ack_waiters: Arc::new(Mutex::new(HashMap::new())),
            dns_sessions: Arc::new(RwLock::new(HashMap::new())),
            dns_ack_waiters: Arc::new(Mutex::new(HashMap::new())),
            http01_challenges: Arc::new(RwLock::new(HashMap::new())),
            metrics: Arc::new(RwLock::new(MetricsBuffer::default())),
            waf_audit_events: Arc::new(RwLock::new(VecDeque::new())),
            last_pushed_rev: Arc::new(Mutex::new(None)),
            last_pushed_dns_rev: Arc::new(Mutex::new(None)),
            latest_v3_snapshot: Arc::new(RwLock::new(None)),
            next_session_id: Arc::new(AtomicU64::new(1)),
            watcher_started: Arc::new(AtomicBool::new(false)),
            dns_watcher_started: Arc::new(AtomicBool::new(false)),
            rev_notify: Arc::new(Notify::new()),
            dns_rev_notify: Arc::new(Notify::new()),
            gslb_probe_results: Arc::new(RwLock::new(HashMap::new())),
            dns_sinks: Arc::new(RwLock::new(Vec::new())),
            dns_frame_tx,
            obs: Arc::new(ObservationSessionRegistry::new()),
            mesh: Arc::new(RwLock::new(MeshClusterState::new_random())),
        }
    }

    /// Returns the shared per-run read-only [`ObservationSessionRegistry`].
    #[must_use]
    pub const fn obs(&self) -> &Arc<ObservationSessionRegistry> {
        &self.obs
    }

    fn observe_session_gauges(&self, connected_edge_nodes: usize, edge_rev: Option<u64>) {
        let count = u64::try_from(connected_edge_nodes).unwrap_or(u64::MAX);
        let fds = current_open_fds();
        if let Some(rev) = edge_rev {
            self.obs.observe_all(&[
                ("edge_revision", rev),
                ("connected_edge_nodes", count),
                ("open_fds", fds),
            ]);
        } else {
            self.obs
                .observe_all(&[("connected_edge_nodes", count), ("open_fds", fds)]);
        }
    }

    /// Returns a reference to the underlying [`CtrlStore`].
    #[must_use]
    pub fn store(&self) -> &Arc<dyn CtrlStore> {
        &self.store
    }

    /// Returns a reference to the underlying [`EnvelopeCipher`].
    #[must_use]
    pub fn cipher(&self) -> &Arc<EnvelopeCipher> {
        &self.cipher
    }

    /// Returns a reference to the underlying [`ClusterCa`].
    #[must_use]
    pub fn cluster_ca(&self) -> &Arc<ClusterCa> {
        &self.cluster_ca
    }

    /// Returns the hub configuration.
    #[must_use]
    pub fn config(&self) -> &WatchHubConfig {
        &self.config
    }

    /// Updates the cluster-wide mesh execution mode and broadcasts a refreshed roster.
    pub async fn set_mesh_execution_mode(&self, mode: MeshExecutionMode) {
        let roster = {
            let mut guard = self.mesh.write().await;
            guard.mode = mode;
            guard.generation = guard.generation.saturating_add(1);
            guard.build_roster()
        };
        let _ = self.broadcast_mesh_roster(roster).await;
    }

    /// Registers or updates a mesh peer endpoint and broadcasts the refreshed roster.
    pub async fn upsert_mesh_peer(&self, peer: MeshPeerEndpointDto) -> usize {
        let roster = {
            let mut guard = self.mesh.write().await;
            guard.nodes.insert(
                peer.node_id,
                MeshNodeState {
                    probe_addr: Some(peer.probe_addr),
                    relay_addr: Some(peer.relay_addr),
                    region: peer.region,
                    can_relay: peer.can_relay,
                    latest_telemetry: None,
                },
            );
            guard.generation = guard.generation.saturating_add(1);
            guard.build_roster()
        };
        self.broadcast_mesh_roster(roster).await
    }

    /// Returns the current synthesized [`MeshRosterPayloadV1`].
    pub async fn current_mesh_roster(&self) -> MeshRosterPayloadV1 {
        self.mesh.read().await.build_roster()
    }

    async fn broadcast_mesh_roster(&self, roster: MeshRosterPayloadV1) -> usize {
        let frame = CtrlToEdgeFrame::MeshRosterV1(roster);
        let senders: Vec<mpsc::Sender<CtrlToEdgeFrame>> = self
            .sessions
            .read()
            .await
            .values()
            .filter(|s| s.capabilities.iter().any(|c| c == CAP_MESH_ROUTE_V1))
            .map(|s| s.tx.clone())
            .collect();
        let mut sent = 0usize;
        for tx in senders {
            if tx.try_send(frame.clone()).is_ok() {
                sent += 1;
            }
        }
        sent
    }

    async fn handle_mesh_telemetry_report(
        &self,
        authenticated_node: &NodeId,
        report: MeshNodeTelemetryDto,
    ) -> Result<(), HubError> {
        if &report.node_id != authenticated_node {
            return Err(HubError::InvalidNode(report.node_id));
        }
        let (roster_to_push, gslb_snap) = {
            let mut guard = self.mesh.write().await;
            let mut roster_changed = false;
            let entry = guard
                .nodes
                .entry(report.node_id.clone())
                .or_insert_with(|| {
                    roster_changed = true;
                    MeshNodeState {
                        probe_addr: None,
                        relay_addr: None,
                        region: None,
                        can_relay: true,
                        latest_telemetry: None,
                    }
                });
            if report.probe_addr.is_some() && entry.probe_addr != report.probe_addr {
                entry.probe_addr.clone_from(&report.probe_addr);
                roster_changed = true;
            }
            if report.relay_addr.is_some() && entry.relay_addr != report.relay_addr {
                entry.relay_addr.clone_from(&report.relay_addr);
                roster_changed = true;
            }
            if report.region.is_some() && entry.region != report.region {
                entry.region.clone_from(&report.region);
                roster_changed = true;
            }
            entry.latest_telemetry = Some(report);
            let roster = if roster_changed {
                guard.generation = guard.generation.saturating_add(1);
                Some(guard.build_roster())
            } else {
                None
            };
            let gslb = guard.build_gslb_snapshot(now_unix_ms());
            (roster, gslb)
        };
        if let Some(roster) = roster_to_push {
            let _ = self.broadcast_mesh_roster(roster).await;
        }
        let sinks = self.snapshot_dns_sinks().await;
        for sink in &sinks {
            sink.apply_mesh_gslb_health(gslb_snap.clone());
        }
        let frame = CtrlToDnsFrame::MeshGslbHealthV1(gslb_snap);
        let senders: Vec<mpsc::Sender<CtrlToDnsFrame>> = self
            .dns_sessions
            .read()
            .await
            .values()
            .filter(|s| s.capabilities.iter().any(|c| c == CAP_MESH_GSLB_V1))
            .map(|s| s.tx.clone())
            .collect();
        for tx in senders {
            let _ = tx.try_send(frame.clone());
        }
        Ok(())
    }

    /// Caches and broadcasts a V3 Gateway API IR full snapshot ONLY to connected edge nodes
    /// advertising [`CAP_GATEWAY_V3`]. Returns the number of target sessions delivered to.
    pub async fn broadcast_gateway_snapshot_v3(
        &self,
        generation: u64,
        revision: u64,
        payload_json: Vec<u8>,
    ) -> usize {
        *self.latest_v3_snapshot.write().await = Some((generation, revision, payload_json.clone()));
        let frame = CtrlToEdgeFrame::GatewaySnapshotV3 {
            generation,
            revision,
            payload_json,
        };
        let senders: Vec<mpsc::Sender<CtrlToEdgeFrame>> = self
            .sessions
            .read()
            .await
            .values()
            .filter(|s| s.capabilities.iter().any(|c| c == CAP_GATEWAY_V3))
            .map(|s| s.tx.clone())
            .collect();
        let mut sent = 0usize;
        for tx in senders {
            if tx.send(frame.clone()).await.is_ok() {
                sent += 1;
            }
        }
        sent
    }

    /// Broadcasts a fast V3 endpoint delta ONLY to connected edge nodes advertising
    /// [`CAP_GATEWAY_V3`]. Returns the number of target sessions delivered to.
    pub async fn broadcast_endpoint_delta_v3(&self, revision: u64, payload_json: Vec<u8>) -> usize {
        let frame = CtrlToEdgeFrame::EndpointDeltaV3 {
            revision,
            payload_json,
        };
        let senders: Vec<mpsc::Sender<CtrlToEdgeFrame>> = self
            .sessions
            .read()
            .await
            .values()
            .filter(|s| s.capabilities.iter().any(|c| c == CAP_GATEWAY_V3))
            .map(|s| s.tx.clone())
            .collect();
        let mut sent = 0usize;
        for tx in senders {
            if tx.send(frame.clone()).await.is_ok() {
                sent += 1;
            }
        }
        sent
    }

    /// Handles a node enrollment request (`POST /hub/v1/enroll`), atomically consuming the
    /// single-use join token via [`ClusterCa::enroll_node`] and returning signed credentials.
    ///
    /// # Errors
    ///
    /// Returns [`HubError::Pki`] if the join token is invalid, expired, already used, or bound to
    /// another node, or if `node_id` is invalid.
    pub async fn handle_enroll(&self, req: EnrollRequest) -> Result<EnrollResponse, HubError> {
        let identity = self
            .cluster_ca
            .enroll_node(&req.node_id, &req.join_token)
            .await?;
        Ok(identity.into_enroll_response())
    }

    /// Looks up an active HTTP-01 challenge key authorization for `GET /.well-known/acme-challenge/<token>`.
    ///
    /// Returns `None` if the token is missing or has expired.
    pub async fn lookup_http01_challenge(&self, token: &str) -> Option<String> {
        let now = Instant::now();
        {
            let guard = self.http01_challenges.read().await;
            let entry = guard.get(token)?;
            if entry.expires_at > now {
                return Some(entry.key_authorization.clone());
            }
        }
        let mut guard = self.http01_challenges.write().await;
        guard.retain(|_, entry| entry.expires_at > now);
        guard
            .get(token)
            .map(|entry| entry.key_authorization.clone())
    }

    /// Prunes any expired entries from the in-memory HTTP-01 fallback challenge map and returns
    /// the number of entries removed.
    pub async fn prune_expired_http01_challenges(&self) -> usize {
        let now = Instant::now();
        let has_expired = {
            let guard = self.http01_challenges.read().await;
            guard.values().any(|entry| entry.expires_at <= now)
        };
        if !has_expired {
            return 0;
        }
        let mut guard = self.http01_challenges.write().await;
        let before = guard.len();
        guard.retain(|_, entry| entry.expires_at > now);
        before.saturating_sub(guard.len())
    }

    /// Returns the number of entries currently stored in the HTTP-01 fallback challenge map.
    pub async fn active_http01_challenge_count(&self) -> usize {
        let guard = self.http01_challenges.read().await;
        guard.len()
    }

    /// Broadcasts an ACME challenge command to connected edge nodes (and registers HTTP-01 fallback
    /// when applicable) using [`WatchHubConfig::challenge_quorum`].
    ///
    /// # Errors
    ///
    /// Returns [`HubError::NoConnectedNodes`], [`HubError::ChallengeRejected`], or
    /// [`HubError::ChallengeAckTimeout`] if the configured quorum is not satisfied.
    pub async fn broadcast_challenge(
        &self,
        challenge_id: String,
        op: ChallengeOp,
    ) -> Result<(), HubError> {
        self.broadcast_challenge_with_policy(
            challenge_id,
            op,
            self.config.challenge_quorum,
            self.config.challenge_ack_timeout,
        )
        .await
    }

    /// Broadcasts an ACME challenge command with an explicit quorum policy and timeout.
    ///
    /// # Errors
    ///
    /// Returns [`HubError::NoConnectedNodes`], [`HubError::ChallengeRejected`], or
    /// [`HubError::ChallengeAckTimeout`] if the quorum cannot be reached.
    pub async fn broadcast_challenge_with_policy(
        &self,
        challenge_id: String,
        op: ChallengeOp,
        quorum_policy: ChallengeQuorumPolicy,
        timeout: Duration,
    ) -> Result<(), HubError> {
        self.broadcast_scoped_challenge(challenge_id, op, quorum_policy, timeout, None)
            .await
    }

    #[doc = "Dispatch a proof to authorized connected nodes and await their acknowledgements."]
    #[doc = "# Errors"]
    #[doc = "Returns an error when the selected recipients fail to confirm the proof."]
    pub async fn broadcast_scoped_challenge(
        &self,
        challenge_id: String,
        op: ChallengeOp,
        quorum_policy: ChallengeQuorumPolicy,
        timeout: Duration,
        recipients: Option<&std::collections::BTreeSet<String>>,
    ) -> Result<(), HubError> {
        let mut targets = self.snapshot_session_senders().await;
        if let Some(permitted) = recipients {
            targets.retain(|(node, _)| permitted.contains(node.as_str()));
        }
        let required_acks =
            compute_required_acks(&challenge_id, &op, quorum_policy, targets.len())?;

        self.apply_http01_fallback_op(&challenge_id, &op).await;
        if required_acks == 0 {
            let frame = CtrlToEdgeFrame::ChallengeCommand { challenge_id, op };
            for (_, tx) in targets {
                let _ = tx.send(frame.clone()).await;
            }
            return Ok(());
        }

        let done_rx = self
            .register_ack_waiter(
                &challenge_id,
                targets.iter().map(|(node, _)| node.clone()).collect(),
                required_acks,
            )
            .await;

        let frame = CtrlToEdgeFrame::ChallengeCommand {
            challenge_id: challenge_id.clone(),
            op,
        };
        for (node_id, tx) in targets {
            if tx.send(frame.clone()).await.is_err() {
                self.record_challenge_ack(
                    &node_id,
                    &challenge_id,
                    false,
                    Some("node stream closed before challenge command delivery".to_owned()),
                )
                .await;
            }
        }

        self.await_ack_waiter(&challenge_id, required_acks, timeout, done_rx)
            .await
    }

    async fn apply_http01_fallback_op(&self, challenge_id: &str, op: &ChallengeOp) {
        let now = Instant::now();
        match op {
            ChallengeOp::UpsertHttp01 {
                token,
                key_authorization,
                ttl_secs,
                ..
            } => {
                let ttl = Duration::from_secs((*ttl_secs).max(1));
                let mut map = self.http01_challenges.write().await;
                map.retain(|_, entry| entry.expires_at > now);
                map.insert(
                    token.clone(),
                    Http01ChallengeEntry {
                        challenge_id: challenge_id.to_owned(),
                        key_authorization: key_authorization.clone(),
                        expires_at: now + ttl,
                    },
                );
            }
            ChallengeOp::Remove {
                challenge_id: target_id,
            } => {
                let mut map = self.http01_challenges.write().await;
                map.retain(|_, entry| entry.challenge_id != *target_id && entry.expires_at > now);
            }
            ChallengeOp::UpsertTlsAlpn01 { .. } => {}
        }
    }

    async fn snapshot_session_senders(&self) -> Vec<(NodeId, mpsc::Sender<CtrlToEdgeFrame>)> {
        let guard = self.sessions.read().await;
        guard
            .iter()
            .map(|(id, sess)| (id.clone(), sess.tx.clone()))
            .collect()
    }

    async fn register_ack_waiter(
        &self,
        challenge_id: &str,
        recipients: HashSet<NodeId>,
        required_acks: usize,
    ) -> oneshot::Receiver<Result<(), HubError>> {
        let (done_tx, done_rx) = oneshot::channel();
        let mut waiters = self.ack_waiters.lock().await;
        waiters.insert(
            challenge_id.to_owned(),
            PendingAckWaiter {
                recipients,
                required_acks,
                acked_nodes: std::collections::HashSet::new(),
                rejected_nodes: std::collections::HashSet::new(),
                first_rejection: None,
                completion: Some(done_tx),
            },
        );
        done_rx
    }

    async fn await_ack_waiter(
        &self,
        challenge_id: &str,
        required_acks: usize,
        timeout: Duration,
        done_rx: oneshot::Receiver<Result<(), HubError>>,
    ) -> Result<(), HubError> {
        match tokio::time::timeout(timeout, done_rx).await {
            Ok(Ok(result)) => result,
            Ok(Err(_)) => Err(HubError::ChannelClosed),
            Err(_) => {
                let removed = {
                    let mut waiters = self.ack_waiters.lock().await;
                    waiters.remove(challenge_id)
                };
                let acked = removed.as_ref().map_or(0, |w| w.acked_nodes.len());
                Err(HubError::ChallengeAckTimeout {
                    challenge_id: challenge_id.to_owned(),
                    acked,
                    required: required_acks,
                    timeout_ms: u64::try_from(timeout.as_millis()).unwrap_or(u64::MAX),
                })
            }
        }
    }

    /// Withdraws an active distributed ACME challenge by `challenge_id` from both the control-plane
    /// HTTP-01 fallback table and all currently connected edge nodes.
    ///
    /// # Errors
    ///
    /// Returns [`HubError`] only if an unexpected internal failure occurs; zero connected nodes is
    /// handled cleanly.
    pub async fn remove_challenge(&self, challenge_id: &str) -> Result<(), HubError> {
        {
            let mut map = self.http01_challenges.write().await;
            map.retain(|_, entry| entry.challenge_id != challenge_id);
        }
        {
            let mut waiters = self.ack_waiters.lock().await;
            waiters.remove(challenge_id);
        }
        let targets: Vec<mpsc::Sender<CtrlToEdgeFrame>> = {
            let guard = self.sessions.read().await;
            guard.values().map(|s| s.tx.clone()).collect()
        };
        if !targets.is_empty() {
            let frame = CtrlToEdgeFrame::ChallengeCommand {
                challenge_id: challenge_id.to_owned(),
                op: ChallengeOp::Remove {
                    challenge_id: challenge_id.to_owned(),
                },
            };
            for tx in targets {
                let _ = tx.send(frame.clone()).await;
            }
        }
        Ok(())
    }

    /// Attaches an in-process [`DnsSyncSink`] (e.g., `embedded-dns` in M8), immediately syncing
    /// it with the current [`DnsClusterSnapshot`] and [`GslbHealthSnapshot`].
    ///
    /// # Errors
    ///
    /// Returns [`HubError::Store`] if loading the initial DNS snapshot fails.
    pub async fn attach_dns_sync_sink(&self, sink: Arc<dyn DnsSyncSink>) -> Result<(), HubError> {
        let mut baseline = self.last_pushed_dns_rev.lock().await;
        let mut snapshot = self.store.build_dns_snapshot(&self.cipher).await?;
        snapshot.health = Some(self.build_gslb_health_snapshot().await?);
        baseline.get_or_insert(snapshot.revision);
        sink.apply_snapshot(snapshot);
        let mut sinks = self.dns_sinks.write().await;
        sinks.push(sink);
        Ok(())
    }

    /// Subscribes to outbound [`CtrlToDnsFrame`] events produced by [`WatchHub`].
    #[must_use]
    pub fn subscribe_dns_frames(&self) -> broadcast::Receiver<CtrlToDnsFrame> {
        self.dns_frame_tx.subscribe()
    }

    /// Returns a sorted list of currently connected DNS node identifiers.
    pub async fn connected_dns_nodes(&self) -> Vec<NodeId> {
        let guard = self.dns_sessions.read().await;
        let mut nodes: Vec<NodeId> = guard.keys().cloned().collect();
        nodes.sort();
        nodes
    }

    /// Returns `true` if `node_id` currently has an active `/hub/v1/dns-stream` session.
    pub async fn is_dns_node_connected(&self, node_id: &NodeId) -> bool {
        let guard = self.dns_sessions.read().await;
        guard.contains_key(node_id)
    }

    /// Wakes the background DNS revision watcher so newly committed DNS revisions are pushed to
    /// all connected DNS nodes and attached [`DnsSyncSink`]s immediately.
    pub fn notify_dns_revision(&self) {
        self.dns_rev_notify.notify_one();
    }

    /// Broadcasts an ACME `DNS-01` challenge command to connected DNS nodes and attached
    /// [`DnsSyncSink`]s using [`WatchHubConfig::challenge_quorum`].
    ///
    /// # Errors
    ///
    /// Returns [`HubError::NoConnectedNodes`], [`HubError::ChallengeRejected`], or
    /// [`HubError::ChallengeAckTimeout`] if the configured quorum is not satisfied.
    pub async fn broadcast_dns_challenge(
        &self,
        challenge_id: String,
        op: Dns01ChallengeOp,
    ) -> Result<(), HubError> {
        self.broadcast_dns_challenge_with_policy(
            challenge_id,
            op,
            self.config.challenge_quorum,
            self.config.challenge_ack_timeout,
        )
        .await
    }

    /// Broadcasts an ACME `DNS-01` challenge command with an explicit quorum policy and timeout.
    ///
    /// # Errors
    ///
    /// Returns [`HubError::NoConnectedNodes`], [`HubError::ChallengeRejected`], or
    /// [`HubError::ChallengeAckTimeout`] if the quorum cannot be reached.
    pub async fn broadcast_dns_challenge_with_policy(
        &self,
        challenge_id: String,
        op: Dns01ChallengeOp,
        quorum_policy: ChallengeQuorumPolicy,
        timeout: Duration,
    ) -> Result<(), HubError> {
        let targets = self.snapshot_dns_session_senders().await;
        let sinks = self.snapshot_dns_sinks().await;
        let total_responders = targets.len() + sinks.len();
        let required_acks =
            compute_required_dns_acks(&challenge_id, &op, quorum_policy, total_responders)?;

        let frame = CtrlToDnsFrame::Dns01ChallengeCommand {
            challenge_id: challenge_id.clone(),
            op: op.clone(),
        };
        let _ = self.dns_frame_tx.send(frame.clone());

        if required_acks == 0 {
            for sink in &sinks {
                let _ = sink.apply_dns01_challenge(&challenge_id, &op);
            }
            for (_, tx) in targets {
                let _ = tx.send(frame.clone()).await;
            }
            return Ok(());
        }

        let mut local_acks = 0usize;
        let mut local_rejections = 0usize;
        let mut first_local_err: Option<String> = None;
        for sink in &sinks {
            match sink.apply_dns01_challenge(&challenge_id, &op) {
                Ok(()) => local_acks += 1,
                Err(err) => {
                    local_rejections += 1;
                    if first_local_err.is_none() {
                        first_local_err = Some(err);
                    }
                }
            }
        }

        if total_responders.saturating_sub(local_rejections) < required_acks {
            return Err(HubError::ChallengeRejected {
                challenge_id,
                node_id: NodeId::new("embedded-dns"),
                reason: first_local_err
                    .unwrap_or_else(|| "embedded DNS rejected DNS-01 challenge".to_owned()),
            });
        }

        if local_acks >= required_acks {
            for (_, tx) in targets {
                let _ = tx.send(frame.clone()).await;
            }
            return Ok(());
        }

        let done_rx = self
            .register_dns_ack_waiter(
                &challenge_id,
                total_responders,
                required_acks,
                local_acks,
                local_rejections,
                first_local_err,
            )
            .await;

        for (node_id, tx) in targets {
            if tx.send(frame.clone()).await.is_err() {
                self.record_dns_challenge_ack(
                    &node_id,
                    &challenge_id,
                    false,
                    Some("DNS stream closed before challenge command delivery".to_owned()),
                )
                .await;
            }
        }

        self.await_dns_ack_waiter(&challenge_id, required_acks, timeout, done_rx)
            .await
    }

    /// Withdraws an active ACME `DNS-01` challenge by `challenge_id` from all connected DNS nodes
    /// and attached [`DnsSyncSink`]s.
    ///
    /// # Errors
    ///
    /// Returns [`HubError`] only if an unexpected internal failure occurs.
    pub async fn remove_dns_challenge(&self, challenge_id: &str) -> Result<(), HubError> {
        {
            let mut waiters = self.dns_ack_waiters.lock().await;
            waiters.remove(challenge_id);
        }
        let op = Dns01ChallengeOp::Remove {
            challenge_id: challenge_id.to_owned(),
        };
        let sinks = self.snapshot_dns_sinks().await;
        for sink in &sinks {
            let _ = sink.apply_dns01_challenge(challenge_id, &op);
        }
        let targets: Vec<mpsc::Sender<CtrlToDnsFrame>> = {
            let guard = self.dns_sessions.read().await;
            guard.values().map(|s| s.tx.clone()).collect()
        };
        let frame = CtrlToDnsFrame::Dns01ChallengeCommand {
            challenge_id: challenge_id.to_owned(),
            op,
        };
        let _ = self.dns_frame_tx.send(frame.clone());
        for tx in targets {
            let _ = tx.send(frame.clone()).await;
        }
        Ok(())
    }

    /// Overrides or injects the active VIP probe status for `(pool_id, endpoint_id)`.
    pub async fn set_gslb_endpoint_probe_health(
        &self,
        pool_id: GslbPoolId,
        endpoint_id: String,
        healthy: bool,
        rtt_ms: u32,
    ) {
        let mut guard = self.gslb_probe_results.write().await;
        guard.insert(
            (pool_id, endpoint_id),
            GslbProbeState {
                healthy,
                rtt_ms,
                checked_at_ms: now_unix_ms(),
                consecutive_failures: u32::from(!healthy),
                consecutive_successes: u32::from(healthy),
            },
        );
    }

    /// Runs one active VIP TCP probing pass across all enabled `GSLB` endpoints that configure a
    /// `probe_port` with `health_check.enabled == true`.
    ///
    /// Returns `true` if any endpoint's probe health changed.
    ///
    /// # Errors
    ///
    /// Returns [`HubError::Store`] if loading `GSLB` pools fails.
    pub async fn probe_gslb_endpoints_once(&self) -> Result<bool, HubError> {
        let pools = self.store.list_gslb_pools(None).await?;
        let mut changed = false;

        for pool in &pools {
            if !pool.health_check.enabled {
                continue;
            }
            let timeout = Duration::from_secs(pool.health_check.timeout_secs.max(1))
                .min(Duration::from_secs(5));
            let unhealthy_threshold = pool.health_check.unhealthy_threshold.max(1);
            let healthy_threshold = pool.health_check.healthy_threshold.max(1);

            for ep in &pool.endpoints {
                if !ep.enabled {
                    continue;
                }
                let Some(port) = ep.probe_port else {
                    continue;
                };
                let Some(ip) = ep
                    .ipv4
                    .map(std::net::IpAddr::V4)
                    .or_else(|| ep.ipv6.map(std::net::IpAddr::V6))
                else {
                    continue;
                };

                let addr = SocketAddr::new(ip, port);
                let start = Instant::now();
                let ok = tokio::time::timeout(timeout, TcpStream::connect(addr))
                    .await
                    .is_ok_and(|res| res.is_ok());
                let rtt_ms = u32::try_from(start.elapsed().as_millis()).unwrap_or(u32::MAX);
                let now_ms = now_unix_ms();

                let mut guard = self.gslb_probe_results.write().await;
                let entry =
                    guard
                        .entry((pool.id.clone(), ep.id.clone()))
                        .or_insert(GslbProbeState {
                            healthy: true,
                            rtt_ms: 0,
                            checked_at_ms: now_ms,
                            consecutive_failures: 0,
                            consecutive_successes: 0,
                        });
                let prev_healthy = entry.healthy;
                entry.checked_at_ms = now_ms;
                if ok {
                    entry.rtt_ms = rtt_ms;
                    entry.consecutive_failures = 0;
                    entry.consecutive_successes = entry.consecutive_successes.saturating_add(1);
                    if !entry.healthy && entry.consecutive_successes >= healthy_threshold {
                        entry.healthy = true;
                    }
                } else {
                    entry.consecutive_successes = 0;
                    entry.consecutive_failures = entry.consecutive_failures.saturating_add(1);
                    if entry.healthy && entry.consecutive_failures >= unhealthy_threshold {
                        entry.healthy = false;
                    }
                }
                if entry.healthy != prev_healthy {
                    changed = true;
                }
            }
        }
        Ok(changed)
    }

    /// Computes a [`GslbHealthSnapshot`] fusing live edge node heartbeat liveness, `active_conns`
    /// watermarks, aggregated `SiteMetricsSummary` `5xx` error rates, and active VIP probe states.
    ///
    /// # Errors
    ///
    /// Returns [`HubError::Store`] if reading `GSLB` pools or node statuses from the store fails.
    pub async fn build_gslb_health_snapshot(&self) -> Result<GslbHealthSnapshot, HubError> {
        let pools = self.store.list_gslb_pools(None).await?;
        let stored_nodes = self.store.list_nodes().await?;
        let nodes_by_id: HashMap<NodeId, NodeStatusDto> = stored_nodes
            .into_iter()
            .map(|n| (n.node_id.clone(), n))
            .collect();

        let edge_sessions_snapshot: HashMap<NodeId, u64> = {
            let guard = self.sessions.read().await;
            guard
                .iter()
                .map(|(id, sess)| (id.clone(), sess.active_conns))
                .collect()
        };

        let error_5xx_by_node: HashMap<NodeId, u32> = {
            let guard = self.metrics.read().await;
            let mut totals: HashMap<NodeId, (u64, u64)> = HashMap::new();
            for entry in guard.latest.values() {
                let acc = totals.entry(entry.node_id.clone()).or_insert((0, 0));
                acc.0 = acc.0.saturating_add(entry.summary.requests_total);
                acc.1 = acc.1.saturating_add(entry.summary.status_5xx);
            }
            totals
                .into_iter()
                .map(|(node_id, (req_total, err_5xx))| {
                    let rate_bps = if req_total == 0 {
                        0
                    } else {
                        let scaled = (u128::from(err_5xx) * 10_000) / u128::from(req_total);
                        u32::try_from(scaled.min(10_000)).unwrap_or(10_000)
                    };
                    (node_id, rate_bps)
                })
                .collect()
        };

        let probe_guard = self.gslb_probe_results.read().await;
        let mut endpoints = Vec::new();
        for pool in &pools {
            for ep in &pool.endpoints {
                let (node_alive, active_conns, error_5xx_rate_bps) = match &ep.node_id {
                    Some(nid) => {
                        let session_conns = edge_sessions_snapshot.get(nid).copied();
                        let store_node = nodes_by_id.get(nid);
                        let alive =
                            session_conns.is_some() && store_node.is_none_or(|s| s.connected);
                        let conns = session_conns
                            .or_else(|| store_node.map(|s| s.active_conns))
                            .unwrap_or(0);
                        let err_bps = error_5xx_by_node.get(nid).copied().unwrap_or(0);
                        (alive, conns, err_bps)
                    }
                    None => (true, 0, 0),
                };

                let (probe_ok, rtt_ms) = probe_guard
                    .get(&(pool.id.clone(), ep.id.clone()))
                    .map_or((true, 0), |p| (p.healthy, p.rtt_ms));

                let overloaded = ep.max_conns > 0
                    && u128::from(active_conns) * 10_000
                        >= u128::from(ep.max_conns) * u128::from(pool.overload_threshold_bps);
                let too_many_5xx = error_5xx_rate_bps >= pool.error_5xx_threshold_bps;
                let healthy = ep.enabled && node_alive && probe_ok && !overloaded && !too_many_5xx;

                endpoints.push(GslbEndpointHealth {
                    pool_id: pool.id.clone(),
                    endpoint_id: ep.id.clone(),
                    node_id: ep.node_id.clone(),
                    healthy,
                    active_conns,
                    max_conns: ep.max_conns,
                    error_5xx_rate_bps,
                    rtt_ms,
                });
            }
        }

        Ok(GslbHealthSnapshot {
            timestamp_ms: now_unix_ms(),
            endpoints,
        })
    }

    /// Computes and broadcasts the latest [`GslbHealthSnapshot`] to all connected DNS nodes and
    /// attached [`DnsSyncSink`]s.
    ///
    /// # Errors
    ///
    /// Returns [`HubError::Store`] if building the health snapshot fails.
    pub async fn broadcast_gslb_health_snapshot(&self) -> Result<GslbHealthSnapshot, HubError> {
        let snapshot = self.build_gslb_health_snapshot().await?;
        let sinks = self.snapshot_dns_sinks().await;
        for sink in &sinks {
            sink.apply_health_snapshot(snapshot.clone());
        }
        let frame = CtrlToDnsFrame::HealthSnapshot(snapshot.clone());
        let _ = self.dns_frame_tx.send(frame.clone());
        let targets = self.snapshot_dns_session_senders().await;
        for (node_id, tx) in targets {
            // Health is refreshed on each watcher tick; a full queue must not stall config.
            if tx.try_send(frame.clone()).is_err() {
                debug!(%node_id, "skipping GSLB health push to busy or closing DNS stream");
            }
        }
        Ok(snapshot)
    }

    /// Pushes any committed DNS revisions strictly after the last broadcast DNS revision to all
    /// currently connected DNS nodes and attached [`DnsSyncSink`]s.
    ///
    /// # Errors
    ///
    /// Returns [`HubError::Store`] if querying the store or unsealing `DNSSEC` keys fails.
    #[allow(clippy::too_many_lines)]
    pub async fn push_pending_dns_revisions(&self) -> Result<(), HubError> {
        let mut last_guard = self.last_pushed_dns_rev.lock().await;
        let current = self.store.current_dns_revision().await?;
        let Some(published) = *last_guard else {
            *last_guard = Some(current);
            return Ok(());
        };

        // Re-read missed events from the store, even on a quiet poll. A full queue keeps
        // its own cursor; it must neither block peers nor advance past an unsent frame.
        let since = self
            .dns_sessions
            .read()
            .await
            .values()
            .filter(|session| session.tx.capacity() > 0)
            .fold(published, |rev, session| rev.min(session.queued_rev));
        if current <= since {
            return Ok(());
        }

        let mig = self.store.get_migration_state().await?;
        let (to_rev, frame) = match self
            .store
            .list_dns_events_since(since, &self.cipher)
            .await?
        {
            DnsDeltaResult::Deltas(events) => {
                let Some(to_rev) = events.last().map(|ev| ev.revision) else {
                    return Ok(());
                };
                let candidate = if mig.migration_committed {
                    CtrlToDnsFrame::DeltaBatchV2 {
                        from_rev: since,
                        to_rev,
                        events,
                        cache_epoch: mig.cache_epoch,
                    }
                } else {
                    CtrlToDnsFrame::DeltaBatch {
                        from_rev: since,
                        to_rev,
                        events,
                    }
                };
                if check_delta_batch_wire_limit(&candidate).is_ok() {
                    (to_rev, candidate)
                } else if mig.migration_committed {
                    let mut snap_v2 = self.store.build_dns_snapshot_v2(&self.cipher).await?;
                    snap_v2.snapshot.health = self.build_gslb_health_snapshot().await.ok();
                    let r = snap_v2.snapshot.revision;
                    (r, CtrlToDnsFrame::FullSnapshotV2(snap_v2))
                } else {
                    let mut snapshot = self.store.build_dns_snapshot(&self.cipher).await?;
                    snapshot.health = self.build_gslb_health_snapshot().await.ok();
                    let r = snapshot.revision;
                    (r, CtrlToDnsFrame::FullSnapshot(snapshot))
                }
            }
            DnsDeltaResult::SnapshotRequired => {
                if mig.migration_committed {
                    let mut snap_v2 = self.store.build_dns_snapshot_v2(&self.cipher).await?;
                    snap_v2.snapshot.health = self.build_gslb_health_snapshot().await.ok();
                    let r = snap_v2.snapshot.revision;
                    (r, CtrlToDnsFrame::FullSnapshotV2(snap_v2))
                } else {
                    let mut snapshot = self.store.build_dns_snapshot(&self.cipher).await?;
                    snapshot.health = self.build_gslb_health_snapshot().await.ok();
                    let r = snapshot.revision;
                    (r, CtrlToDnsFrame::FullSnapshot(snapshot))
                }
            }
        };
        let after = |cursor: Revision| match &frame {
            CtrlToDnsFrame::DeltaBatch { events, .. } => CtrlToDnsFrame::DeltaBatch {
                from_rev: cursor,
                to_rev,
                events: events[events.partition_point(|ev| ev.revision <= cursor)..].to_vec(),
            },
            CtrlToDnsFrame::DeltaBatchV2 {
                events,
                cache_epoch,
                ..
            } => CtrlToDnsFrame::DeltaBatchV2 {
                from_rev: cursor,
                to_rev,
                events: events[events.partition_point(|ev| ev.revision <= cursor)..].to_vec(),
                cache_epoch: *cache_epoch,
            },
            _ => frame.clone(),
        };
        let sinks = self.snapshot_dns_sinks().await;
        let mut sessions = self.dns_sessions.write().await;
        for session in sessions.values_mut() {
            // A queue that became writable during the read may need an earlier base.
            if (since..to_rev).contains(&session.queued_rev)
                && let Ok(permit) = session.tx.try_reserve()
            {
                permit.send(after(session.queued_rev));
                session.queued_rev = to_rev;
            }
        }
        drop(sessions);
        if to_rev > published {
            let fresh = after(published);
            let _ = self.dns_frame_tx.send(fresh.clone());
            for sink in sinks {
                match &fresh {
                    CtrlToDnsFrame::FullSnapshot(snap) => sink.apply_snapshot(snap.clone()),
                    CtrlToDnsFrame::FullSnapshotV2(snap) => {
                        sink.apply_snapshot(snap.snapshot.clone());
                    }
                    CtrlToDnsFrame::DeltaBatch {
                        from_rev,
                        to_rev,
                        events,
                    }
                    | CtrlToDnsFrame::DeltaBatchV2 {
                        from_rev,
                        to_rev,
                        events,
                        ..
                    } => sink.apply_delta_batch(*from_rev, *to_rev, events.clone()),
                    _ => {}
                }
            }
        }
        *last_guard = Some(published.max(to_rev));
        Ok(())
    }

    /// Spawns the background DNS revision and `GSLB` health watcher task if one is not already active.
    ///
    /// Returns `Some(handle)` on the first invocation and `None` if a watcher is already running.
    #[must_use]
    pub fn spawn_dns_revision_watcher(&self) -> Option<RevisionWatcherHandle> {
        if self
            .dns_watcher_started
            .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
            .is_err()
        {
            return None;
        }
        Some(self.spawn_dns_revision_watcher_inner())
    }

    fn spawn_dns_revision_watcher_inner(&self) -> RevisionWatcherHandle {
        let (shutdown_tx, mut shutdown_rx) = watch::channel(false);
        let hub = self.clone();
        let task = tokio::spawn(async move {
            if let Ok(cur) = hub.store.current_dns_revision().await {
                let mut guard = hub.last_pushed_dns_rev.lock().await;
                if guard.is_none() {
                    *guard = Some(cur);
                }
            }
            let mut store_rx = hub.store.subscribe_dns_revisions();
            let poll_interval = hub
                .config
                .revision_poll_interval
                .max(Duration::from_millis(50));
            let mut ticker = tokio::time::interval(poll_interval);
            ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);

            loop {
                tokio::select! {
                    biased;
                    changed = shutdown_rx.changed() => {
                        if changed.is_err() || *shutdown_rx.borrow() {
                            break;
                        }
                    }
                    recv = recv_opt(&mut store_rx) => {
                        match recv {
                            Some(Ok(_rev)) => {
                                if let Err(err) = hub.push_pending_dns_revisions().await {
                                    warn!(error = %err, "failed to push DNS revision deltas");
                                }
                            }
                            Some(Err(broadcast::error::RecvError::Lagged(skipped))) => {
                                warn!(skipped, "DNS revision broadcast lagged; catching up from store");
                                if let Err(err) = hub.push_pending_dns_revisions().await {
                                    warn!(error = %err, "failed to catch up lagged DNS revisions");
                                }
                            }
                            Some(Err(broadcast::error::RecvError::Closed)) => {
                                store_rx = None;
                            }
                            None => {}
                        }
                    }
                    () = hub.dns_rev_notify.notified() => {
                        if let Err(err) = hub.push_pending_dns_revisions().await {
                            warn!(error = %err, "failed to push notified DNS revisions");
                        }
                    }
                    _ = ticker.tick() => {
                        if let Err(err) = hub.push_pending_dns_revisions().await {
                            warn!(error = %err, "failed to poll DNS revisions");
                        }
                        if let Ok(changed) = hub.probe_gslb_endpoints_once().await
                            && (changed || hub.has_dns_consumers().await)
                            && let Err(err) = hub.broadcast_gslb_health_snapshot().await
                        {
                            warn!(error = %err, "failed to broadcast GSLB health snapshot");
                        }
                    }
                }
            }
            hub.dns_watcher_started.store(false, Ordering::Release);
        });

        RevisionWatcherHandle {
            shutdown_tx,
            task: Some(task),
        }
    }

    async fn has_dns_consumers(&self) -> bool {
        !self.dns_sessions.read().await.is_empty() || !self.dns_sinks.read().await.is_empty()
    }

    async fn snapshot_dns_session_senders(&self) -> Vec<(NodeId, mpsc::Sender<CtrlToDnsFrame>)> {
        let guard = self.dns_sessions.read().await;
        guard
            .iter()
            .map(|(id, sess)| (id.clone(), sess.tx.clone()))
            .collect()
    }

    async fn snapshot_dns_sinks(&self) -> Vec<Arc<dyn DnsSyncSink>> {
        self.dns_sinks.read().await.clone()
    }

    async fn register_dns_ack_waiter(
        &self,
        challenge_id: &str,
        expected_total: usize,
        required_acks: usize,
        local_acks: usize,
        local_rejections: usize,
        first_local_err: Option<String>,
    ) -> oneshot::Receiver<Result<(), HubError>> {
        let (done_tx, done_rx) = oneshot::channel();
        let mut waiters = self.dns_ack_waiters.lock().await;
        waiters.insert(
            challenge_id.to_owned(),
            PendingDnsAckWaiter {
                expected_total,
                required_acks,
                acked_nodes: HashSet::new(),
                rejected_nodes: HashSet::new(),
                local_acks,
                local_rejections,
                first_rejection: first_local_err
                    .map(|reason| (NodeId::new("embedded-dns"), reason)),
                completion: Some(done_tx),
            },
        );
        done_rx
    }

    async fn await_dns_ack_waiter(
        &self,
        challenge_id: &str,
        required_acks: usize,
        timeout: Duration,
        done_rx: oneshot::Receiver<Result<(), HubError>>,
    ) -> Result<(), HubError> {
        match tokio::time::timeout(timeout, done_rx).await {
            Ok(Ok(result)) => result,
            Ok(Err(_)) => Err(HubError::ChannelClosed),
            Err(_) => {
                let removed = {
                    let mut waiters = self.dns_ack_waiters.lock().await;
                    waiters.remove(challenge_id)
                };
                let acked = removed
                    .as_ref()
                    .map_or(0, |w| w.acked_nodes.len() + w.local_acks);
                Err(HubError::ChallengeAckTimeout {
                    challenge_id: challenge_id.to_owned(),
                    acked,
                    required: required_acks,
                    timeout_ms: u64::try_from(timeout.as_millis()).unwrap_or(u64::MAX),
                })
            }
        }
    }

    #[allow(clippy::too_many_lines)]
    pub(crate) async fn register_dns_session(
        &self,
        node_id: NodeId,
        session_id: u64,
        tx: mpsc::Sender<CtrlToDnsFrame>,
        last_seen_rev: Revision,
        capabilities: Vec<String>,
    ) -> Result<(), HubError> {
        let now_ms = now_unix_ms();
        let existing = self.store.get_node(&node_id).await?;
        let status = match existing {
            Some(mut prev) => {
                prev.last_seen_ms = now_ms;
                prev.connected = true;
                if !capabilities.is_empty() {
                    prev.capabilities.clone_from(&capabilities);
                }
                prev
            }
            None => NodeStatusDto {
                node_id: node_id.clone(),
                applied_rev: Revision::ZERO,
                uptime_secs: 0,
                active_conns: 0,
                last_seen_ms: now_ms,
                connected: true,
                cert_not_after_unix: None,
                capabilities: capabilities.clone(),
            },
        };

        let health_snap = self.build_gslb_health_snapshot().await.ok();

        let mig = self.store.get_migration_state().await?;
        let mut rev_guard = self.last_pushed_dns_rev.lock().await;
        let (initial_frame, sync_rev, send_separate_health) = if last_seen_rev == Revision::ZERO {
            if mig.migration_committed {
                let mut snap_v2 = self.store.build_dns_snapshot_v2(&self.cipher).await?;
                snap_v2.snapshot.health.clone_from(&health_snap);
                let rev = snap_v2.snapshot.revision;
                (CtrlToDnsFrame::FullSnapshotV2(snap_v2), rev, false)
            } else {
                let mut snapshot = self.store.build_dns_snapshot(&self.cipher).await?;
                snapshot.health.clone_from(&health_snap);
                let rev = snapshot.revision;
                (CtrlToDnsFrame::FullSnapshot(snapshot), rev, false)
            }
        } else {
            match self
                .store
                .list_dns_events_since(last_seen_rev, &self.cipher)
                .await?
            {
                DnsDeltaResult::Deltas(events) => {
                    let to_rev = events.last().map_or(last_seen_rev, |ev| ev.revision);
                    let candidate = if mig.migration_committed {
                        CtrlToDnsFrame::DeltaBatchV2 {
                            from_rev: last_seen_rev,
                            to_rev,
                            events,
                            cache_epoch: mig.cache_epoch,
                        }
                    } else {
                        CtrlToDnsFrame::DeltaBatch {
                            from_rev: last_seen_rev,
                            to_rev,
                            events,
                        }
                    };
                    if check_delta_batch_wire_limit(&candidate).is_ok() {
                        (candidate, to_rev, true)
                    } else if mig.migration_committed {
                        let mut snap_v2 = self.store.build_dns_snapshot_v2(&self.cipher).await?;
                        snap_v2.snapshot.health.clone_from(&health_snap);
                        let rev = snap_v2.snapshot.revision;
                        (CtrlToDnsFrame::FullSnapshotV2(snap_v2), rev, false)
                    } else {
                        let mut snapshot = self.store.build_dns_snapshot(&self.cipher).await?;
                        snapshot.health.clone_from(&health_snap);
                        let rev = snapshot.revision;
                        (CtrlToDnsFrame::FullSnapshot(snapshot), rev, false)
                    }
                }
                DnsDeltaResult::SnapshotRequired => {
                    if mig.migration_committed {
                        let mut snap_v2 = self.store.build_dns_snapshot_v2(&self.cipher).await?;
                        snap_v2.snapshot.health.clone_from(&health_snap);
                        let rev = snap_v2.snapshot.revision;
                        (CtrlToDnsFrame::FullSnapshotV2(snap_v2), rev, false)
                    } else {
                        let mut snapshot = self.store.build_dns_snapshot(&self.cipher).await?;
                        snapshot.health.clone_from(&health_snap);
                        let rev = snapshot.revision;
                        (CtrlToDnsFrame::FullSnapshot(snapshot), rev, false)
                    }
                }
            }
        };

        if sync_rev < last_seen_rev {
            return Err(HubError::RevisionAhead {
                last_seen_rev,
                current: sync_rev,
            });
        }
        self.store.upsert_node_status(status).await?;
        if rev_guard.is_none() {
            *rev_guard = Some(sync_rev);
        }

        tx.send(initial_frame)
            .await
            .map_err(|_| HubError::ChannelClosed)?;
        if send_separate_health && let Some(h) = health_snap {
            tx.send(CtrlToDnsFrame::HealthSnapshot(h))
                .await
                .map_err(|_| HubError::ChannelClosed)?;
        }

        {
            let mut guard = self.dns_sessions.write().await;
            guard.insert(
                node_id,
                DnsNodeSession {
                    session_id,
                    tx,
                    last_seen_ms: now_ms,
                    applied_rev: last_seen_rev,
                    queued_rev: sync_rev,
                    uptime_secs: 0,
                    queries_total: 0,
                    capabilities,
                },
            );
        }
        drop(rev_guard);
        Ok(())
    }

    pub(crate) async fn unregister_dns_session(&self, node_id: &NodeId, session_id: u64) {
        let removed = {
            let mut guard = self.dns_sessions.write().await;
            if guard
                .get(node_id)
                .is_some_and(|sess| sess.session_id == session_id)
            {
                guard.remove(node_id);
                true
            } else {
                false
            }
        };
        if removed
            && !self.is_node_connected(node_id).await
            && let Ok(Some(mut status)) = self.store.get_node(node_id).await
        {
            status.connected = false;
            status.last_seen_ms = now_unix_ms();
            let _ = self.store.upsert_node_status(status).await;
        }
    }

    pub(crate) async fn handle_authenticated_dns_frame(
        &self,
        authenticated_node: &NodeId,
        session_id: u64,
        tx: &mpsc::Sender<CtrlToDnsFrame>,
        frame: DnsToCtrlFrame,
    ) -> Result<(), HubError> {
        match frame {
            DnsToCtrlFrame::Hello {
                node_id,
                last_seen_rev,
                capabilities,
            } => {
                if &node_id != authenticated_node {
                    return Err(HubError::InvalidNode(node_id));
                }
                self.register_dns_session(
                    node_id,
                    session_id,
                    tx.clone(),
                    last_seen_rev,
                    capabilities,
                )
                .await?;
            }
            DnsToCtrlFrame::Dns01ChallengeAck {
                challenge_id,
                ok,
                error,
            } => {
                self.record_dns_challenge_ack(authenticated_node, &challenge_id, ok, error)
                    .await;
            }
            DnsToCtrlFrame::Heartbeat {
                node_id,
                applied_rev,
                uptime_secs,
                queries_total,
            } => {
                if &node_id != authenticated_node {
                    return Err(HubError::InvalidNode(node_id));
                }
                let now_ms = now_unix_ms();
                let capabilities = {
                    let mut guard = self.dns_sessions.write().await;
                    if let Some(sess) = guard.get_mut(&node_id)
                        && sess.session_id == session_id
                    {
                        sess.applied_rev = applied_rev;
                        sess.uptime_secs = uptime_secs;
                        sess.queries_total = queries_total;
                        sess.last_seen_ms = now_ms;
                        sess.capabilities.clone()
                    } else {
                        Vec::new()
                    }
                };
                if !self.is_node_connected(&node_id).await
                    && let Some(mut status) = self.store.get_node(&node_id).await?
                {
                    status.applied_rev = applied_rev;
                    status.uptime_secs = uptime_secs;
                    status.last_seen_ms = now_ms;
                    status.connected = true;
                    if !capabilities.is_empty() {
                        status.capabilities = capabilities;
                    }
                    self.store.upsert_node_status(status).await?;
                }
            }
            DnsToCtrlFrame::Ping(seq) => {
                tx.send(CtrlToDnsFrame::Pong(seq))
                    .await
                    .map_err(|_| HubError::ChannelClosed)?;
            }
            DnsToCtrlFrame::CacheEpochAck {
                node_id,
                cache_epoch,
                applied_rev: _,
            } => {
                if &node_id != authenticated_node {
                    return Err(HubError::InvalidNode(node_id));
                }
                self.store
                    .record_node_cache_epoch_ack(&node_id, cache_epoch)
                    .await?;
            }
        }
        Ok(())
    }

    async fn record_dns_challenge_ack(
        &self,
        node_id: &NodeId,
        challenge_id: &str,
        ok: bool,
        error: Option<String>,
    ) {
        let mut waiters = self.dns_ack_waiters.lock().await;
        let Some(waiter) = waiters.get_mut(challenge_id) else {
            return;
        };
        if ok {
            waiter.acked_nodes.insert(node_id.clone());
            if waiter.acked_nodes.len() + waiter.local_acks >= waiter.required_acks {
                if let Some(tx) = waiter.completion.take() {
                    let _ = tx.send(Ok(()));
                }
                waiters.remove(challenge_id);
            }
        } else {
            waiter.rejected_nodes.insert(node_id.clone());
            if waiter.first_rejection.is_none() {
                waiter.first_rejection = Some((
                    node_id.clone(),
                    error.unwrap_or_else(|| "DNS-01 challenge rejected by DNS node".to_owned()),
                ));
            }
            let remaining_possible = waiter
                .expected_total
                .saturating_sub(waiter.rejected_nodes.len() + waiter.local_rejections);
            if remaining_possible < waiter.required_acks {
                if let Some(tx) = waiter.completion.take() {
                    let (reject_node, reason) =
                        waiter.first_rejection.take().unwrap_or_else(|| {
                            (
                                node_id.clone(),
                                "DNS-01 challenge rejected by DNS node".to_owned(),
                            )
                        });
                    let _ = tx.send(Err(HubError::ChallengeRejected {
                        challenge_id: challenge_id.to_owned(),
                        node_id: reject_node,
                        reason,
                    }));
                }
                waiters.remove(challenge_id);
            }
        }
    }

    /// Rotates the mTLS leaf certificate for an enrolled node (edge or DNS) via
    /// [`ClusterCa::renew_node_cert`] and pushes [`CtrlToEdgeFrame::RenewNodeCert`] and/or
    /// [`CtrlToDnsFrame::RenewNodeCert`] if the node is currently connected.
    ///
    /// # Errors
    ///
    /// Returns [`HubError::Pki`] if the node is not enrolled or certificate signing fails.
    pub async fn renew_node_cert(&self, node_id: &NodeId) -> Result<RenewedNodeCert, HubError> {
        let renewed = self.cluster_ca.renew_node_cert(node_id).await?;
        let edge_tx = {
            let guard = self.sessions.read().await;
            guard.get(node_id).map(|s| s.tx.clone())
        };
        if let Some(tx) = edge_tx {
            let frame = CtrlToEdgeFrame::RenewNodeCert {
                chain_pem: renewed.chain_pem.clone(),
                key_pem: renewed.key_pem.clone(),
            };
            if tx.send(frame).await.is_err() {
                warn!(%node_id, "failed to deliver RenewNodeCert: edge stream closed");
            }
        }
        let dns_tx = {
            let guard = self.dns_sessions.read().await;
            guard.get(node_id).map(|s| s.tx.clone())
        };
        if let Some(tx) = dns_tx {
            let frame = CtrlToDnsFrame::RenewNodeCert {
                chain_pem: renewed.chain_pem.clone(),
                key_pem: renewed.key_pem.clone(),
            };
            if tx.send(frame).await.is_err() {
                warn!(%node_id, "failed to deliver RenewNodeCert: dns stream closed");
            }
        }
        Ok(renewed)
    }

    /// Returns a sorted list of currently connected edge node identifiers.
    pub async fn connected_nodes(&self) -> Vec<NodeId> {
        let guard = self.sessions.read().await;
        let mut nodes: Vec<NodeId> = guard.keys().cloned().collect();
        nodes.sort();
        nodes
    }

    /// Returns `true` if `node_id` currently has an active `WatchHub` stream.
    pub async fn is_node_connected(&self, node_id: &NodeId) -> bool {
        let guard = self.sessions.read().await;
        guard.contains_key(node_id)
    }

    /// Returns recent per-node, per-site metrics reports, optionally filtered by `site_id`.
    pub async fn recent_metrics(&self, site_id: Option<&SiteId>) -> Vec<NodeSiteMetrics> {
        let guard = self.metrics.read().await;
        guard
            .latest
            .values()
            .filter(|entry| site_id.is_none_or(|id| &entry.summary.site_id == id))
            .cloned()
            .collect()
    }

    /// Returns aggregated site metrics summed across all reporting nodes, optionally filtered by
    /// `site_id`.
    pub async fn aggregated_site_metrics(
        &self,
        site_id: Option<&SiteId>,
    ) -> Vec<SiteMetricsSummary> {
        let guard = self.metrics.read().await;
        let mut by_site: HashMap<SiteId, SiteMetricsSummary> = HashMap::new();
        for entry in guard.latest.values() {
            if site_id.is_some_and(|id| &entry.summary.site_id != id) {
                continue;
            }
            let agg = by_site
                .entry(entry.summary.site_id.clone())
                .or_insert_with(|| SiteMetricsSummary {
                    site_id: entry.summary.site_id.clone(),
                    ..SiteMetricsSummary::default()
                });
            agg.requests_total = agg
                .requests_total
                .saturating_add(entry.summary.requests_total);
            agg.cache_hits = agg.cache_hits.saturating_add(entry.summary.cache_hits);
            agg.cache_misses = agg.cache_misses.saturating_add(entry.summary.cache_misses);
            agg.cache_revalidated = agg
                .cache_revalidated
                .saturating_add(entry.summary.cache_revalidated);
            agg.bytes_in = agg.bytes_in.saturating_add(entry.summary.bytes_in);
            agg.bytes_out = agg.bytes_out.saturating_add(entry.summary.bytes_out);
            agg.status_2xx = agg.status_2xx.saturating_add(entry.summary.status_2xx);
            agg.status_3xx = agg.status_3xx.saturating_add(entry.summary.status_3xx);
            agg.status_4xx = agg.status_4xx.saturating_add(entry.summary.status_4xx);
            agg.status_5xx = agg.status_5xx.saturating_add(entry.summary.status_5xx);
            agg.waf_blocked = agg.waf_blocked.saturating_add(entry.summary.waf_blocked);
            agg.waf_detected = agg.waf_detected.saturating_add(entry.summary.waf_detected);
            agg.rate_limited = agg.rate_limited.saturating_add(entry.summary.rate_limited);
            agg.acl_denied = agg.acl_denied.saturating_add(entry.summary.acl_denied);
        }
        let mut out: Vec<SiteMetricsSummary> = by_site.into_values().collect();
        out.sort_by(|a, b| a.site_id.cmp(&b.site_id));
        out
    }

    /// Returns up to `limit` most recent WAF OCSF audit events, optionally filtered by `node_id`.
    pub async fn recent_waf_audit_events(
        &self,
        node_id: Option<&NodeId>,
        limit: usize,
    ) -> Vec<StoredWafAuditEvent> {
        let guard = self.waf_audit_events.read().await;
        guard
            .iter()
            .rev()
            .filter(|ev| node_id.is_none_or(|id| &ev.node_id == id))
            .take(limit)
            .cloned()
            .collect()
    }

    /// Wakes the background revision watcher so newly committed store revisions are pushed to all
    /// connected edge nodes immediately.
    pub fn notify_revision(&self) {
        self.rev_notify.notify_one();
    }

    /// Pushes any committed revisions strictly after the last broadcast revision to all currently
    /// connected edge nodes.
    ///
    /// # Errors
    ///
    /// Returns [`HubError::Store`] if querying the store or projecting secrets fails.
    #[allow(clippy::too_many_lines)]
    pub async fn push_pending_revisions(&self) -> Result<(), HubError> {
        let mut last_guard = self.last_pushed_rev.lock().await;
        let current = self.store.current_revision().await?;
        let Some(published) = *last_guard else {
            *last_guard = Some(current);
            return Ok(());
        };

        // Re-read missed events from the store, even on a quiet poll. A full queue keeps
        // its own cursor; it must neither block peers nor advance past an unsent frame.
        let since = self
            .sessions
            .read()
            .await
            .values()
            .filter(|session| session.tx.capacity() > 0)
            .fold(published, |rev, session| rev.min(session.queued_rev));
        if current <= since {
            return Ok(());
        }

        let mig = self.store.get_migration_state().await?;
        let (to_rev, frame) = match self.store.list_events_since(since, &self.cipher).await? {
            DeltaResult::Deltas(events) => {
                let Some(to_rev) = events.last().map(|ev| ev.revision) else {
                    return Ok(());
                };
                let candidate = if mig.migration_committed {
                    CtrlToEdgeFrame::DeltaBatchV2 {
                        from_rev: since,
                        to_rev,
                        events,
                        cache_epoch: mig.cache_epoch,
                        earliest_valid_cache_epoch: mig.earliest_valid_cache_epoch,
                    }
                } else {
                    CtrlToEdgeFrame::DeltaBatch {
                        from_rev: since,
                        to_rev,
                        events,
                    }
                };
                if check_delta_batch_wire_limit(&candidate).is_ok() {
                    (to_rev, candidate)
                } else if mig.migration_committed {
                    let snap_v2 = self.store.build_edge_snapshot_v2(&self.cipher).await?;
                    (
                        snap_v2.snapshot.revision,
                        CtrlToEdgeFrame::FullSnapshotV2(snap_v2),
                    )
                } else {
                    let snapshot = self.store.build_edge_snapshot(&self.cipher).await?;
                    (snapshot.revision, CtrlToEdgeFrame::FullSnapshot(snapshot))
                }
            }
            DeltaResult::SnapshotRequired => {
                if mig.migration_committed {
                    let snap_v2 = self.store.build_edge_snapshot_v2(&self.cipher).await?;
                    (
                        snap_v2.snapshot.revision,
                        CtrlToEdgeFrame::FullSnapshotV2(snap_v2),
                    )
                } else {
                    let snapshot = self.store.build_edge_snapshot(&self.cipher).await?;
                    (snapshot.revision, CtrlToEdgeFrame::FullSnapshot(snapshot))
                }
            }
        };
        let after = |cursor: Revision| match &frame {
            CtrlToEdgeFrame::DeltaBatch { events, .. } => CtrlToEdgeFrame::DeltaBatch {
                from_rev: cursor,
                to_rev,
                events: events[events.partition_point(|ev| ev.revision <= cursor)..].to_vec(),
            },
            CtrlToEdgeFrame::DeltaBatchV2 {
                events,
                cache_epoch,
                earliest_valid_cache_epoch,
                ..
            } => CtrlToEdgeFrame::DeltaBatchV2 {
                from_rev: cursor,
                to_rev,
                events: events[events.partition_point(|ev| ev.revision <= cursor)..].to_vec(),
                cache_epoch: *cache_epoch,
                earliest_valid_cache_epoch: *earliest_valid_cache_epoch,
            },
            _ => frame.clone(),
        };
        let session_count = {
            let mut sessions = self.sessions.write().await;
            for session in sessions.values_mut() {
                // A queue that became writable during the read may need an earlier base.
                if (since..to_rev).contains(&session.queued_rev)
                    && let Ok(permit) = session.tx.try_reserve()
                {
                    permit.send(after(session.queued_rev));
                    session.queued_rev = to_rev;
                }
            }
            sessions.len()
        };
        let rev_now = published.max(to_rev);
        *last_guard = Some(rev_now);
        self.observe_session_gauges(session_count, Some(rev_now.as_u64()));
        Ok(())
    }

    /// Spawns the background revision watcher task if one is not already active.
    ///
    /// Returns `Some(handle)` on the first invocation and `None` if a watcher is already running.
    #[must_use]
    pub fn spawn_revision_watcher(&self) -> Option<RevisionWatcherHandle> {
        if self
            .watcher_started
            .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
            .is_err()
        {
            return None;
        }
        Some(self.spawn_revision_watcher_inner())
    }

    pub(crate) fn spawn_revision_watcher_inner(&self) -> RevisionWatcherHandle {
        let (shutdown_tx, mut shutdown_rx) = watch::channel(false);
        let hub = self.clone();
        let task = tokio::spawn(async move {
            // Initialize baseline revision before waiting for changes.
            if let Ok(cur) = hub.store.current_revision().await {
                let mut guard = hub.last_pushed_rev.lock().await;
                if guard.is_none() {
                    *guard = Some(cur);
                }
            }
            let mut store_rx = hub.store.subscribe_revisions();
            let poll_interval = hub
                .config
                .revision_poll_interval
                .max(Duration::from_millis(50));
            let mut ticker = tokio::time::interval(poll_interval);
            ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);

            loop {
                tokio::select! {
                    biased;
                    changed = shutdown_rx.changed() => {
                        if changed.is_err() || *shutdown_rx.borrow() {
                            break;
                        }
                    }
                    recv = recv_opt(&mut store_rx) => {
                        match recv {
                            Some(Ok(edge_rev)) => {
                                let count = hub.sessions.read().await.len();
                                hub.observe_session_gauges(count, Some(edge_rev.as_u64()));
                                if let Err(err) = hub.push_pending_revisions().await {
                                    warn!(error = %err, "failed to push revision deltas");
                                }
                            }
                            Some(Err(broadcast::error::RecvError::Lagged(skipped))) => {
                                warn!(skipped, "revision broadcast lagged; catching up from store");
                                if let Err(err) = hub.push_pending_revisions().await {
                                    warn!(error = %err, "failed to catch up lagged revisions");
                                }
                            }
                            Some(Err(broadcast::error::RecvError::Closed)) => {
                                store_rx = None;
                            }
                            None => {}
                        }
                    }
                    () = hub.rev_notify.notified() => {
                        if let Err(err) = hub.push_pending_revisions().await {
                            warn!(error = %err, "failed to push notified revisions");
                        }
                    }
                    _ = ticker.tick() => {
                        let _ = hub.prune_expired_http01_challenges().await;
                        if let Err(err) = hub.push_pending_revisions().await {
                            warn!(error = %err, "failed to poll revisions");
                        }
                    }
                }
            }
            hub.watcher_started.store(false, Ordering::Release);
        });

        RevisionWatcherHandle {
            shutdown_tx,
            task: Some(task),
        }
    }

    pub(crate) fn allocate_session_id(&self) -> u64 {
        self.next_session_id.fetch_add(1, Ordering::Relaxed)
    }

    #[allow(clippy::too_many_lines)]
    pub(crate) async fn register_session(
        &self,
        node_id: NodeId,
        session_id: u64,
        tx: mpsc::Sender<CtrlToEdgeFrame>,
        last_seen_rev: Revision,
        capabilities: Vec<String>,
    ) -> Result<(), HubError> {
        let now_ms = now_unix_ms();
        let existing = self.store.get_node(&node_id).await?;
        let status = match existing {
            Some(mut prev) => {
                prev.applied_rev = last_seen_rev;
                prev.last_seen_ms = now_ms;
                prev.connected = true;
                prev.capabilities.clone_from(&capabilities);
                prev
            }
            None => NodeStatusDto {
                node_id: node_id.clone(),
                applied_rev: last_seen_rev,
                uptime_secs: 0,
                active_conns: 0,
                last_seen_ms: now_ms,
                connected: true,
                cert_not_after_unix: None,
                capabilities: capabilities.clone(),
            },
        };

        // Serialize initial sync computation and FIFO queueing with `push_pending_revisions()`
        // and register the session only after `initial_frame` is queued on `tx`.
        let mig = self.store.get_migration_state().await?;
        let mut rev_guard = self.last_pushed_rev.lock().await;
        let (initial_frame, sync_rev) = if last_seen_rev == Revision::ZERO {
            if mig.migration_committed {
                let snap_v2 = self.store.build_edge_snapshot_v2(&self.cipher).await?;
                let rev = snap_v2.snapshot.revision;
                (CtrlToEdgeFrame::FullSnapshotV2(snap_v2), rev)
            } else {
                let snapshot = self.store.build_edge_snapshot(&self.cipher).await?;
                let rev = snapshot.revision;
                (CtrlToEdgeFrame::FullSnapshot(snapshot), rev)
            }
        } else {
            match self
                .store
                .list_events_since(last_seen_rev, &self.cipher)
                .await?
            {
                DeltaResult::Deltas(events) => {
                    let to_rev = events.last().map_or(last_seen_rev, |ev| ev.revision);
                    let candidate = if mig.migration_committed {
                        CtrlToEdgeFrame::DeltaBatchV2 {
                            from_rev: last_seen_rev,
                            to_rev,
                            events,
                            cache_epoch: mig.cache_epoch,
                            earliest_valid_cache_epoch: mig.earliest_valid_cache_epoch,
                        }
                    } else {
                        CtrlToEdgeFrame::DeltaBatch {
                            from_rev: last_seen_rev,
                            to_rev,
                            events,
                        }
                    };
                    if check_delta_batch_wire_limit(&candidate).is_ok() {
                        (candidate, to_rev)
                    } else if mig.migration_committed {
                        let snap_v2 = self.store.build_edge_snapshot_v2(&self.cipher).await?;
                        let rev = snap_v2.snapshot.revision;
                        (CtrlToEdgeFrame::FullSnapshotV2(snap_v2), rev)
                    } else {
                        let snapshot = self.store.build_edge_snapshot(&self.cipher).await?;
                        let rev = snapshot.revision;
                        (CtrlToEdgeFrame::FullSnapshot(snapshot), rev)
                    }
                }
                DeltaResult::SnapshotRequired => {
                    if mig.migration_committed {
                        let snap_v2 = self.store.build_edge_snapshot_v2(&self.cipher).await?;
                        let rev = snap_v2.snapshot.revision;
                        (CtrlToEdgeFrame::FullSnapshotV2(snap_v2), rev)
                    } else {
                        let snapshot = self.store.build_edge_snapshot(&self.cipher).await?;
                        let rev = snapshot.revision;
                        (CtrlToEdgeFrame::FullSnapshot(snapshot), rev)
                    }
                }
            }
        };

        if sync_rev < last_seen_rev {
            return Err(HubError::RevisionAhead {
                last_seen_rev,
                current: sync_rev,
            });
        }
        self.store.upsert_node_status(status).await?;
        if rev_guard.is_none() {
            *rev_guard = Some(sync_rev);
        }

        tx.send(initial_frame)
            .await
            .map_err(|_| HubError::ChannelClosed)?;

        if capabilities.iter().any(|c| c == CAP_GATEWAY_V3)
            && let Some((generation, revision, payload_json)) =
                self.latest_v3_snapshot.read().await.clone()
        {
            let _ = tx
                .send(CtrlToEdgeFrame::GatewaySnapshotV3 {
                    generation,
                    revision,
                    payload_json,
                })
                .await;
        }
        if capabilities.iter().any(|c| c == CAP_MESH_ROUTE_V1) {
            let roster = self.mesh.read().await.build_roster();
            let _ = tx.send(CtrlToEdgeFrame::MeshRosterV1(roster)).await;
        }

        let connected_count = {
            let mut guard = self.sessions.write().await;
            guard.insert(
                node_id,
                NodeSession {
                    session_id,
                    tx,
                    last_seen_ms: now_ms,
                    applied_rev: last_seen_rev,
                    queued_rev: sync_rev,
                    uptime_secs: 0,
                    active_conns: 0,
                    capabilities,
                },
            );
            guard.len()
        };
        drop(rev_guard);
        self.observe_session_gauges(connected_count, Some(sync_rev.as_u64()));
        if self.has_dns_consumers().await {
            let _ = self.broadcast_gslb_health_snapshot().await;
        }
        Ok(())
    }

    pub(crate) async fn unregister_session(&self, node_id: &NodeId, session_id: u64) {
        let (removed, remaining_count) = {
            let mut guard = self.sessions.write().await;
            let removed = if guard
                .get(node_id)
                .is_some_and(|sess| sess.session_id == session_id)
            {
                guard.remove(node_id);
                true
            } else {
                false
            };
            (removed, guard.len())
        };
        if removed {
            self.observe_session_gauges(remaining_count, None);
        }
        if removed
            && !self.is_dns_node_connected(node_id).await
            && let Ok(Some(mut status)) = self.store.get_node(node_id).await
        {
            status.connected = false;
            status.last_seen_ms = now_unix_ms();
            let _ = self.store.upsert_node_status(status).await;
        }
        if removed && self.has_dns_consumers().await {
            let _ = self.broadcast_gslb_health_snapshot().await;
        }
    }

    pub(crate) async fn handle_authenticated_frame(
        &self,
        authenticated_node: &NodeId,
        session_id: u64,
        tx: &mpsc::Sender<CtrlToEdgeFrame>,
        frame: EdgeToCtrlFrame,
    ) -> Result<(), HubError> {
        match frame {
            EdgeToCtrlFrame::Hello {
                node_id,
                last_seen_rev,
                capabilities,
            } => {
                if &node_id != authenticated_node {
                    return Err(HubError::InvalidNode(node_id));
                }
                self.register_session(node_id, session_id, tx.clone(), last_seen_rev, capabilities)
                    .await?;
            }
            EdgeToCtrlFrame::ChallengeAck {
                challenge_id,
                ok,
                error,
            } => {
                self.record_challenge_ack(authenticated_node, &challenge_id, ok, error)
                    .await;
            }
            EdgeToCtrlFrame::Heartbeat {
                node_id,
                applied_rev,
                uptime_secs,
                active_conns,
            } => {
                self.handle_heartbeat(
                    authenticated_node,
                    session_id,
                    node_id,
                    applied_rev,
                    uptime_secs,
                    active_conns,
                )
                .await?;
            }
            EdgeToCtrlFrame::MetricsAggregate {
                node_id,
                window_secs,
                sites,
            } => {
                self.handle_metrics_aggregate(authenticated_node, node_id, window_secs, sites)
                    .await?;
            }
            EdgeToCtrlFrame::WafAuditBatch {
                node_id,
                ocsf_events,
            } => {
                self.handle_waf_audit_batch(authenticated_node, node_id, ocsf_events)
                    .await?;
            }
            EdgeToCtrlFrame::Ping(seq) => {
                tx.send(CtrlToEdgeFrame::Pong(seq))
                    .await
                    .map_err(|_| HubError::ChannelClosed)?;
            }
            EdgeToCtrlFrame::CacheEpochAck {
                node_id,
                cache_epoch,
                applied_rev: _,
            } => {
                if &node_id != authenticated_node {
                    return Err(HubError::InvalidNode(node_id));
                }
                self.store
                    .record_node_cache_epoch_ack(&node_id, cache_epoch)
                    .await?;
            }
            EdgeToCtrlFrame::MeshTelemetryReportV1(report) => {
                self.handle_mesh_telemetry_report(authenticated_node, report)
                    .await?;
            }
        }
        Ok(())
    }

    /// Broadcasts the current `cache_epoch` and `migration_committed` state to all connected
    /// Edge and DNS nodes (only emits when `migration_committed == true` to uphold `D3`).
    ///
    /// # Errors
    ///
    /// Returns [`HubError::Store`] if querying migration state fails.
    pub async fn broadcast_cache_epoch_update(&self) -> Result<(), HubError> {
        let mig = self.store.get_migration_state().await?;
        if !mig.migration_committed {
            return Ok(());
        }
        {
            let sessions = self.sessions.read().await;
            for sess in sessions.values() {
                let _ = sess.tx.try_send(CtrlToEdgeFrame::CacheEpochUpdate {
                    cache_epoch: mig.cache_epoch,
                    earliest_valid_cache_epoch: mig.earliest_valid_cache_epoch,
                    migration_committed: mig.migration_committed,
                });
            }
        }
        {
            let dns_sessions = self.dns_sessions.read().await;
            for sess in dns_sessions.values() {
                let _ = sess.tx.try_send(CtrlToDnsFrame::CacheEpochUpdate {
                    cache_epoch: mig.cache_epoch,
                    migration_committed: mig.migration_committed,
                });
            }
        }
        Ok(())
    }

    async fn handle_heartbeat(
        &self,
        authenticated_node: &NodeId,
        session_id: u64,
        node_id: NodeId,
        applied_rev: Revision,
        uptime_secs: u64,
        active_conns: u64,
    ) -> Result<(), HubError> {
        if &node_id != authenticated_node {
            return Err(HubError::InvalidNode(node_id));
        }
        let now_ms = now_unix_ms();
        let capabilities = {
            let mut guard = self.sessions.write().await;
            if let Some(sess) = guard.get_mut(&node_id)
                && sess.session_id == session_id
            {
                sess.applied_rev = applied_rev;
                sess.uptime_secs = uptime_secs;
                sess.active_conns = active_conns;
                sess.last_seen_ms = now_ms;
                sess.capabilities.clone()
            } else {
                Vec::new()
            }
        };
        if let Some(mut status) = self.store.get_node(&node_id).await? {
            status.applied_rev = applied_rev;
            status.uptime_secs = uptime_secs;
            status.active_conns = active_conns;
            status.last_seen_ms = now_ms;
            status.connected = true;
            if !capabilities.is_empty() {
                status.capabilities = capabilities;
            }
            self.store.upsert_node_status(status).await?;
        }
        let _ = self.prune_expired_http01_challenges().await;
        if self.has_dns_consumers().await {
            let _ = self.broadcast_gslb_health_snapshot().await;
        }
        Ok(())
    }

    async fn handle_metrics_aggregate(
        &self,
        authenticated_node: &NodeId,
        node_id: NodeId,
        window_secs: u64,
        sites: Vec<SiteMetricsSummary>,
    ) -> Result<(), HubError> {
        if &node_id != authenticated_node {
            return Err(HubError::InvalidNode(node_id));
        }
        let now_ms = now_unix_ms();
        {
            let mut guard = self.metrics.write().await;
            for summary in sites {
                guard.record(
                    NodeSiteMetrics {
                        node_id: node_id.clone(),
                        window_secs,
                        received_at_ms: now_ms,
                        summary,
                    },
                    self.config.max_metrics_entries,
                );
            }
        }
        if self.has_dns_consumers().await {
            let _ = self.broadcast_gslb_health_snapshot().await;
        }
        Ok(())
    }

    async fn handle_waf_audit_batch(
        &self,
        authenticated_node: &NodeId,
        node_id: NodeId,
        ocsf_events: Vec<Vec<u8>>,
    ) -> Result<(), HubError> {
        if &node_id != authenticated_node {
            return Err(HubError::InvalidNode(node_id));
        }
        let max = self.config.max_waf_audit_events;
        if max > 0 {
            let now_ms = now_unix_ms();
            let mut guard = self.waf_audit_events.write().await;
            for ocsf_json in ocsf_events {
                if guard.len() >= max {
                    guard.pop_front();
                }
                guard.push_back(StoredWafAuditEvent {
                    node_id: node_id.clone(),
                    received_at_ms: now_ms,
                    ocsf_json,
                });
            }
        }
        Ok(())
    }

    async fn record_challenge_ack(
        &self,
        node_id: &NodeId,
        challenge_id: &str,
        ok: bool,
        error: Option<String>,
    ) {
        let mut waiters = self.ack_waiters.lock().await;
        let Some(waiter) = waiters.get_mut(challenge_id) else {
            return;
        };
        if !waiter.recipients.contains(node_id)
            || waiter.rejected_nodes.contains(node_id)
            || waiter.acked_nodes.contains(node_id)
        {
            return;
        }
        if ok {
            waiter.acked_nodes.insert(node_id.clone());
            if waiter.acked_nodes.len() >= waiter.required_acks {
                if let Some(tx) = waiter.completion.take() {
                    let _ = tx.send(Ok(()));
                }
                waiters.remove(challenge_id);
            }
        } else {
            waiter.rejected_nodes.insert(node_id.clone());
            if waiter.first_rejection.is_none() {
                waiter.first_rejection = Some((
                    node_id.clone(),
                    error.unwrap_or_else(|| "challenge rejected by edge node".to_owned()),
                ));
            }
            let remaining_possible = waiter
                .recipients
                .len()
                .saturating_sub(waiter.rejected_nodes.len());
            if remaining_possible < waiter.required_acks {
                if let Some(tx) = waiter.completion.take() {
                    let (reject_node, reason) =
                        waiter.first_rejection.take().unwrap_or_else(|| {
                            (
                                node_id.clone(),
                                "challenge rejected by edge node".to_owned(),
                            )
                        });
                    let _ = tx.send(Err(HubError::ChallengeRejected {
                        challenge_id: challenge_id.to_owned(),
                        node_id: reject_node,
                        reason,
                    }));
                }
                waiters.remove(challenge_id);
            }
        }
    }
}

fn compute_required_acks(
    challenge_id: &str,
    op: &ChallengeOp,
    quorum_policy: ChallengeQuorumPolicy,
    target_count: usize,
) -> Result<usize, HubError> {
    match (op, quorum_policy) {
        (ChallengeOp::Remove { .. }, _) => Ok(0),
        (ChallengeOp::UpsertHttp01 { .. }, ChallengeQuorumPolicy::AllConnectedOrHttp01Fallback) => {
            Ok(target_count)
        }
        (
            ChallengeOp::UpsertTlsAlpn01 { .. },
            ChallengeQuorumPolicy::AllConnectedOrHttp01Fallback,
        )
        | (_, ChallengeQuorumPolicy::RequireAllConnected) => {
            if target_count == 0 {
                return Err(HubError::NoConnectedNodes {
                    challenge_id: challenge_id.to_owned(),
                });
            }
            Ok(target_count)
        }
        (_, ChallengeQuorumPolicy::AtLeast(n)) => {
            if target_count < n {
                return Err(HubError::NoConnectedNodes {
                    challenge_id: challenge_id.to_owned(),
                });
            }
            Ok(n)
        }
    }
}

fn compute_required_dns_acks(
    challenge_id: &str,
    op: &Dns01ChallengeOp,
    quorum_policy: ChallengeQuorumPolicy,
    target_count: usize,
) -> Result<usize, HubError> {
    match (op, quorum_policy) {
        (Dns01ChallengeOp::Remove { .. }, _) => Ok(0),
        (
            Dns01ChallengeOp::Upsert(_),
            ChallengeQuorumPolicy::AllConnectedOrHttp01Fallback
            | ChallengeQuorumPolicy::RequireAllConnected,
        ) => {
            if target_count == 0 {
                return Err(HubError::NoConnectedNodes {
                    challenge_id: challenge_id.to_owned(),
                });
            }
            Ok(target_count)
        }
        (Dns01ChallengeOp::Upsert(_), ChallengeQuorumPolicy::AtLeast(n)) => {
            if target_count < n {
                return Err(HubError::NoConnectedNodes {
                    challenge_id: challenge_id.to_owned(),
                });
            }
            Ok(n)
        }
    }
}

async fn recv_opt(
    rx: &mut Option<broadcast::Receiver<Revision>>,
) -> Option<Result<Revision, broadcast::error::RecvError>> {
    match rx {
        Some(receiver) => Some(receiver.recv().await),
        None => std::future::pending().await,
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;
    use std::time::Duration;

    use nozdormu_ctrl_pki::{ClusterCa, ClusterCaConfig};
    use nozdormu_ctrl_store::{CtrlStore, EnvelopeCipher, RedbCtrlStore};
    use nozdormu_proto::{
        CachePolicyConfig, ChallengeOp, CompressionConfig, CtrlToEdgeFrame, IpAclConfig, NodeId,
        Revision, SiteConfig, SiteId, SiteWafBinding, TenantId, UpstreamPoolId,
    };
    use tempfile::TempDir;
    use tokio::sync::mpsc;

    use crate::config::WatchHubConfig;
    use crate::hub::WatchHub;

    async fn test_hub() -> (TempDir, Arc<dyn CtrlStore>, WatchHub) {
        let dir = TempDir::new().unwrap();
        let store: Arc<dyn CtrlStore> = Arc::new(
            RedbCtrlStore::open(dir.path().join("unit.redb"))
                .await
                .unwrap(),
        );
        let cipher = Arc::new(EnvelopeCipher::new(1, [0x33u8; 32]).unwrap());
        let ca = Arc::new(
            ClusterCa::load_or_init(
                Arc::clone(&store),
                Arc::clone(&cipher),
                ClusterCaConfig::default(),
            )
            .await
            .unwrap(),
        );
        let hub = WatchHub::new(Arc::clone(&store), cipher, ca, WatchHubConfig::default());
        (dir, store, hub)
    }

    fn site(id: &str) -> SiteConfig {
        SiteConfig {
            automatic_https: std::collections::BTreeMap::new(),
            id: SiteId::new(id),
            tenant_id: TenantId::new("t1"),
            hosts: vec![format!("{id}.example.com")],
            upstream_pool: UpstreamPoolId::new("pool-1"),
            origin_shield: None,
            cache_policy: CachePolicyConfig::default(),
            rules: Vec::new(),
            acl: IpAclConfig::default(),
            rate_limit: None,
            url_auth: None,
            compression: CompressionConfig::default(),
            waf: SiteWafBinding::default(),
            h3_alt_svc: false,
        }
    }

    #[tokio::test(start_paused = true)]
    async fn http01_challenges_prune_expired_entries_on_upsert_and_sweep() {
        let (_dir, _store, hub) = test_hub().await;

        hub.broadcast_challenge(
            "ch-1".to_owned(),
            ChallengeOp::UpsertHttp01 {
                subject: "a.example.com".to_owned(),
                token: "tok-expired-1".to_owned(),
                key_authorization: "tok-expired-1.key".to_owned(),
                ttl_secs: 2,
            },
        )
        .await
        .unwrap();
        assert_eq!(hub.active_http01_challenge_count().await, 1);

        // Advance past tok-expired-1 TTL without calling lookup_http01_challenge.
        tokio::time::advance(Duration::from_secs(3)).await;

        // Inserting tok-fresh must proactively prune tok-expired-1.
        hub.broadcast_challenge(
            "ch-2".to_owned(),
            ChallengeOp::UpsertHttp01 {
                subject: "b.example.com".to_owned(),
                token: "tok-fresh".to_owned(),
                key_authorization: "tok-fresh.key".to_owned(),
                ttl_secs: 10,
            },
        )
        .await
        .unwrap();
        assert_eq!(hub.active_http01_challenge_count().await, 1);
        assert_eq!(
            hub.lookup_http01_challenge("tok-fresh").await.as_deref(),
            Some("tok-fresh.key")
        );

        // Advance past tok-fresh TTL and run explicit sweep.
        tokio::time::advance(Duration::from_secs(11)).await;
        assert_eq!(hub.prune_expired_http01_challenges().await, 1);
        assert_eq!(hub.active_http01_challenge_count().await, 0);
    }

    #[tokio::test]
    async fn concurrent_register_session_and_notify_revision_preserves_snapshot_before_deltas() {
        let (_dir, store, hub) = test_hub().await;
        let watcher = hub.spawn_revision_watcher().unwrap();

        for round in 0..16u64 {
            let site_id = format!("site-{round}");
            let _ = store.upsert_site(site(&site_id)).await.unwrap();
            hub.notify_revision();

            let node_id = NodeId::new(format!("edge-{round:02}"));
            let (tx, mut rx) = mpsc::channel(64);
            let session_id = hub.allocate_session_id();

            let hub_reg = hub.clone();
            let hub_push = hub.clone();
            let store_mut = Arc::clone(&store);
            let next_site = format!("site-concurrent-{round}");

            let reg_fut =
                hub_reg.register_session(node_id.clone(), session_id, tx, Revision::ZERO, vec![]);
            let mut_fut = async move {
                let _ = store_mut.upsert_site(site(&next_site)).await.unwrap();
                hub_push.notify_revision();
                let _ = hub_push.push_pending_revisions().await;
            };

            let (reg_res, ()) = tokio::join!(reg_fut, mut_fut);
            reg_res.unwrap();

            let first = tokio::time::timeout(Duration::from_secs(1), rx.recv())
                .await
                .unwrap()
                .unwrap();
            let mut current_rev = match first {
                CtrlToEdgeFrame::FullSnapshot(snap) => snap.revision,
                other => panic!("round {round}: expected FullSnapshot first, got {other:?}"),
            };

            // Any subsequent DeltaBatch must be strictly after `current_rev` and contiguous.
            while let Ok(Some(frame)) =
                tokio::time::timeout(Duration::from_millis(40), rx.recv()).await
            {
                if let CtrlToEdgeFrame::DeltaBatch {
                    from_rev,
                    to_rev,
                    events,
                } = frame
                {
                    assert_eq!(
                        from_rev, current_rev,
                        "round {round}: non-contiguous delta {from_rev} != {current_rev}"
                    );
                    assert!(to_rev > current_rev);
                    assert_eq!(events.last().unwrap().revision, to_rev);
                    current_rev = to_rev;
                }
            }
        }

        watcher.shutdown().await;
    }

    #[tokio::test]
    async fn d3_watchhub_emits_v1_before_migration_commit_and_v2_after() {
        let (_dir, store, hub) = test_hub().await;

        let (edge_tx, mut edge_rx) = mpsc::channel(16);
        let sid1 = hub.allocate_session_id();
        hub.register_session(
            NodeId::new("edge-pre"),
            sid1,
            edge_tx,
            Revision::ZERO,
            vec![],
        )
        .await
        .unwrap();
        assert!(matches!(
            edge_rx.recv().await.unwrap(),
            CtrlToEdgeFrame::FullSnapshot(_)
        ));

        let (dns_tx, mut dns_rx) = mpsc::channel(16);
        let dsid1 = hub.allocate_session_id();
        hub.register_dns_session(
            NodeId::new("dns-pre"),
            dsid1,
            dns_tx,
            Revision::ZERO,
            vec![],
        )
        .await
        .unwrap();
        assert!(matches!(
            dns_rx.recv().await.unwrap(),
            nozdormu_proto::CtrlToDnsFrame::FullSnapshot(_)
        ));

        store.set_migration_committed(true).await.unwrap();
        hub.broadcast_cache_epoch_update().await.unwrap();
        assert!(matches!(
            edge_rx.recv().await.unwrap(),
            CtrlToEdgeFrame::CacheEpochUpdate {
                migration_committed: true,
                ..
            }
        ));

        let (edge_writer, mut edge_reader) = mpsc::channel(16);
        let sid2 = hub.allocate_session_id();
        hub.register_session(
            NodeId::new("edge-post"),
            sid2,
            edge_writer,
            Revision::ZERO,
            vec![],
        )
        .await
        .unwrap();
        assert!(matches!(
            edge_reader.recv().await.unwrap(),
            CtrlToEdgeFrame::FullSnapshotV2(_)
        ));

        let (dns_writer, mut dns_reader) = mpsc::channel(16);
        let dsid2 = hub.allocate_session_id();
        hub.register_dns_session(
            NodeId::new("dns-post"),
            dsid2,
            dns_writer,
            Revision::ZERO,
            vec![],
        )
        .await
        .unwrap();
        assert!(matches!(
            dns_reader.recv().await.unwrap(),
            nozdormu_proto::CtrlToDnsFrame::FullSnapshotV2(_)
        ));
    }
}
