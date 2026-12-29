use std::collections::{HashMap, HashSet};
use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::Duration;

use nozdormu_ctrl_store::{DnsDeltaResult, now_unix_ms};
use nozdormu_proto::{
    CtrlToDnsFrame, Dns01ChallengeOp, DnsToCtrlFrame, GslbEndpointHealth, GslbHealthSnapshot,
    GslbPoolId, NodeId, NodeStatusDto, Revision, check_delta_batch_wire_limit,
};
use tokio::net::TcpStream;
use tokio::sync::{broadcast, mpsc, oneshot, watch};
use tokio::time::Instant;
use tracing::{debug, warn};

use super::{
    DnsNodeSession, DnsSyncSink, GslbProbeState, PendingDnsAckWaiter, RevisionWatcherHandle,
    WatchHub, recv_opt,
};
use crate::config::ChallengeQuorumPolicy;
use crate::error::HubError;

impl WatchHub {
    /// Attaches an in-process [`DnsSyncSink`] (e.g., `embedded-dns` in M8), immediately syncing
    /// it with the current [`nozdormu_proto::DnsClusterSnapshot`] and [`GslbHealthSnapshot`].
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
    /// [`DnsSyncSink`]s using [`crate::WatchHubConfig::challenge_quorum`].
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

    pub(super) async fn has_dns_consumers(&self) -> bool {
        !self.dns_sessions.read().await.is_empty() || !self.dns_sinks.read().await.is_empty()
    }

    async fn snapshot_dns_session_senders(&self) -> Vec<(NodeId, mpsc::Sender<CtrlToDnsFrame>)> {
        let guard = self.dns_sessions.read().await;
        guard
            .iter()
            .map(|(id, sess)| (id.clone(), sess.tx.clone()))
            .collect()
    }

    pub(super) async fn snapshot_dns_sinks(&self) -> Vec<Arc<dyn DnsSyncSink>> {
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
                certificate_fingerprint: None,
                renewal_requested: false,
                certificate_revoked: false,
                role: nozdormu_proto::NodeRole::Dns,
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
