//! Outbound mTLS HTTP/2 `WatchHub` client, node identity enrollment/rotation, ACME challenge
//! orchestration, and telemetry streaming.

use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::{Duration, Instant};

use bytes::Bytes;
use nozdormu_edge_cache::CacheEngine;
use nozdormu_edge_proxy::ProxyPipeline;
use nozdormu_edge_tls::TlsIngressState;
use nozdormu_edge_upstream::UpstreamPoolManager;
use nozdormu_edge_waf::WafProfilePool;
use nozdormu_node::send_frame;
use nozdormu_proto::{
    CAP_GATEWAY_V3, CAP_MESH_ROUTE_V1, CtrlToEdgeFrame, EdgeToCtrlFrame, Revision, SiteId,
};
use tokio::sync::{mpsc, watch};
use tokio::task::JoinHandle;
use tracing::{debug, info, warn};

use crate::admin::AgentStatus;
use crate::applier::ClusterStateApplier;
use crate::config::AgentConfig;
use crate::error::AgentError;
use crate::metrics::MetricsRegistry;
use crate::snapshot::SnapshotCipher;

/// Lifecycle handle for the running [`EdgeAgent`] `WatchHub` client.
#[derive(Debug)]
pub struct EdgeAgentHandle {
    status: Arc<AgentStatus>,
    applier: Arc<ClusterStateApplier>,
    shutdown_tx: watch::Sender<bool>,
    task: JoinHandle<()>,
}

impl EdgeAgentHandle {
    /// Returns the latest applied configuration revision (`0` if none yet).
    #[must_use]
    pub fn applied_rev(&self) -> Revision {
        Revision::new(self.status.applied_rev.load(Ordering::Relaxed))
    }

    /// Returns `true` when the outbound mTLS `WatchHub` stream is currently connected.
    #[must_use]
    pub fn is_connected(&self) -> bool {
        self.status.connected.load(Ordering::Relaxed)
    }

    /// Returns the shared [`AgentStatus`] backing `/healthz`.
    #[must_use]
    pub fn status(&self) -> &Arc<AgentStatus> {
        &self.status
    }

    /// Returns the underlying [`ClusterStateApplier`].
    #[must_use]
    pub fn applier(&self) -> &Arc<ClusterStateApplier> {
        &self.applier
    }

    /// Signals the `EdgeAgent` stream loop to stop and awaits task exit.
    pub async fn shutdown(self) {
        let _ = self.shutdown_tx.send(true);
        if let Err(err) = self.task.await {
            tracing::warn!(error = %err, "edge agent task terminated abnormally");
        }
    }
}

/// Cluster control-plane synchronization agent for `nozdormu-edge`.
#[derive(Debug)]
pub struct EdgeAgent;

impl EdgeAgent {
    /// Restores any local encrypted `snapshot.enc` for immediate offline autonomy, ensures mTLS
    /// node identity (enrolling via `POST /hub/v1/enroll` when missing), and spawns the
    /// outbound mTLS HTTP/2 `WatchHub` client loop.
    ///
    /// # Errors
    ///
    /// Returns [`AgentError`] if `snapshot.key`/`snapshot.enc` recovery fails, `watch_url` is
    /// invalid, or cold enrollment fails without an existing local snapshot.
    #[allow(clippy::too_many_arguments)]
    pub async fn start(
        config: AgentConfig,
        tls_state: Arc<TlsIngressState>,
        upstreams: Arc<UpstreamPoolManager>,
        pipeline: Arc<ProxyPipeline>,
        waf_pool: Arc<WafProfilePool>,
        cache: Arc<CacheEngine>,
        metrics: Arc<MetricsRegistry>,
        waf_audit_rx: mpsc::Receiver<(SiteId, Vec<u8>)>,
    ) -> Result<EdgeAgentHandle, AgentError> {
        let snapshot_cipher = Arc::new(SnapshotCipher::load_or_generate_for_snapshot(
            &config.resolved_snapshot_key_path(),
            &config.snapshot_enc_path(),
        )?);
        let applier = Arc::new(ClusterStateApplier::new(
            Arc::clone(&tls_state),
            upstreams,
            Arc::clone(&pipeline),
            waf_pool,
            cache,
            config.fallback_cert.clone(),
            snapshot_cipher,
            config.snapshot_enc_path(),
        ));

        let recovered_rev = applier.restore_from_disk().await?;
        let status = Arc::new(AgentStatus::default());
        metrics.attach_obs(Arc::clone(&status.obs));
        status
            .cache_epoch
            .store(applier.cache_epoch(), Ordering::Relaxed);
        status
            .earliest_valid_cache_epoch
            .store(applier.earliest_valid_cache_epoch(), Ordering::Relaxed);
        *status.witness.lock() = applier.witness();
        if let Some(rev) = recovered_rev {
            status.applied_rev.store(rev.as_u64(), Ordering::Relaxed);
            info!(
                rev = rev.as_u64(),
                "restored offline encrypted snapshot.enc"
            );
        }

        if let Err(error) = config.node_client().ensure().await {
            if recovered_rev.is_none() {
                return Err(error.into());
            }
            warn!(%error,"node identity unavailable, serving encrypted snapshot while retrying enrollment");
        }
        let (shutdown_tx, shutdown_rx) = watch::channel(false);
        let status_clone = Arc::clone(&status);
        let applier_clone = Arc::clone(&applier);
        let observer = Arc::clone(&applier);
        let session = run_agent_loop(
            config,
            applier,
            tls_state,
            pipeline,
            metrics,
            status_clone,
            waf_audit_rx,
            shutdown_rx,
        );
        let task = tokio::spawn(async move {
            tokio::select! {
                () = session => {},
                () = observer.observe_certificates() => {},
            }
        });
        Ok(EdgeAgentHandle {
            status,
            applier: applier_clone,
            shutdown_tx,
            task,
        })
    }
}

#[allow(clippy::too_many_arguments, clippy::too_many_lines)]
async fn run_agent_loop(
    config: AgentConfig,

    applier: Arc<ClusterStateApplier>,
    tls_state: Arc<TlsIngressState>,
    pipeline: Arc<ProxyPipeline>,
    metrics: Arc<MetricsRegistry>,
    status: Arc<AgentStatus>,
    mut waf_audit_rx: mpsc::Receiver<(SiteId, Vec<u8>)>,
    mut shutdown_rx: watch::Receiver<bool>,
) {
    let started_at = Instant::now();
    let mut backoff = config.reconnect_base_delay.max(Duration::from_millis(50));
    let max_backoff = config.reconnect_max_delay.max(backoff);

    loop {
        if *shutdown_rx.borrow() {
            break;
        }

        let conn_outcome = run_single_session(
            &config,
            &applier,
            &tls_state,
            &pipeline,
            &metrics,
            &status,
            &mut waf_audit_rx,
            &mut shutdown_rx,
            started_at,
        )
        .await;

        status.connected.store(false, Ordering::Relaxed);

        match conn_outcome {
            SessionExit::Shutdown => break,
            SessionExit::Disconnected(reason) => {
                warn!(node_id = %config.node_id, error = %reason, "WatchHub stream disconnected; backing off");
                if sleep_or_shutdown(backoff, &mut shutdown_rx).await {
                    break;
                }
                backoff = (backoff * 2).min(max_backoff);
            }
        }
    }
}

enum SessionExit {
    Shutdown,

    Disconnected(String),
}

#[allow(clippy::too_many_arguments, clippy::too_many_lines)]
async fn run_single_session(
    config: &AgentConfig,

    applier: &Arc<ClusterStateApplier>,
    tls_state: &Arc<TlsIngressState>,
    pipeline: &Arc<ProxyPipeline>,
    metrics: &Arc<MetricsRegistry>,
    status: &Arc<AgentStatus>,
    waf_audit_rx: &mut mpsc::Receiver<(SiteId, Vec<u8>)>,
    shutdown_rx: &mut watch::Receiver<bool>,
    started_at: Instant,
) -> SessionExit {
    let client = config.node_client();
    let last_seen_rev = applier.current_revision().await;
    let mut capabilities = config.capabilities.clone();
    if config.gateway_event_tx.is_some() && !capabilities.iter().any(|c| c == CAP_GATEWAY_V3) {
        capabilities.push(CAP_GATEWAY_V3.to_owned());
    }
    if config.mesh_bridge.is_some() && !capabilities.iter().any(|c| c == CAP_MESH_ROUTE_V1) {
        capabilities.push(CAP_MESH_ROUTE_V1.to_owned());
    }
    let mut stream = match client
        .watch::<CtrlToEdgeFrame>(last_seen_rev, &capabilities)
        .await
    {
        Ok(stream) => stream,
        Err(error) => return SessionExit::Disconnected(error.to_string()),
    };
    status.connected.store(true, Ordering::Relaxed);
    let hb_interval = config.heartbeat_interval.max(Duration::from_millis(100));
    let mut hb_tick = tokio::time::interval(hb_interval);
    hb_tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);

    let metrics_interval = config.metrics_interval.max(Duration::from_millis(100));
    let metrics_window_secs = metrics_interval.as_secs().max(1);
    let mut metrics_tick = tokio::time::interval(metrics_interval);
    metrics_tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);

    let waf_interval = config
        .waf_audit_flush_interval
        .max(Duration::from_millis(50));
    let mut waf_tick = tokio::time::interval(waf_interval);
    waf_tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);

    let mut sent = std::collections::HashMap::new();
    let mut receipts = applier.receipts();
    receipts.mark_changed();
    loop {
        tokio::select! {
            biased;
            changed = shutdown_rx.changed() => {
                if changed.is_err() || *shutdown_rx.borrow() {
                    break SessionExit::Shutdown;
                }
            }
            () = tokio::time::sleep_until(stream.renew_at()) => {
                let revision = applier.current_revision().await;
                match stream.rotate(&client, revision, &capabilities).await {
                    Ok(()) => {
                        sent.clear();
                        receipts.mark_changed();
                        info!(node_id = %config.node_id, "rotated WatchHub client certificate");
                    }
                    Err(error) => warn!(%error, "node certificate rotation deferred"),
                }
            }
            frame = stream.receive() => {
                let frame = match frame {
                    Ok(frame) => frame,
                    Err(error) => break SessionExit::Disconnected(error.to_string()),
                };
                match handle_ctrl_frame(
                    config.node_id.as_str(),
                    frame,
                    applier,
                    tls_state,
                    status,
                    stream.sender(),
                    config.gateway_event_tx.as_ref(),
                    config.mesh_bridge.as_deref(),
                ).await {
                    Ok(()) => {}
                    Err(FrameControl::Rotate) => stream.request_rotation(),
                    Err(FrameControl::Disconnect(message)) => break SessionExit::Disconnected(message),
                }
            }
            Ok(()) = receipts.changed() => {
                let published = Arc::clone(&receipts.borrow_and_update());
                let mut next = std::collections::HashMap::with_capacity(published.len());
                for receipt in published.iter() {
                    next.insert(receipt.id.clone(), Arc::clone(receipt));
                    if sent.get(&receipt.id).is_some_and(|prior| Arc::ptr_eq(prior, receipt)) {
                        continue;
                    }
                    let frame = EdgeToCtrlFrame::CertificateReceiptV1((**receipt).clone());
                    if let Err(error) = send_frame(stream.sender(), &frame).await {
                        return SessionExit::Disconnected(format!("failed to send certificate receipt: {error}"));
                    }
                }
                sent = next;
            }
            maybe_waf = waf_audit_rx.recv() => {
                if let Some(first) = maybe_waf {
                    let mut batch = Vec::with_capacity(32);
                    batch.push(enrich_ocsf_site_id(&first.0, first.1));
                    while batch.len() < 64 {
                        match waf_audit_rx.try_recv() {
                            Ok((sid, json_bytes)) => batch.push(enrich_ocsf_site_id(&sid, json_bytes)),
                            Err(_) => break,
                        }
                    }
                    if let Err(err) = send_frame(
                        stream.sender(),
                        &EdgeToCtrlFrame::WafAuditBatch {
                            node_id: config.node_id.clone(),
                            ocsf_events: batch,
                        },
                    ).await {
                        break SessionExit::Disconnected(format!("failed to send WafAuditBatch: {err}"));
                    }
                }
            }
            _ = hb_tick.tick() => {
                let applied_rev = Revision::new(status.applied_rev.load(Ordering::Relaxed));
                let active_conns = pipeline.active_connections();
                if let Err(err) = send_frame(
                    stream.sender(),
                    &EdgeToCtrlFrame::Heartbeat {
                        node_id: config.node_id.clone(),
                        applied_rev,
                        uptime_secs: started_at.elapsed().as_secs(),
                        active_conns,
                    },
                ).await {
                    break SessionExit::Disconnected(format!("failed to send Heartbeat: {err}"));
                }
            }
            _ = metrics_tick.tick() => {
                if let Some(bridge) = config.mesh_bridge.as_ref()
                    && let Some(report) = bridge.build_telemetry()
                    && let Err(err) = send_frame(
                        stream.sender(),
                        &EdgeToCtrlFrame::MeshTelemetryReportV1(report),
                    ).await
                {
                    break SessionExit::Disconnected(format!("failed to send MeshTelemetryReportV1: {err}"));
                }
                let sites = metrics.snapshot_site_summaries();
                if !sites.is_empty()
                    && let Err(err) = send_frame(
                        stream.sender(),
                        &EdgeToCtrlFrame::MetricsAggregate {
                            node_id: config.node_id.clone(),
                            window_secs: metrics_window_secs,
                            sites,
                        },
                    ).await
                {
                    break SessionExit::Disconnected(format!("failed to send MetricsAggregate: {err}"));
                }
            }
            _ = waf_tick.tick() => {
                let mut batch = Vec::new();
                while batch.len() < 64 {
                    match waf_audit_rx.try_recv() {
                        Ok((sid, json_bytes)) => batch.push(enrich_ocsf_site_id(&sid, json_bytes)),
                        Err(_) => break,
                    }
                }
                if !batch.is_empty()
                    && let Err(err) = send_frame(
                        stream.sender(),
                        &EdgeToCtrlFrame::WafAuditBatch {
                            node_id: config.node_id.clone(),
                            ocsf_events: batch,
                        },
                    ).await
                {
                    break SessionExit::Disconnected(format!("failed to send WafAuditBatch: {err}"));
                }
            }
        }
    }
}

enum FrameControl {
    Rotate,
    Disconnect(String),
}

#[allow(clippy::too_many_lines, clippy::too_many_arguments)]
async fn handle_ctrl_frame(
    node_id: &str,
    frame: CtrlToEdgeFrame,
    applier: &Arc<ClusterStateApplier>,
    tls_state: &Arc<TlsIngressState>,

    status: &Arc<AgentStatus>,
    raw_tx: &mpsc::Sender<Bytes>,
    gateway_event_tx: Option<&mpsc::Sender<nozdormu_gateway_ir::ProviderEvent>>,
    mesh_bridge: Option<&dyn crate::config::EdgeMeshAgentBridge>,
) -> Result<(), FrameControl> {
    match frame {
        CtrlToEdgeFrame::FullSnapshot(snapshot) => {
            match applier.apply_full_snapshot(snapshot).await {
                Ok(rev) => {
                    sync_applier_status(applier, status, rev);
                    info!(rev = rev.as_u64(), "applied cluster FullSnapshot");
                    Ok(())
                }
                Err(err) if is_oversize_error(&err) => {
                    warn!(error = %err, "FullSnapshot exceeded limit; entering oversize_isolated");
                    applier.enter_oversize_isolation().await;
                    status.oversize_isolated.store(true, Ordering::Relaxed);
                    status.data_plane_ready.store(false, Ordering::Relaxed);
                    Ok(())
                }
                Err(err) => Err(FrameControl::Disconnect(format!(
                    "FullSnapshot apply error: {err}"
                ))),
            }
        }
        CtrlToEdgeFrame::FullSnapshotV2(v2) => {
            match applier.apply_full_snapshot_v2(v2, true).await {
                Ok(rev) => {
                    applier.set_compat_mode(false);
                    status.migration_committed.store(true, Ordering::Relaxed);
                    sync_applier_status(applier, status, rev);
                    applier
                        .confirm_published_before_ack()
                        .map_err(|e| FrameControl::Disconnect(e.to_string()))?;
                    send_cache_epoch_ack(node_id, applier.cache_epoch(), rev, raw_tx).await?;
                    info!(
                        rev = rev.as_u64(),
                        cache_epoch = applier.cache_epoch(),
                        "applied cluster FullSnapshotV2"
                    );
                    Ok(())
                }
                Err(err) if is_oversize_error(&err) => {
                    warn!(error = %err, "FullSnapshotV2 exceeded limit; entering oversize_isolated");
                    applier.enter_oversize_isolation().await;
                    status.oversize_isolated.store(true, Ordering::Relaxed);
                    status.data_plane_ready.store(false, Ordering::Relaxed);
                    Ok(())
                }
                Err(err) => Err(FrameControl::Disconnect(format!(
                    "FullSnapshotV2 apply error: {err}"
                ))),
            }
        }
        CtrlToEdgeFrame::DeltaBatch {
            from_rev,
            to_rev,
            events,
        } => match applier.apply_delta_batch(from_rev, to_rev, events).await {
            Ok(rev) => {
                sync_applier_status(applier, status, rev);
                debug!(
                    from = from_rev.as_u64(),
                    to = rev.as_u64(),
                    "applied cluster DeltaBatch"
                );
                Ok(())
            }
            Err(err) if is_oversize_error(&err) => {
                warn!(error = %err, "DeltaBatch exceeded limit; entering oversize_isolated");
                applier.enter_oversize_isolation().await;
                status.oversize_isolated.store(true, Ordering::Relaxed);
                status.data_plane_ready.store(false, Ordering::Relaxed);
                Ok(())
            }
            Err(err) => Err(FrameControl::Disconnect(format!(
                "DeltaBatch apply error: {err}"
            ))),
        },
        CtrlToEdgeFrame::DeltaBatchV2 {
            from_rev,
            to_rev,
            cache_epoch,
            earliest_valid_cache_epoch,
            events,
        } => {
            match applier
                .apply_delta_batch_v2(
                    from_rev,
                    to_rev,
                    cache_epoch,
                    earliest_valid_cache_epoch,
                    events,
                )
                .await
            {
                Ok(rev) => {
                    applier.set_compat_mode(false);
                    status.migration_committed.store(true, Ordering::Relaxed);
                    sync_applier_status(applier, status, rev);
                    applier
                        .confirm_published_before_ack()
                        .map_err(|e| FrameControl::Disconnect(e.to_string()))?;
                    send_cache_epoch_ack(node_id, applier.cache_epoch(), rev, raw_tx).await?;
                    debug!(
                        from = from_rev.as_u64(),
                        to = rev.as_u64(),
                        cache_epoch = applier.cache_epoch(),
                        "applied cluster DeltaBatchV2"
                    );
                    Ok(())
                }
                Err(err) if is_oversize_error(&err) => {
                    warn!(error = %err, "DeltaBatchV2 exceeded limit; entering oversize_isolated");
                    applier.enter_oversize_isolation().await;
                    status.oversize_isolated.store(true, Ordering::Relaxed);
                    status.data_plane_ready.store(false, Ordering::Relaxed);
                    Ok(())
                }
                Err(err) => Err(FrameControl::Disconnect(format!(
                    "DeltaBatchV2 apply error: {err}"
                ))),
            }
        }
        CtrlToEdgeFrame::CacheEpochUpdate {
            cache_epoch,
            earliest_valid_cache_epoch,
            migration_committed,
        } => {
            applier.set_compat_mode(!migration_committed);
            status
                .migration_committed
                .store(migration_committed, Ordering::Relaxed);
            applier
                .advance_cache_epoch(cache_epoch, earliest_valid_cache_epoch)
                .map_err(|e| FrameControl::Disconnect(format!("CacheEpochUpdate error: {e}")))?;
            let rev = applier.current_revision().await;
            status
                .cache_epoch
                .store(applier.cache_epoch(), Ordering::Relaxed);
            status
                .earliest_valid_cache_epoch
                .store(applier.earliest_valid_cache_epoch(), Ordering::Relaxed);
            *status.witness.lock() = applier.witness();
            status.obs.observe_all(&[
                ("applied_rev", rev.as_u64()),
                ("cache_epoch", applier.cache_epoch()),
                ("open_fds", nozdormu_proto::current_open_fds()),
            ]);
            applier
                .confirm_published_before_ack()
                .map_err(|e| FrameControl::Disconnect(e.to_string()))?;
            send_cache_epoch_ack(node_id, applier.cache_epoch(), rev, raw_tx).await?;
            Ok(())
        }
        CtrlToEdgeFrame::ChallengeCommand { challenge_id, op } => {
            let res = tls_state.apply_challenge(&challenge_id, &op).await;
            let (ok, error) = match res {
                Ok(()) => (true, None),
                Err(err) => (false, Some(err.to_string())),
            };
            send_frame(
                raw_tx,
                &EdgeToCtrlFrame::ChallengeAck {
                    challenge_id,
                    ok,
                    error,
                },
            )
            .await
            .map_err(|e| FrameControl::Disconnect(format!("ChallengeAck send error: {e}")))?;
            Ok(())
        }
        CtrlToEdgeFrame::RenewNodeCert => Err(FrameControl::Rotate),
        CtrlToEdgeFrame::Pong(_) => Ok(()),
        CtrlToEdgeFrame::GatewaySnapshotV3 {
            revision,
            payload_json,
            ..
        } => {
            if let Some(tx) = gateway_event_tx {
                let snap: nozdormu_gateway_ir::GatewaySnapshot =
                    serde_json::from_slice(&payload_json).map_err(|err| {
                        FrameControl::Disconnect(format!("invalid GatewaySnapshotV3 JSON: {err}"))
                    })?;
                if tx
                    .send(nozdormu_gateway_ir::ProviderEvent::FullSnapshot(Box::new(
                        snap,
                    )))
                    .await
                    .is_ok()
                {
                    status.applied_rev.store(revision, Ordering::Relaxed);
                    status.initial_sync_complete.store(true, Ordering::Release);
                    status.data_plane_ready.store(true, Ordering::Release);
                }
            }
            Ok(())
        }
        CtrlToEdgeFrame::EndpointDeltaV3 {
            revision,
            payload_json,
        } => {
            if let Some(tx) = gateway_event_tx {
                let delta: nozdormu_gateway_ir::EndpointDelta =
                    serde_json::from_slice(&payload_json).map_err(|err| {
                        FrameControl::Disconnect(format!("invalid EndpointDeltaV3 JSON: {err}"))
                    })?;
                if tx
                    .send(nozdormu_gateway_ir::ProviderEvent::EndpointDelta(delta))
                    .await
                    .is_ok()
                {
                    status.applied_rev.store(revision, Ordering::Relaxed);
                }
            }
            Ok(())
        }
        CtrlToEdgeFrame::MeshRosterV1(roster) => {
            if let Some(bridge) = mesh_bridge {
                bridge.apply_roster(roster);
            }
            Ok(())
        }
    }
}

fn sync_applier_status(applier: &ClusterStateApplier, status: &AgentStatus, rev: Revision) {
    status.applied_rev.store(rev.as_u64(), Ordering::Relaxed);
    status
        .cache_epoch
        .store(applier.cache_epoch(), Ordering::Relaxed);
    status
        .earliest_valid_cache_epoch
        .store(applier.earliest_valid_cache_epoch(), Ordering::Relaxed);
    status
        .oversize_isolated
        .store(applier.is_oversize_isolated(), Ordering::Relaxed);
    status
        .data_plane_ready
        .store(!applier.is_oversize_isolated(), Ordering::Relaxed);
    *status.witness.lock() = applier.witness();
    status.obs.observe_all(&[
        ("applied_rev", rev.as_u64()),
        ("cache_epoch", applier.cache_epoch()),
        ("open_fds", nozdormu_proto::current_open_fds()),
    ]);
}

fn is_oversize_error(err: &AgentError) -> bool {
    let msg = err.to_string();
    msg.contains("exceeds") || msg.contains("oversize") || msg.contains("frame payload limit")
}

async fn send_cache_epoch_ack(
    node_id: &str,
    cache_epoch: u64,
    applied_rev: Revision,
    raw_tx: &mpsc::Sender<Bytes>,
) -> Result<(), FrameControl> {
    send_frame(
        raw_tx,
        &EdgeToCtrlFrame::CacheEpochAck {
            node_id: nozdormu_proto::NodeId::new(node_id),
            cache_epoch,
            applied_rev,
        },
    )
    .await
    .map_err(|e| FrameControl::Disconnect(format!("CacheEpochAck send error: {e}")))
}

async fn sleep_or_shutdown(duration: Duration, shutdown_rx: &mut watch::Receiver<bool>) -> bool {
    tokio::select! {
        biased;
        changed = shutdown_rx.changed() => {
            changed.is_err() || *shutdown_rx.borrow()
        }
        () = tokio::time::sleep(duration) => false,
    }
}

fn enrich_ocsf_site_id(site_id: &SiteId, raw_json: Vec<u8>) -> Vec<u8> {
    if let Ok(mut value) = serde_json::from_slice::<serde_json::Value>(&raw_json)
        && let Some(obj) = value.as_object_mut()
    {
        obj.entry("site_id")
            .or_insert_with(|| serde_json::Value::String(site_id.as_str().to_owned()));
        if let Ok(encoded) = serde_json::to_vec(&value) {
            return encoded;
        }
    }
    raw_json
}
