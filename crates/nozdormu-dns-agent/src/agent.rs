//! Outbound post-quantum `mTLS` `HTTP/2` `WatchHub` `/hub/v1/dns-stream` client, node enrollment,
//! certificate rotation, and offline `NOZDNSS1` cold-boot autonomy.

use std::convert::Infallible;
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::task::{Context, Poll};
use std::time::{Duration, Instant};

use bytes::{Bytes, BytesMut};
use http::header::{CONTENT_TYPE, HOST};
use http::{Method, Request, StatusCode};
use hyper::body::{Body, Frame, Incoming};
use hyper_util::rt::{TokioExecutor, TokioIo};
use nozdormu_dns_gslb::AuthoritativeEngine;
use nozdormu_proto::{
    CtrlToDnsFrame, DEFAULT_MAX_FRAME_BYTES, DnsToCtrlFrame, Revision, encode_frame,
    try_decode_frame,
};
use tokio::net::TcpStream;
use tokio::sync::{mpsc, watch};
use tokio::task::JoinHandle;
use tokio_rustls::TlsConnector;
use tracing::{debug, info, warn};

use crate::applier::DnsStateApplier;
use crate::config::DnsAgentConfig;
use crate::error::AgentError;
use crate::identity::{
    NodeIdentityStore, ParsedEndpoint, build_mtls_h2_client_config, ensure_node_identity,
    resolve_ctrl_ca_pem,
};
use crate::snapshot::DnsSnapshotCipher;

struct ChannelBody {
    rx: mpsc::Receiver<Bytes>,
}

impl Body for ChannelBody {
    type Data = Bytes;
    type Error = Infallible;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Self::Data>, Self::Error>>> {
        match self.rx.poll_recv(cx) {
            Poll::Ready(Some(bytes)) => Poll::Ready(Some(Ok(Frame::data(bytes)))),
            Poll::Ready(None) => Poll::Ready(None),
            Poll::Pending => Poll::Pending,
        }
    }
}

/// Shared cluster synchronization status for [`DnsAgent`].
#[derive(Debug, Default)]
pub struct DnsAgentStatus {
    /// Latest applied control-plane `DNS` configuration revision.
    pub applied_rev: AtomicU64,
    /// Whether the outbound `WatchHub` `mTLS` stream is currently connected.
    pub connected: AtomicBool,
    /// Whether the DNS data plane is ready to serve traffic (`false` during `oversize_isolated`).
    pub data_plane_ready: AtomicBool,
    /// Whether the agent entered `oversize_isolated` due to an oversize snapshot.
    pub oversize_isolated: AtomicBool,
    /// Active control-plane epoch.
    pub cache_epoch: AtomicU64,
    /// Whether `D3` `migration_committed` has been lifted.
    pub migration_committed: AtomicBool,
}

/// Lifecycle handle for the running [`DnsAgent`] `WatchHub` client.
#[derive(Debug)]
pub struct DnsAgentHandle {
    status: Arc<DnsAgentStatus>,
    shutdown_tx: watch::Sender<bool>,
    task: JoinHandle<()>,
}

impl DnsAgentHandle {
    /// Returns the latest applied `DNS` configuration revision (`0` if none yet).
    #[must_use]
    pub fn applied_rev(&self) -> Revision {
        Revision::new(self.status.applied_rev.load(Ordering::Relaxed))
    }

    /// Returns `true` when the outbound `mTLS` `WatchHub` stream is currently connected.
    #[must_use]
    pub fn is_connected(&self) -> bool {
        self.status.connected.load(Ordering::Relaxed)
    }

    /// Returns the shared [`DnsAgentStatus`].
    #[must_use]
    pub const fn status(&self) -> &Arc<DnsAgentStatus> {
        &self.status
    }

    /// Signals the `DnsAgent` stream loop to stop and awaits task exit.
    pub async fn shutdown(self) {
        let _ = self.shutdown_tx.send(true);
        if let Err(err) = self.task.await {
            tracing::warn!(error = %err, "DNS agent task terminated abnormally");
        }
    }
}

/// Cluster control-plane synchronization agent for `nozdormu-dns`.
#[derive(Debug)]
pub struct DnsAgent;

impl DnsAgent {
    /// Restores any local encrypted `dns_snapshot.enc` (`NOZDNSS1`) for immediate offline
    /// autonomy, ensures `mTLS` node identity (enrolling via `POST /hub/v1/enroll` when missing),
    /// and spawns the outbound `PQC` `mTLS` `HTTP/2` `/hub/v1/dns-stream` client loop.
    ///
    /// # Errors
    ///
    /// Returns [`AgentError`] if `dns_snapshot.key`/`dns_snapshot.enc` recovery fails (including
    /// tampering or truncation), `watch_url` is invalid, or cold enrollment fails without an
    /// existing local snapshot.
    pub async fn start(
        config: DnsAgentConfig,
        engine: Arc<AuthoritativeEngine>,
    ) -> Result<DnsAgentHandle, AgentError> {
        let watch_endpoint = ParsedEndpoint::parse(&config.watch_url, true)?;
        if !watch_endpoint.is_tls {
            return Err(AgentError::Config(
                "watch_url must use https:// for mTLS WatchHub stream".to_owned(),
            ));
        }

        let snapshot_cipher = Arc::new(DnsSnapshotCipher::load_or_generate(
            &config.resolved_snapshot_key_path(),
        )?);
        let applier = Arc::new(DnsStateApplier::new(
            Arc::clone(&engine),
            snapshot_cipher,
            config.snapshot_enc_path(),
        ));

        let recovered_rev = applier.restore_from_disk().await?;
        let status = Arc::new(DnsAgentStatus::default());
        status
            .data_plane_ready
            .store(applier.is_data_plane_ready(), Ordering::Relaxed);
        status
            .cache_epoch
            .store(applier.current_epoch(), Ordering::Relaxed);
        if let Some(rev) = recovered_rev {
            status.applied_rev.store(rev.as_u64(), Ordering::Relaxed);
            info!(
                rev = rev.as_u64(),
                "restored offline encrypted NOZDNSS1/NOZDNSS2 dns_snapshot.enc"
            );
        }

        let identity_store = NodeIdentityStore::new(config.state_dir.clone());
        if !identity_store.exists() {
            match ensure_node_identity(&config).await {
                Ok(_) => {
                    info!(node_id = %config.node_id, "enrolled DNS node identity via POST /hub/v1/enroll");
                }
                Err(err) if recovered_rev.is_some() => {
                    warn!(
                        error = %err,
                        "enrollment failed on startup, continuing autonomously from dns_snapshot.enc"
                    );
                }
                Err(err) => return Err(err),
            }
        }

        let (shutdown_tx, shutdown_rx) = watch::channel(false);
        let status_clone = Arc::clone(&status);
        let task = tokio::spawn(run_agent_loop(
            config,
            watch_endpoint,
            identity_store,
            applier,
            engine,
            status_clone,
            shutdown_rx,
        ));

        Ok(DnsAgentHandle {
            status,
            shutdown_tx,
            task,
        })
    }
}

async fn run_agent_loop(
    config: DnsAgentConfig,
    watch_endpoint: ParsedEndpoint,
    identity_store: NodeIdentityStore,
    applier: Arc<DnsStateApplier>,
    engine: Arc<AuthoritativeEngine>,
    status: Arc<DnsAgentStatus>,
    mut shutdown_rx: watch::Receiver<bool>,
) {
    let started_at = Instant::now();
    let mut backoff = config.reconnect_base_delay.max(Duration::from_millis(50));
    let max_backoff = config.reconnect_max_delay.max(backoff);
    let mut force_full_resync = false;

    loop {
        if *shutdown_rx.borrow() {
            break;
        }

        if !identity_store.exists()
            && let Err(err) = ensure_node_identity(&config).await
        {
            warn!(error = %err, "deferred DNS node enrollment failed; retrying");
            if sleep_or_shutdown(backoff, &mut shutdown_rx).await {
                break;
            }
            backoff = (backoff * 2).min(max_backoff);
            continue;
        }

        let conn_outcome = run_single_session(
            &config,
            &watch_endpoint,
            &identity_store,
            &applier,
            &engine,
            &status,
            force_full_resync,
            &mut shutdown_rx,
            started_at,
        )
        .await;

        status.connected.store(false, Ordering::Relaxed);
        force_full_resync = false;

        match conn_outcome {
            SessionExit::Shutdown => break,
            SessionExit::RotatedCredentials => {
                info!(node_id = %config.node_id, "reconnecting immediately with rotated mTLS credentials");
                backoff = config.reconnect_base_delay.max(Duration::from_millis(50));
            }
            SessionExit::ResyncFullSnapshot(reason) => {
                warn!(node_id = %config.node_id, error = %reason, "triggering immediate full snapshot resync");
                force_full_resync = true;
                backoff = config.reconnect_base_delay.max(Duration::from_millis(50));
            }
            SessionExit::Disconnected(reason) => {
                warn!(node_id = %config.node_id, error = %reason, "DNS WatchHub stream disconnected; backing off");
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
    RotatedCredentials,
    ResyncFullSnapshot(String),
    Disconnected(String),
}

#[allow(clippy::too_many_arguments, clippy::too_many_lines)]
async fn run_single_session(
    config: &DnsAgentConfig,
    watch_endpoint: &ParsedEndpoint,
    identity_store: &NodeIdentityStore,
    applier: &Arc<DnsStateApplier>,
    engine: &Arc<AuthoritativeEngine>,
    status: &Arc<DnsAgentStatus>,
    force_full_resync: bool,
    shutdown_rx: &mut watch::Receiver<bool>,
    started_at: Instant,
) -> SessionExit {
    let identity = match identity_store.load() {
        Ok(Some(id)) => id,
        Ok(None) => return SessionExit::Disconnected("node identity files missing".to_owned()),
        Err(err) => return SessionExit::Disconnected(format!("failed to load identity: {err}")),
    };

    let extra_ca = resolve_ctrl_ca_pem(config).ok().flatten();
    let tls_cfg = match build_mtls_h2_client_config(
        &identity.cluster_ca_pem,
        extra_ca.as_deref(),
        &identity.node_cert_pem,
        &identity.node_key_pem,
    ) {
        Ok(cfg) => cfg,
        Err(err) => return SessionExit::Disconnected(format!("mTLS client config error: {err}")),
    };

    let tcp = match TcpStream::connect(watch_endpoint.socket_target()).await {
        Ok(s) => s,
        Err(err) => return SessionExit::Disconnected(format!("TCP connect error: {err}")),
    };
    let _ = tcp.set_nodelay(true);

    let server_name = match watch_endpoint.server_name() {
        Ok(sn) => sn,
        Err(err) => return SessionExit::Disconnected(format!("invalid server name: {err}")),
    };

    let connector = TlsConnector::from(tls_cfg);
    let tls_stream = match connector.connect(server_name, tcp).await {
        Ok(s) => s,
        Err(err) => return SessionExit::Disconnected(format!("mTLS handshake error: {err}")),
    };

    let (mut sender, h2_conn) =
        match hyper::client::conn::http2::handshake(TokioExecutor::new(), TokioIo::new(tls_stream))
            .await
        {
            Ok(pair) => pair,
            Err(err) => return SessionExit::Disconnected(format!("HTTP/2 handshake error: {err}")),
        };
    let h2_task = tokio::spawn(async move {
        if let Err(err) = h2_conn.await {
            debug!(error = %err, "DNS WatchHub H2 connection ended");
        }
    });

    let (raw_tx, raw_rx) = mpsc::channel::<Bytes>(128);
    let req = match Request::builder()
        .method(Method::POST)
        .uri("/hub/v1/dns-stream")
        .header(HOST, &watch_endpoint.host_header)
        .header(CONTENT_TYPE, nozdormu_proto::framing::WATCH_CONTENT_TYPE)
        .body(ChannelBody { rx: raw_rx })
    {
        Ok(r) => r,
        Err(err) => {
            h2_task.abort();
            return SessionExit::Disconnected(format!("failed to build stream request: {err}"));
        }
    };

    let resp = match sender.send_request(req).await {
        Ok(r) => r,
        Err(err) => {
            h2_task.abort();
            return SessionExit::Disconnected(format!("stream request error: {err}"));
        }
    };
    if resp.status() == StatusCode::OK
        && resp
            .headers()
            .get(CONTENT_TYPE)
            .is_none_or(|v| v != nozdormu_proto::framing::WATCH_CONTENT_TYPE)
    {
        h2_task.abort();
        return SessionExit::Disconnected("incompatible WatchHub stream schema".to_owned());
    }
    if resp.status() != StatusCode::OK {
        h2_task.abort();
        return SessionExit::Disconnected(format!(
            "WatchHub returned unexpected HTTP {}",
            resp.status()
        ));
    }

    let last_seen_rev = if force_full_resync {
        Revision::ZERO
    } else {
        applier.current_revision().await
    };
    if let Err(err) = send_dns_frame(
        &raw_tx,
        &DnsToCtrlFrame::Hello {
            node_id: config.node_id.clone(),
            last_seen_rev,
            capabilities: config.capabilities.clone(),
        },
    )
    .await
    {
        h2_task.abort();
        return SessionExit::Disconnected(format!("failed to send Hello: {err}"));
    }

    status.connected.store(true, Ordering::Relaxed);
    let mut in_body: Incoming = resp.into_body();
    let mut decode_buf = BytesMut::with_capacity(8192);

    let hb_interval = config.heartbeat_interval.max(Duration::from_millis(100));
    let mut hb_tick = tokio::time::interval(hb_interval);
    hb_tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);

    let exit = loop {
        tokio::select! {
            biased;
            changed = shutdown_rx.changed() => {
                if changed.is_err() || *shutdown_rx.borrow() {
                    break SessionExit::Shutdown;
                }
            }
            maybe_frame = http_body_util::BodyExt::frame(&mut in_body) => {
                match maybe_frame {
                    Some(Ok(frame)) => {
                        if let Ok(data) = frame.into_data() {
                            if decode_buf.len().saturating_add(data.len()) > DEFAULT_MAX_FRAME_BYTES * 2 {
                                break SessionExit::Disconnected("inbound frame buffer overflow".to_owned());
                            }
                            decode_buf.extend_from_slice(&data);
                            loop {
                                match try_decode_frame::<CtrlToDnsFrame>(&mut decode_buf, DEFAULT_MAX_FRAME_BYTES) {
                                    Ok(Some(ctrl_frame)) => {
                                        if let Err(control) = handle_ctrl_frame(
                                            ctrl_frame,
                                            &config.node_id,
                                            applier,
                                            identity_store,
                                            status,
                                            &raw_tx,
                                        ).await {
                                            h2_task.abort();
                                            return match control {
                                                FrameControl::Rotate => SessionExit::RotatedCredentials,
                                                FrameControl::ResyncFull(msg) => SessionExit::ResyncFullSnapshot(msg),
                                                FrameControl::Disconnect(msg) => SessionExit::Disconnected(msg),
                                            };
                                        }
                                    }
                                    Ok(None) => break,
                                    Err(err) => {
                                        h2_task.abort();
                                        return SessionExit::Disconnected(format!("frame decode error: {err}"));
                                    }
                                }
                            }
                        }
                    }
                    Some(Err(err)) => {
                        break SessionExit::Disconnected(format!("stream read error: {err}"));
                    }
                    None => {
                        break SessionExit::Disconnected("WatchHub closed H2 stream".to_owned());
                    }
                }
            }
            _ = hb_tick.tick() => {
                let applied_rev = Revision::new(status.applied_rev.load(Ordering::Relaxed));
                let queries_total = engine.metrics().queries_total.load(Ordering::Relaxed);
                if let Err(err) = send_dns_frame(
                    &raw_tx,
                    &DnsToCtrlFrame::Heartbeat {
                        node_id: config.node_id.clone(),
                        applied_rev,
                        uptime_secs: started_at.elapsed().as_secs(),
                        queries_total,
                    },
                ).await {
                    break SessionExit::Disconnected(format!("failed to send Heartbeat: {err}"));
                }
            }
        }
    };

    drop(raw_tx);
    h2_task.abort();
    exit
}

enum FrameControl {
    Rotate,
    ResyncFull(String),
    Disconnect(String),
}

#[allow(clippy::too_many_lines)]
async fn handle_ctrl_frame(
    frame: CtrlToDnsFrame,
    node_id: &nozdormu_proto::NodeId,
    applier: &Arc<DnsStateApplier>,
    identity_store: &NodeIdentityStore,
    status: &Arc<DnsAgentStatus>,
    raw_tx: &mpsc::Sender<Bytes>,
) -> Result<(), FrameControl> {
    match frame {
        CtrlToDnsFrame::FullSnapshot(snapshot) => {
            match applier.apply_full_snapshot(snapshot).await {
                Ok(rev) => {
                    status.applied_rev.store(rev.as_u64(), Ordering::Relaxed);
                    status.oversize_isolated.store(false, Ordering::Relaxed);
                    status.data_plane_ready.store(true, Ordering::Relaxed);
                    info!(rev = rev.as_u64(), "applied DNS cluster FullSnapshot");
                    Ok(())
                }
                Err(err) if err.to_string().contains("MAX_AGENT_ENC_FILE_BYTES") => {
                    status.oversize_isolated.store(true, Ordering::Relaxed);
                    status.data_plane_ready.store(false, Ordering::Relaxed);
                    warn!(error = %err, "DNS agent entered oversize_isolated; keeping WatchHub sync alive");
                    Ok(())
                }
                Err(err) => Err(FrameControl::Disconnect(format!(
                    "FullSnapshot apply error: {err}"
                ))),
            }
        }
        CtrlToDnsFrame::FullSnapshotV2(v2) => {
            let epoch = v2.cache_epoch;
            status.migration_committed.store(true, Ordering::Relaxed);
            match applier.apply_full_snapshot_v2(v2).await {
                Ok(rev) => {
                    status.applied_rev.store(rev.as_u64(), Ordering::Relaxed);
                    status.cache_epoch.store(epoch, Ordering::Relaxed);
                    status.oversize_isolated.store(false, Ordering::Relaxed);
                    status.data_plane_ready.store(true, Ordering::Relaxed);
                    applier
                        .confirm_published_before_ack()
                        .map_err(|err| FrameControl::Disconnect(err.to_string()))?;
                    let _ = send_dns_frame(
                        raw_tx,
                        &DnsToCtrlFrame::CacheEpochAck {
                            node_id: node_id.clone(),
                            cache_epoch: epoch,
                            applied_rev: rev,
                        },
                    )
                    .await;
                    info!(
                        rev = rev.as_u64(),
                        epoch, "applied DNS cluster FullSnapshotV2"
                    );
                    Ok(())
                }
                Err(err) if err.to_string().contains("MAX_AGENT_ENC_FILE_BYTES") => {
                    status.oversize_isolated.store(true, Ordering::Relaxed);
                    status.data_plane_ready.store(false, Ordering::Relaxed);
                    warn!(error = %err, "DNS agent entered oversize_isolated on V2; keeping WatchHub sync alive");
                    Ok(())
                }
                Err(err) => Err(FrameControl::Disconnect(format!(
                    "FullSnapshotV2 apply error: {err}"
                ))),
            }
        }
        CtrlToDnsFrame::DeltaBatch {
            from_rev,
            to_rev,
            events,
        } => match applier.apply_delta_batch(from_rev, to_rev, events).await {
            Ok(rev) => {
                status.applied_rev.store(rev.as_u64(), Ordering::Relaxed);
                status.oversize_isolated.store(false, Ordering::Relaxed);
                status.data_plane_ready.store(true, Ordering::Relaxed);
                debug!(
                    from = from_rev.as_u64(),
                    to = rev.as_u64(),
                    "applied DNS cluster DeltaBatch"
                );
                Ok(())
            }
            Err(AgentError::DeltaContinuity(msg)) => Err(FrameControl::ResyncFull(msg)),
            Err(err) if err.to_string().contains("MAX_AGENT_ENC_FILE_BYTES") => {
                status.oversize_isolated.store(true, Ordering::Relaxed);
                status.data_plane_ready.store(false, Ordering::Relaxed);
                warn!(error = %err, "DNS agent entered oversize_isolated on DeltaBatch; keeping WatchHub sync alive");
                Ok(())
            }
            Err(err) => Err(FrameControl::Disconnect(format!(
                "DeltaBatch apply error: {err}"
            ))),
        },
        CtrlToDnsFrame::DeltaBatchV2 {
            from_rev,
            to_rev,
            events,
            cache_epoch,
        } => {
            status.migration_committed.store(true, Ordering::Relaxed);
            match applier
                .apply_delta_batch_v2(from_rev, to_rev, events, cache_epoch)
                .await
            {
                Ok(rev) => {
                    status.applied_rev.store(rev.as_u64(), Ordering::Relaxed);
                    status.cache_epoch.store(cache_epoch, Ordering::Relaxed);
                    status.oversize_isolated.store(false, Ordering::Relaxed);
                    status.data_plane_ready.store(true, Ordering::Relaxed);
                    applier
                        .confirm_published_before_ack()
                        .map_err(|err| FrameControl::Disconnect(err.to_string()))?;
                    let _ = send_dns_frame(
                        raw_tx,
                        &DnsToCtrlFrame::CacheEpochAck {
                            node_id: node_id.clone(),
                            cache_epoch,
                            applied_rev: rev,
                        },
                    )
                    .await;
                    Ok(())
                }
                Err(AgentError::DeltaContinuity(msg)) => Err(FrameControl::ResyncFull(msg)),
                Err(err) if err.to_string().contains("MAX_AGENT_ENC_FILE_BYTES") => {
                    status.oversize_isolated.store(true, Ordering::Relaxed);
                    status.data_plane_ready.store(false, Ordering::Relaxed);
                    warn!(error = %err, "DNS agent entered oversize_isolated on DeltaBatchV2; keeping WatchHub sync alive");
                    Ok(())
                }
                Err(err) => Err(FrameControl::Disconnect(format!(
                    "DeltaBatchV2 apply error: {err}"
                ))),
            }
        }
        CtrlToDnsFrame::CacheEpochUpdate {
            cache_epoch,
            migration_committed,
        } => {
            if migration_committed {
                status.migration_committed.store(true, Ordering::Relaxed);
                applier.set_compat_mode(false);
                status.cache_epoch.store(cache_epoch, Ordering::Relaxed);
                let applied_rev = Revision::new(status.applied_rev.load(Ordering::Relaxed));
                let _ = send_dns_frame(
                    raw_tx,
                    &DnsToCtrlFrame::CacheEpochAck {
                        node_id: node_id.clone(),
                        cache_epoch,
                        applied_rev,
                    },
                )
                .await;
            }
            Ok(())
        }
        CtrlToDnsFrame::HealthSnapshot(health) => {
            applier.apply_health_snapshot(health).await;
            Ok(())
        }
        CtrlToDnsFrame::MeshGslbHealthV1(snapshot) => {
            applier.apply_mesh_gslb_health(snapshot);
            Ok(())
        }
        CtrlToDnsFrame::Dns01ChallengeCommand { challenge_id, op } => {
            let res = applier.apply_dns01_challenge(&op);
            let (ok, error) = match res {
                Ok(()) => (true, None),
                Err(err) => (false, Some(err.to_string())),
            };
            send_dns_frame(
                raw_tx,
                &DnsToCtrlFrame::Dns01ChallengeAck {
                    challenge_id,
                    ok,
                    error,
                },
            )
            .await
            .map_err(|e| FrameControl::Disconnect(format!("Dns01ChallengeAck send error: {e}")))?;
            Ok(())
        }
        CtrlToDnsFrame::RenewNodeCert { chain_pem, key_pem } => {
            identity_store
                .save_rotated_cert(&chain_pem, &key_pem)
                .map_err(|e| {
                    FrameControl::Disconnect(format!("failed to persist rotated node cert: {e}"))
                })?;
            Err(FrameControl::Rotate)
        }
        CtrlToDnsFrame::Pong(_) => Ok(()),
    }
}

async fn send_dns_frame(
    raw_tx: &mpsc::Sender<Bytes>,
    frame: &DnsToCtrlFrame,
) -> Result<(), AgentError> {
    let encoded = encode_frame(frame)?;
    raw_tx
        .send(Bytes::from(encoded))
        .await
        .map_err(|_| AgentError::Http("outbound WatchHub H2 body channel closed".to_owned()))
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

#[cfg(test)]
mod tests {
    use super::*;
    use nozdormu_dns_geo::GeoEngine;
    use nozdormu_proto::{DnsClusterSnapshot, DnsConfigDeltaOp, DnsRevisionEvent};
    use std::fs;

    fn full(rev: u64) -> CtrlToDnsFrame {
        CtrlToDnsFrame::FullSnapshot(DnsClusterSnapshot {
            revision: Revision::new(rev),
            zones: vec![],
            records: vec![],
            gslb_pools: vec![],
            dnssec_keys: vec![],
            geo_overrides: vec![],
            health: None,
        })
    }

    fn batch(from: u64, to: u64, revisions: &[u64]) -> CtrlToDnsFrame {
        CtrlToDnsFrame::DeltaBatch {
            from_rev: Revision::new(from),
            to_rev: Revision::new(to),
            events: revisions
                .iter()
                .map(|&rev| DnsRevisionEvent {
                    revision: Revision::new(rev),
                    timestamp_ms: rev,
                    op: DnsConfigDeltaOp::DeleteGeoOverride("old".to_owned()),
                })
                .collect(),
        }
    }

    #[tokio::test]
    async fn frame_status_tracks_only_committed_revisions_across_resync() -> Result<(), AgentError>
    {
        let dir = tempfile::tempdir()?;
        let store = NodeIdentityStore::new(dir.path().to_path_buf());
        let status = Arc::new(DnsAgentStatus::default());
        let engine = Arc::new(AuthoritativeEngine::new(Arc::new(GeoEngine::new())));
        let cipher = Arc::new(DnsSnapshotCipher::load_or_generate(
            &dir.path().join("key"),
        )?);
        let path = dir.path().join("state/snapshot.enc");
        let applier = Arc::new(DnsStateApplier::new(
            Arc::clone(&engine),
            Arc::clone(&cipher),
            path.clone(),
        ));
        let (tx, mut rx) = mpsc::channel(1);
        let test_node = nozdormu_proto::NodeId::new("dns-test");
        let handle = |frame| handle_ctrl_frame(frame, &test_node, &applier, &store, &status, &tx);
        assert!(handle(full(5)).await.is_ok());
        let confirmed = fs::read(&path)?;
        assert!(handle(batch(5, 5, &[])).await.is_ok());
        for gap in [
            batch(5, 6, &[]),
            batch(5, 8, &[6, 8]),
            batch(5, 7, &[6]),
            batch(4, 5, &[5]),
        ] {
            assert!(matches!(
                handle(gap).await,
                Err(FrameControl::ResyncFull(_))
            ));
        }
        assert_eq!(fs::read(&path)?, confirmed);
        let state = dir.path().join("state");
        let saved = dir.path().join("saved");
        fs::rename(&state, &saved)?;
        fs::write(&state, [])?;
        for frame in [batch(5, 6, &[6]), full(8)] {
            assert!(matches!(
                handle(frame).await,
                Err(FrameControl::Disconnect(_))
            ));
            assert_eq!(status.applied_rev.load(Ordering::Relaxed), 5);
            assert_eq!(applier.current_revision().await, Revision::new(5));
            assert_eq!(engine.revision(), Revision::new(5));
        }
        fs::remove_file(&state)?;
        fs::rename(&saved, &state)?;
        assert_eq!(fs::read(&path)?, confirmed);
        assert!(handle(full(8)).await.is_ok());
        assert_eq!(status.applied_rev.load(Ordering::Relaxed), 8);
        assert!(handle(full(8)).await.is_ok());
        assert!(handle(batch(8, 9, &[9])).await.is_ok());
        let committed = fs::read(&path)?;
        assert!(matches!(
            handle(batch(8, 9, &[9])).await,
            Err(FrameControl::ResyncFull(_))
        ));
        assert!(matches!(
            handle(full(8)).await,
            Err(FrameControl::Disconnect(_))
        ));
        assert_eq!(fs::read(&path)?, committed);
        assert_eq!(cipher.open(&committed)?.revision, Revision::new(9));
        assert_eq!(status.applied_rev.load(Ordering::Relaxed), 9);
        assert_eq!(applier.current_revision().await, Revision::new(9));
        assert_eq!(engine.revision(), Revision::new(9));
        assert!(rx.try_recv().is_err());
        Ok(())
    }
}
