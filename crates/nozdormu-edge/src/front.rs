//! `--role front` persistent socket owner (`:80`/`:443`), single-writer lease arbitrator,
//! persistent `handover.log` + exclusive `lease.lock`, and multi-shard (`>= 4`) H3 CID router.

use std::collections::HashMap;
use std::fs::{self, File, OpenOptions};
use std::io::{BufRead as _, BufReader, Write as _};
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Mutex as StdMutex, PoisonError, RwLock as StdRwLock};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use nozdormu_edge_agent::{AdminServerHandle, AgentStatus, MetricsRegistry, spawn_admin_server};
use nozdormu_edge_h3::generation::{FrontH3MultiShardRouter, generate_route_seed};
use tokio::io::{AsyncBufReadExt as _, AsyncWriteExt as _, BufReader as TokioBufReader};
use tokio::net::{TcpListener, UnixListener, UnixStream};
use tokio::sync::{Mutex, Notify, oneshot, watch};
use tokio::task::JoinHandle;

use crate::config::EdgeConfig;
use crate::error::EdgeError;
use crate::ipc::{
    FrontToWorkerMsg, HandoverLogEntry, HandoverStage, ShardBootstrap, TcpHandoffHeader,
    WorkerToFrontMsg,
};
use crate::socket::{bind_tcp_listener, bind_udp_socket_with_buf};

/// Running handle for a `--role front` socket owner and single-writer lease arbitrator.
pub struct FrontHandle {
    http_addrs: Vec<SocketAddr>,
    https_addrs: Vec<SocketAddr>,
    h3_addrs: Vec<SocketAddr>,
    admin_addr: Option<SocketAddr>,
    ipc_dir: PathBuf,
    shard_count: usize,
    state: Arc<FrontState>,
    admin: Option<AdminServerHandle>,
    _lease_lock: File,
    shutdown_tx: watch::Sender<bool>,
    tasks: Vec<JoinHandle<()>>,
}

impl std::fmt::Debug for FrontHandle {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("FrontHandle")
            .field("http_addrs", &self.http_addrs)
            .field("https_addrs", &self.https_addrs)
            .field("h3_addrs", &self.h3_addrs)
            .field("admin_addr", &self.admin_addr)
            .field("shard_count", &self.shard_count)
            .finish_non_exhaustive()
    }
}

impl FrontHandle {
    /// Bound HTTP listener addresses.
    #[must_use]
    pub fn http_addrs(&self) -> &[SocketAddr] {
        &self.http_addrs
    }

    /// Bound HTTPS listener addresses.
    #[must_use]
    pub fn https_addrs(&self) -> &[SocketAddr] {
        &self.https_addrs
    }

    /// Bound HTTP/3 UDP listener addresses.
    #[must_use]
    pub fn h3_addrs(&self) -> &[SocketAddr] {
        &self.h3_addrs
    }

    /// Bound admin HTTP address, if enabled.
    #[must_use]
    pub const fn admin_addr(&self) -> Option<SocketAddr> {
        self.admin_addr
    }

    /// Returns the shared IPC / lease state directory.
    #[must_use]
    pub fn ipc_dir(&self) -> &Path {
        &self.ipc_dir
    }

    /// Returns the active H3 shard count (`>= 4`).
    #[must_use]
    pub const fn shard_count(&self) -> usize {
        self.shard_count
    }

    /// Returns the current single-writer lease epoch.
    #[must_use]
    pub fn lease_epoch(&self) -> u64 {
        self.state.lease_epoch.load(Ordering::Acquire)
    }

    /// Shuts down all front listeners, H3 shard routers, control server, and admin listener.
    pub async fn shutdown(mut self) {
        let _ = self.shutdown_tx.send(true);
        for task in self.tasks.drain(..) {
            let _ = task.await;
        }
        if let Some(admin) = self.admin.take() {
            admin.shutdown().await;
        }
        let _ = fs::remove_file(self.ipc_dir.join("front_ctrl.sock"));
    }
}

#[derive(Clone)]
struct ActiveWorkerTarget {
    incarnation: u64,
    lease_epoch: u64,
    data_sock: PathBuf,
}

type WorkerOutTx = tokio::sync::mpsc::Sender<FrontToWorkerMsg>;

struct WorkerConnEntry {
    incarnation: u64,
    data_sock: PathBuf,
    h3_dgram_paths: Vec<PathBuf>,
    out_tx: WorkerOutTx,
    pending_prepare: Mutex<Option<oneshot::Sender<WorkerToFrontMsg>>>,
    pending_sync: Mutex<Option<oneshot::Sender<WorkerToFrontMsg>>>,
    pending_drain: Mutex<Option<oneshot::Sender<WorkerToFrontMsg>>>,
}

struct FrontState {
    handover_log_path: PathBuf,
    shard_count: usize,
    drain_timeout: Duration,
    lease_epoch: AtomicU64,
    op_id: AtomicU64,
    log_seq: AtomicU64,
    active_target: StdRwLock<Option<ActiveWorkerTarget>>,
    active_notify: Notify,
    h3_routers: Vec<FrontH3MultiShardRouter>,
    workers: Mutex<HashMap<u64, Arc<WorkerConnEntry>>>,
    handover_lock: Mutex<()>,
    handover_history: StdMutex<Vec<HandoverLogEntry>>,
    retired_incarnations: StdMutex<Vec<u64>>,
    drain_timeouts: StdMutex<Vec<u64>>,
    rejected_reasons: StdMutex<Vec<String>>,
    admin_status: Arc<AgentStatus>,
    metrics: Arc<MetricsRegistry>,
}

impl FrontState {
    fn observe_admin_gauges(&self) {
        self.admin_status.obs.observe_all(&[
            (
                "applied_rev",
                self.admin_status.applied_rev.load(Ordering::Relaxed),
            ),
            (
                "cache_epoch",
                self.admin_status.cache_epoch.load(Ordering::Relaxed),
            ),
            (
                "lease_epoch",
                self.admin_status.lease_epoch.load(Ordering::Relaxed),
            ),
            ("open_fds", nozdormu_proto::current_open_fds()),
        ]);
    }

    fn sync_admin_json(&self) {
        let active = self
            .active_target
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .clone();
        let snapshot = serde_json::json!({
            "lease_epoch": self.lease_epoch.load(Ordering::Acquire),
            "op_id": self.op_id.load(Ordering::Acquire),
            "shard_count": self.shard_count,
            "active_incarnation": active.as_ref().map(|a| a.incarnation),
            "retired_incarnations": self.retired_incarnations.lock().unwrap_or_else(PoisonError::into_inner).clone(),
            "drain_timeouts": self.drain_timeouts.lock().unwrap_or_else(PoisonError::into_inner).clone(),
            "rejected_reasons": self.rejected_reasons.lock().unwrap_or_else(PoisonError::into_inner).clone(),
            "handover_log": self.handover_history.lock().unwrap_or_else(PoisonError::into_inner).clone(),
        });
        *self.admin_status.handover_json.lock() = serde_json::to_string(&snapshot).ok();
    }

    #[allow(clippy::too_many_arguments)]
    fn append_log(
        &self,
        op_id: u64,
        lease_epoch: u64,
        worker_incarnation: u64,
        stage: HandoverStage,
        final_revision: u64,
        cache_epoch: u64,
        l2_checkpoint_seq: u64,
        detail: &str,
    ) -> Result<(), EdgeError> {
        let seq = self.log_seq.fetch_add(1, Ordering::AcqRel) + 1;
        let entry = HandoverLogEntry {
            seq,
            op_id,
            lease_epoch,
            worker_incarnation,
            stage,
            shard_count: self.shard_count,
            final_revision,
            cache_epoch,
            l2_checkpoint_seq,
            ts_ns: unix_now_ns(),
            detail: detail.to_owned(),
        };
        let mut line = serde_json::to_string(&entry)
            .map_err(|e| EdgeError::Config(format!("failed serializing handover log: {e}")))?;
        line.push('\n');
        let mut f = OpenOptions::new()
            .create(true)
            .append(true)
            .open(&self.handover_log_path)
            .map_err(|source| EdgeError::IoPath {
                path: self.handover_log_path.clone(),
                source,
            })?;
        f.write_all(line.as_bytes())?;
        f.sync_all()?;
        self.handover_history
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .push(entry);
        self.sync_admin_json();
        Ok(())
    }
}

/// Runtime starter for `--role front`.
#[derive(Debug)]
pub struct FrontRuntime;

impl FrontRuntime {
    /// Starts the `Front` socket owner, lease arbitrator, H3 CID routers (`>= 4` shards), and
    /// admin HTTP server.
    ///
    /// # Errors
    ///
    /// Returns [`EdgeError`] if `lease.lock` is held, socket binding fails, or log recovery fails.
    #[allow(clippy::too_many_lines)]
    pub async fn start_async(config: &EdgeConfig) -> Result<FrontHandle, EdgeError> {
        let ipc_dir = config
            .front_ipc_dir
            .clone()
            .unwrap_or_else(|| PathBuf::from("/tmp/nozdormu-front-ipc"));
        fs::create_dir_all(&ipc_dir).map_err(|source| EdgeError::IoPath {
            path: ipc_dir.clone(),
            source,
        })?;

        let lock_path = ipc_dir.join("lease.lock");
        let lease_lock = OpenOptions::new()
            .create(true)
            .read(true)
            .write(true)
            .truncate(false)
            .open(&lock_path)
            .map_err(|source| EdgeError::IoPath {
                path: lock_path.clone(),
                source,
            })?;
        lease_lock.try_lock().map_err(|_| {
            EdgeError::Config(format!(
                "another Front lease arbitrator already holds {}",
                lock_path.display()
            ))
        })?;

        let handover_log_path = ipc_dir.join("handover.log");
        let (mut history, mut lease_epoch, op_id, mut log_seq, incomplete) =
            recover_handover_log(&handover_log_path)?;

        let shard_count = config.front_shards.max(4);
        let (shutdown_tx, shutdown_rx) = watch::channel(false);
        let mut tasks = Vec::new();
        let mut h3_addrs = Vec::new();
        let mut h3_routers = Vec::with_capacity(config.h3_listen_addrs.len());

        for (idx, &addr) in config.h3_listen_addrs.iter().enumerate() {
            let udp = bind_udp_socket_with_buf(addr, false, Some(config.h3_max_window_bytes))?;
            let shard_dir = ipc_dir.join(format!("h3_l{idx}"));
            let router = FrontH3MultiShardRouter::bind(udp, &shard_dir, shard_count)?;
            h3_addrs.push(router.local_addr());
            let r_clone = router.clone();
            let rx = shutdown_rx.clone();
            tasks.push(tokio::spawn(async move {
                r_clone.run(rx).await;
            }));
            h3_routers.push(router);
        }

        let admin_status = Arc::new(AgentStatus::default());
        "front".clone_into(&mut admin_status.role.lock());
        admin_status.connected.store(true, Ordering::Relaxed);
        let metrics = Arc::new(MetricsRegistry::new());
        metrics.set_h3_congestion_algo(config.h3_congestion.as_str());
        metrics.attach_obs(Arc::clone(&admin_status.obs));

        if incomplete {
            lease_epoch = lease_epoch.saturating_add(1);
            log_seq += 1;
            let (last_rev, last_ce, last_ckpt) = history.last().map_or((0, 0, 0), |e| {
                (e.final_revision, e.cache_epoch, e.l2_checkpoint_seq)
            });
            let rec = HandoverLogEntry {
                seq: log_seq,
                op_id,
                lease_epoch,
                worker_incarnation: 0,
                stage: HandoverStage::Recovery,
                shard_count,
                final_revision: last_rev,
                cache_epoch: last_ce,
                l2_checkpoint_seq: last_ckpt,
                ts_ns: unix_now_ns(),
                detail: "crash_recovery_fence_bump".to_owned(),
            };
            let mut line = serde_json::to_string(&rec).map_err(|e| {
                EdgeError::Config(format!("failed serializing recovery entry: {e}"))
            })?;
            line.push('\n');
            let mut f = OpenOptions::new()
                .create(true)
                .append(true)
                .open(&handover_log_path)?;
            f.write_all(line.as_bytes())?;
            f.sync_all()?;
            history.push(rec);
        }
        admin_status
            .lease_epoch
            .store(lease_epoch, Ordering::Relaxed);

        let state = Arc::new(FrontState {
            handover_log_path,
            shard_count,
            drain_timeout: Duration::from_secs(config.drain_timeout_secs.max(1)),
            lease_epoch: AtomicU64::new(lease_epoch),
            op_id: AtomicU64::new(op_id),
            log_seq: AtomicU64::new(log_seq),
            active_target: StdRwLock::new(None),
            active_notify: Notify::new(),
            h3_routers,
            workers: Mutex::new(HashMap::new()),
            handover_lock: Mutex::new(()),
            handover_history: StdMutex::new(history),
            retired_incarnations: StdMutex::new(Vec::new()),
            drain_timeouts: StdMutex::new(Vec::new()),
            rejected_reasons: StdMutex::new(Vec::new()),
            admin_status: Arc::clone(&admin_status),
            metrics: Arc::clone(&metrics),
        });
        state.sync_admin_json();

        let ctrl_sock = ipc_dir.join("front_ctrl.sock");
        let _ = fs::remove_file(&ctrl_sock);
        let ctrl_listener = UnixListener::bind(&ctrl_sock).map_err(|source| EdgeError::IoPath {
            path: ctrl_sock,
            source,
        })?;
        tasks.push(tokio::spawn(run_ctrl_listener(
            ctrl_listener,
            Arc::clone(&state),
            shutdown_rx.clone(),
        )));

        let tcp_tuning = config.ingress_transport_tuning().tcp;
        let mut plain_addrs = Vec::new();
        for &addr in &config.listeners.http {
            let listener = bind_tcp_listener(addr, config.reuse_port)?;
            let bound = listener.local_addr()?;
            plain_addrs.push(bound);
            tasks.push(tokio::spawn(serve_front_tcp(
                listener,
                false,
                tcp_tuning.clone(),
                Arc::clone(&state),
                shutdown_rx.clone(),
            )));
        }

        let mut tls_addrs = Vec::new();
        for &addr in &config.listeners.https {
            let listener = bind_tcp_listener(addr, config.reuse_port)?;
            let bound = listener.local_addr()?;
            tls_addrs.push(bound);
            tasks.push(tokio::spawn(serve_front_tcp(
                listener,
                true,
                tcp_tuning.clone(),
                Arc::clone(&state),
                shutdown_rx.clone(),
            )));
        }

        let (admin_addr, admin) = match config.admin.to_admin_server_config() {
            Some(admin_cfg) => {
                let h = spawn_admin_server(admin_cfg, Arc::clone(&metrics), admin_status).await?;
                (Some(h.listen_addr()), Some(h))
            }
            None => (None, None),
        };

        let _ = op_id;
        Ok(FrontHandle {
            http_addrs: plain_addrs,
            https_addrs: tls_addrs,
            h3_addrs,
            admin_addr,
            ipc_dir,
            shard_count,
            state,
            admin,
            _lease_lock: lease_lock,
            shutdown_tx,
            tasks,
        })
    }
}

async fn serve_front_tcp(
    listener: TcpListener,
    is_tls: bool,
    tcp_tuning: nozdormu_edge_upstream::TcpTransportTuning,
    state: Arc<FrontState>,
    mut shutdown: watch::Receiver<bool>,
) {
    let local_fallback = listener
        .local_addr()
        .unwrap_or_else(|_| SocketAddr::from(([127, 0, 0, 1], 0)));
    loop {
        if *shutdown.borrow() {
            break;
        }
        tokio::select! {
            biased;
            changed = shutdown.changed() => {
                if changed.is_err() || *shutdown.borrow() {
                    break;
                }
            }
            accepted = listener.accept() => {
                let Ok((mut tcp, client_addr)) = accepted else {
                    continue;
                };
                nozdormu_edge_upstream::apply_tcp_tuning(&tcp, &tcp_tuning);
                let local_addr = tcp.local_addr().unwrap_or(local_fallback);
                let state = Arc::clone(&state);
                tokio::spawn(async move {
                    state.metrics.on_connection_open();
                    state.metrics.on_queue_enter();
                    let target = wait_for_active_target(&state).await;
                    state.metrics.on_queue_exit();
                    if let Some(target) = target
                        && let Ok(mut unix) = UnixStream::connect(&target.data_sock).await
                    {
                        let hdr = TcpHandoffHeader {
                            is_tls,
                            client_addr,
                            local_addr,
                            lease_epoch: target.lease_epoch,
                            worker_incarnation: target.incarnation,
                        };
                        if hdr.write_to(&mut unix).await.is_ok() {
                            let _ = tokio::io::copy_bidirectional(&mut tcp, &mut unix).await;
                        }
                    }
                    state.metrics.on_connection_close();
                });
            }
        }
    }
}

async fn wait_for_active_target(state: &FrontState) -> Option<ActiveWorkerTarget> {
    if let Some(t) = state
        .active_target
        .read()
        .unwrap_or_else(PoisonError::into_inner)
        .clone()
    {
        return Some(t);
    }
    let notified = state.active_notify.notified();
    let _ = tokio::time::timeout(Duration::from_secs(3), notified).await;
    state
        .active_target
        .read()
        .unwrap_or_else(PoisonError::into_inner)
        .clone()
}

async fn run_ctrl_listener(
    listener: UnixListener,
    state: Arc<FrontState>,
    mut shutdown: watch::Receiver<bool>,
) {
    loop {
        if *shutdown.borrow() {
            break;
        }
        tokio::select! {
            biased;
            changed = shutdown.changed() => {
                if changed.is_err() || *shutdown.borrow() {
                    break;
                }
            }
            accepted = listener.accept() => {
                if let Ok((stream, _)) = accepted {
                    let state = Arc::clone(&state);
                    let rx = shutdown.clone();
                    tokio::spawn(async move {
                        handle_worker_ctrl_conn(stream, state, rx).await;
                    });
                }
            }
        }
    }
}

async fn handle_worker_ctrl_conn(
    stream: UnixStream,
    state: Arc<FrontState>,
    mut shutdown: watch::Receiver<bool>,
) {
    let (rd, mut wr) = stream.into_split();
    let (out_tx, mut out_rx) = tokio::sync::mpsc::channel::<FrontToWorkerMsg>(32);

    let write_task = tokio::spawn(async move {
        while let Some(msg) = out_rx.recv().await {
            let Ok(mut line) = serde_json::to_string(&msg) else {
                break;
            };
            line.push('\n');
            if wr.write_all(line.as_bytes()).await.is_err() {
                break;
            }
        }
    });

    let mut lines = TokioBufReader::new(rd).lines();
    let mut registered_incarnation: Option<u64> = None;

    loop {
        tokio::select! {
            biased;
            changed = shutdown.changed() => {
                if changed.is_err() || *shutdown.borrow() {
                    break;
                }
            }
            next = lines.next_line() => {
                let Ok(Some(line)) = next else {
                    break;
                };
                let Ok(msg) = serde_json::from_str::<WorkerToFrontMsg>(&line) else {
                    continue;
                };
                dispatch_worker_msg(msg, &out_tx, &state, &mut registered_incarnation).await;
            }
        }
    }

    if let Some(inc) = registered_incarnation {
        let mut wmap = state.workers.lock().await;
        if wmap
            .get(&inc)
            .is_some_and(|e| e.out_tx.same_channel(&out_tx))
        {
            wmap.remove(&inc);
        }
    }
    drop(out_tx);
    let _ = write_task.await;
}

async fn dispatch_worker_msg(
    msg: WorkerToFrontMsg,
    out_tx: &WorkerOutTx,
    state: &Arc<FrontState>,
    registered_inc: &mut Option<u64>,
) {
    match msg {
        WorkerToFrontMsg::Hello {
            incarnation,
            data_sock,
            h3_dgram_paths,
            ready,
            watchhub_registered,
            applied_rev,
            cache_epoch,
            binary_sha256: _,
        } => {
            if !ready || !watchhub_registered {
                let reason = if ready {
                    "worker rejected: WatchHub-register-fail"
                } else {
                    "worker rejected: not-ready"
                };
                state
                    .rejected_reasons
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner)
                    .push(reason.to_owned());
                state.sync_admin_json();
                let _ = out_tx
                    .send(FrontToWorkerMsg::Reject {
                        lease_epoch: state.lease_epoch.load(Ordering::Acquire),
                        reason: reason.to_owned(),
                    })
                    .await;
                return;
            }
            let entry = Arc::new(WorkerConnEntry {
                incarnation,
                data_sock,
                h3_dgram_paths,
                out_tx: out_tx.clone(),
                pending_prepare: Mutex::new(None),
                pending_sync: Mutex::new(None),
                pending_drain: Mutex::new(None),
            });
            *registered_inc = Some(incarnation);
            state
                .workers
                .lock()
                .await
                .insert(incarnation, Arc::clone(&entry));

            let state_clone = Arc::clone(state);
            tokio::spawn(async move {
                execute_handover(state_clone, entry, applied_rev, cache_epoch).await;
            });
        }
        WorkerToFrontMsg::PrepareAck { incarnation, .. } => {
            if let Some(entry) = state.workers.lock().await.get(&incarnation).cloned()
                && let Some(tx) = entry.pending_prepare.lock().await.take()
            {
                let _ = tx.send(msg);
            }
        }
        WorkerToFrontMsg::ReadonlySyncAck { incarnation, .. } => {
            if let Some(entry) = state.workers.lock().await.get(&incarnation).cloned()
                && let Some(tx) = entry.pending_sync.lock().await.take()
            {
                let _ = tx.send(msg);
            }
        }
        WorkerToFrontMsg::DrainAck { incarnation, .. } => {
            if let Some(entry) = state.workers.lock().await.get(&incarnation).cloned()
                && let Some(tx) = entry.pending_drain.lock().await.take()
            {
                let _ = tx.send(msg);
            }
        }
        WorkerToFrontMsg::StatusPing {
            incarnation,
            applied_rev,
            cache_epoch,
            active_conns: _,
        } => {
            let is_active = state
                .active_target
                .read()
                .unwrap_or_else(PoisonError::into_inner)
                .as_ref()
                .is_some_and(|t| t.incarnation == incarnation);
            if is_active {
                state
                    .admin_status
                    .applied_rev
                    .store(applied_rev, Ordering::Relaxed);
                state
                    .admin_status
                    .cache_epoch
                    .store(cache_epoch, Ordering::Relaxed);
                state.observe_admin_gauges();
            }
        }
    }
}

#[allow(clippy::too_many_arguments)]
async fn rollback_handover(
    state: &FrontState,
    new_worker: &WorkerConnEntry,
    op_id: u64,
    new_epoch: u64,
    current_epoch: u64,
    final_rev: u64,
    cache_epoch: u64,
    reason: &str,
) {
    for router in &state.h3_routers {
        router.retire_worker_all(new_worker.incarnation);
    }
    state
        .rejected_reasons
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .push(reason.to_owned());
    let _ = new_worker
        .out_tx
        .send(FrontToWorkerMsg::Reject {
            lease_epoch: current_epoch,
            reason: reason.to_owned(),
        })
        .await;
    let _ = state.append_log(
        op_id,
        new_epoch,
        new_worker.incarnation,
        HandoverStage::Rollback,
        final_rev,
        cache_epoch,
        0,
        reason,
    );
}

#[allow(clippy::too_many_lines)]
async fn execute_handover(
    state: Arc<FrontState>,
    new_worker: Arc<WorkerConnEntry>,
    applied_rev: u64,
    cache_epoch: u64,
) {
    let _guard = state.handover_lock.lock().await;
    let prev_target = state
        .active_target
        .read()
        .unwrap_or_else(PoisonError::into_inner)
        .clone();
    if let Some(prev) = &prev_target
        && prev.incarnation == new_worker.incarnation
    {
        return;
    }

    let op_id = state.op_id.fetch_add(1, Ordering::AcqRel) + 1;
    let new_epoch = state.lease_epoch.fetch_add(1, Ordering::AcqRel) + 1;
    let mut final_rev = applied_rev;
    let mut final_cache_epoch = cache_epoch;

    let mut shard_bootstraps = Vec::with_capacity(state.shard_count);
    for shard_idx in 0..state.shard_count {
        let Ok(seed) = generate_route_seed() else {
            return;
        };
        let shard_id = u16::try_from(shard_idx).unwrap_or(0);
        if let Some(router) = state.h3_routers.first()
            && let Some(front_dgram) = router.front_dgram_path(shard_idx)
            && let Some(worker_dgram) = new_worker.h3_dgram_paths.get(shard_idx)
        {
            if router
                .register_worker_shard(
                    shard_idx,
                    new_worker.incarnation,
                    worker_dgram.clone(),
                    seed,
                )
                .is_err()
            {
                return;
            }
            shard_bootstraps.push(ShardBootstrap {
                shard_id,
                front_dgram_path: front_dgram.to_path_buf(),
                local_addr: router.local_addr(),
                route_seed: seed,
            });
        }
    }

    let _ = state.append_log(
        op_id,
        new_epoch,
        new_worker.incarnation,
        HandoverStage::Prepare,
        final_rev,
        final_cache_epoch,
        0,
        "prepare_new_worker",
    );

    let (prep_tx, prep_rx) = oneshot::channel();
    *new_worker.pending_prepare.lock().await = Some(prep_tx);
    if new_worker
        .out_tx
        .send(FrontToWorkerMsg::Prepare {
            op_id,
            lease_epoch: new_epoch,
            shard_bootstraps,
        })
        .await
        .is_err()
    {
        rollback_handover(
            &state,
            &new_worker,
            op_id,
            new_epoch,
            new_epoch,
            final_rev,
            final_cache_epoch,
            "handover-interrupt_send_prepare",
        )
        .await;
        return;
    }

    let Ok(Ok(WorkerToFrontMsg::PrepareAck {
        op_id: ack_op,
        lease_epoch: ack_epoch,
        incarnation: ack_inc,
        ready,
        watchhub_registered,
        snapshot_v2,
    })) = tokio::time::timeout(Duration::from_secs(10), prep_rx).await
    else {
        rollback_handover(
            &state,
            &new_worker,
            op_id,
            new_epoch,
            new_epoch,
            final_rev,
            final_cache_epoch,
            "handover-interrupt: PrepareAck timeout/closed",
        )
        .await;
        return;
    };

    if let Some(v2) = &snapshot_v2 {
        final_rev = final_rev.max(v2.snapshot.revision.as_u64());
        final_cache_epoch = final_cache_epoch.max(v2.cache_epoch);
    }

    let current_epoch = state.lease_epoch.load(Ordering::Acquire);
    if ack_op != op_id
        || ack_epoch != new_epoch
        || ack_epoch != current_epoch
        || ack_inc != new_worker.incarnation
    {
        let reason = format!(
            "late-ACK rejected (got op={ack_op} epoch={ack_epoch}, expected op={op_id} epoch={new_epoch})"
        );
        rollback_handover(
            &state,
            &new_worker,
            op_id,
            new_epoch,
            current_epoch,
            final_rev,
            final_cache_epoch,
            &reason,
        )
        .await;
        return;
    }
    if !ready || !watchhub_registered {
        let reason = if ready {
            "WatchHub-register-fail during PrepareAck"
        } else {
            "not-ready during PrepareAck"
        };
        rollback_handover(
            &state,
            &new_worker,
            op_id,
            new_epoch,
            current_epoch,
            final_rev,
            final_cache_epoch,
            reason,
        )
        .await;
        return;
    }

    for router in &state.h3_routers {
        router.mark_ready_all(new_worker.incarnation);
    }

    // Active -> Draining full read-only synchronization before lease cutover.
    let mut prev_worker_opt = None;
    let mut synced_l2_ckpt_seq = 0u64;
    if let Some(prev) = &prev_target {
        let prev_worker = state.workers.lock().await.get(&prev.incarnation).cloned();
        let Some(prev_worker) = prev_worker else {
            rollback_handover(
                &state,
                &new_worker,
                op_id,
                new_epoch,
                current_epoch,
                final_rev,
                final_cache_epoch,
                "readonly-sync aborted: previous worker disconnected",
            )
            .await;
            return;
        };
        let (sync_tx, sync_rx) = oneshot::channel();
        *prev_worker.pending_sync.lock().await = Some(sync_tx);
        if prev_worker
            .out_tx
            .send(FrontToWorkerMsg::ReadonlySync {
                op_id,
                lease_epoch: new_epoch,
                snapshot_v2,
            })
            .await
            .is_err()
        {
            rollback_handover(
                &state,
                &new_worker,
                op_id,
                new_epoch,
                current_epoch,
                final_rev,
                final_cache_epoch,
                "readonly-sync aborted: failed sending ReadonlySync",
            )
            .await;
            return;
        }
        match tokio::time::timeout(Duration::from_secs(5), sync_rx).await {
            Ok(Ok(WorkerToFrontMsg::ReadonlySyncAck {
                op_id: sync_op,
                lease_epoch: sync_lease_epoch,
                incarnation: sync_inc,
                applied_rev: prev_rev,
                cache_epoch: prev_ce,
                l2_checkpoint_seq,
            })) if sync_op == op_id
                && sync_lease_epoch == new_epoch
                && sync_inc == prev.incarnation =>
            {
                final_rev = final_rev.max(prev_rev);
                final_cache_epoch = final_cache_epoch.max(prev_ce);
                synced_l2_ckpt_seq = l2_checkpoint_seq;
                prev_worker_opt = Some(prev_worker);
            }
            _ => {
                rollback_handover(
                    &state,
                    &new_worker,
                    op_id,
                    new_epoch,
                    current_epoch,
                    final_rev,
                    final_cache_epoch,
                    "readonly-sync aborted: ReadonlySyncAck failed or timed out",
                )
                .await;
                return;
            }
        }
    }

    // Stage 2: LeaseHandover & Admit
    for router in &state.h3_routers {
        let _ = router.switch_accepting_all(new_worker.incarnation);
    }
    *state
        .active_target
        .write()
        .unwrap_or_else(PoisonError::into_inner) = Some(ActiveWorkerTarget {
        incarnation: new_worker.incarnation,
        lease_epoch: new_epoch,
        data_sock: new_worker.data_sock.clone(),
    });
    state.active_notify.notify_waiters();
    state
        .admin_status
        .lease_epoch
        .store(new_epoch, Ordering::Relaxed);
    state
        .admin_status
        .worker_incarnation
        .store(new_worker.incarnation, Ordering::Relaxed);
    state
        .admin_status
        .applied_rev
        .store(final_rev, Ordering::Relaxed);
    state
        .admin_status
        .cache_epoch
        .store(final_cache_epoch, Ordering::Relaxed);
    state.observe_admin_gauges();

    let _ = state.append_log(
        op_id,
        new_epoch,
        new_worker.incarnation,
        HandoverStage::LeaseHandoverAndAdmit,
        final_rev,
        final_cache_epoch,
        synced_l2_ckpt_seq,
        "admitted_new_worker",
    );
    let _ = new_worker
        .out_tx
        .send(FrontToWorkerMsg::Admit {
            op_id,
            lease_epoch: new_epoch,
        })
        .await;

    // Stages 3..5: Seal -> Drain -> Retire on previous worker (non-blocking).
    if let (Some(prev), Some(prev_worker)) = (prev_target, prev_worker_opt) {
        let state_ret = Arc::clone(&state);
        tokio::spawn(async move {
            retire_previous_worker(
                state_ret,
                prev,
                prev_worker,
                op_id,
                final_rev,
                final_cache_epoch,
                synced_l2_ckpt_seq,
            )
            .await;
        });
    }
}

async fn retire_previous_worker(
    state: Arc<FrontState>,
    prev: ActiveWorkerTarget,
    prev_worker: Arc<WorkerConnEntry>,
    op_id: u64,
    final_rev: u64,
    cache_epoch: u64,
    l2_checkpoint_seq: u64,
) {
    for router in &state.h3_routers {
        router.begin_drain_all(prev.incarnation);
    }
    let _ = state.append_log(
        op_id,
        prev.lease_epoch,
        prev.incarnation,
        HandoverStage::Seal,
        final_rev,
        cache_epoch,
        l2_checkpoint_seq,
        "seal_previous_worker",
    );
    let _ = prev_worker
        .out_tx
        .send(FrontToWorkerMsg::Seal {
            op_id,
            lease_epoch: prev.lease_epoch,
        })
        .await;

    let _ = state.append_log(
        op_id,
        prev.lease_epoch,
        prev.incarnation,
        HandoverStage::Drain,
        final_rev,
        cache_epoch,
        l2_checkpoint_seq,
        "drain_previous_worker",
    );
    let (drain_tx, drain_rx) = oneshot::channel();
    *prev_worker.pending_drain.lock().await = Some(drain_tx);
    let timeout_ms = u64::try_from(state.drain_timeout.as_millis()).unwrap_or(15_000);
    if prev_worker
        .out_tx
        .send(FrontToWorkerMsg::Drain {
            op_id,
            lease_epoch: prev.lease_epoch,
            timeout_ms,
        })
        .await
        .is_err()
    {
        for router in &state.h3_routers {
            router.retire_worker_all(prev.incarnation);
        }
        return;
    }

    let wait_budget = state.drain_timeout + Duration::from_secs(2);
    if let Ok(Ok(WorkerToFrontMsg::DrainAck { idle: true, .. })) =
        tokio::time::timeout(wait_budget, drain_rx).await
    {
        for router in &state.h3_routers {
            router.retire_worker_all(prev.incarnation);
        }
        let _ = prev_worker
            .out_tx
            .send(FrontToWorkerMsg::Retire {
                op_id,
                lease_epoch: prev.lease_epoch,
            })
            .await;
        state
            .retired_incarnations
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .push(prev.incarnation);
        let _ = state.append_log(
            op_id,
            prev.lease_epoch,
            prev.incarnation,
            HandoverStage::Retire,
            final_rev,
            cache_epoch,
            l2_checkpoint_seq,
            "retired_idle",
        );
    } else {
        state
            .drain_timeouts
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .push(prev.incarnation);
        let _ = state.append_log(
            op_id,
            prev.lease_epoch,
            prev.incarnation,
            HandoverStage::DrainTimeout,
            final_rev,
            cache_epoch,
            l2_checkpoint_seq,
            "drain_timeout_retained_draining",
        );
    }
}

fn recover_handover_log(
    path: &Path,
) -> Result<(Vec<HandoverLogEntry>, u64, u64, u64, bool), EdgeError> {
    if !path.exists() {
        return Ok((Vec::new(), 0, 0, 0, false));
    }
    let f = File::open(path).map_err(|source| EdgeError::IoPath {
        path: path.to_path_buf(),
        source,
    })?;
    let reader = BufReader::new(f);
    let mut entries = Vec::new();
    let mut max_epoch = 0u64;
    let mut max_op = 0u64;
    let mut max_seq = 0u64;
    for line in reader.lines() {
        let line = line?;
        if line.trim().is_empty() {
            continue;
        }
        if let Ok(entry) = serde_json::from_str::<HandoverLogEntry>(&line) {
            max_epoch = max_epoch.max(entry.lease_epoch);
            max_op = max_op.max(entry.op_id);
            max_seq = max_seq.max(entry.seq);
            entries.push(entry);
        }
    }
    let incomplete = entries.last().is_some_and(|last| {
        matches!(
            last.stage,
            HandoverStage::Prepare
                | HandoverStage::LeaseHandoverAndAdmit
                | HandoverStage::Seal
                | HandoverStage::Drain
        )
    });
    Ok((entries, max_epoch, max_op, max_seq, incomplete))
}

fn unix_now_ns() -> u64 {
    u64::try_from(
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_nanos(),
    )
    .unwrap_or(u64::MAX)
}
