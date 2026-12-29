//! `--role worker` upgradable proxy/TLS/WAF/Cache/WatchHub runtime coordinated by `Front`.

use std::fs;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Mutex as StdMutex, PoisonError};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use nozdormu_edge_agent::{
    AccessLogHandle, AccessLogWriter, AdminServerHandle, AgentStatus, EdgeAgent, EdgeAgentHandle,
    EdgeTelemetrySink, HubHttp01FallbackClient, MetricsRegistry, spawn_admin_server,
};
use nozdormu_edge_cache::CacheEngine;
use nozdormu_edge_h3::generation::{serve_ipc_worker_endpoint, worker_endpoint_ipc};
use nozdormu_edge_h3::{H3TransportOptions, build_quic_server_config_with_options};
use nozdormu_edge_proxy::{
    ChannelWafAuditSink, Http01FallbackClient, ProxyPipeline, ProxyTelemetry, ServerDrainConfig,
    WafAuditSink, WafError, noop_audit_sink, serve_http_stream_with_tuning,
    serve_https_stream_with_tuning,
};
use nozdormu_edge_rules::SiteGovernanceTable;
use nozdormu_edge_tls::{SniCertRouter, TlsIngressState};
use nozdormu_edge_upstream::{UpstreamPoolManager, spawn_health_prober};
use nozdormu_proto::{EdgeClusterSnapshotV2, WafMode};
use tokio::io::{AsyncBufReadExt as _, AsyncWriteExt as _, BufReader as TokioBufReader};
use tokio::net::{UnixListener, UnixStream};
use tokio::sync::{Notify, oneshot, watch};
use tokio::task::JoinHandle;

use crate::config::{EdgeConfig, EdgeMode};
use crate::error::EdgeError;
use crate::ipc::{FrontToWorkerMsg, TcpHandoffHeader, WorkerToFrontMsg};

/// Running handle for a `--role worker` process.
pub struct WorkerHandle {
    incarnation: u64,
    admin_addr: Option<SocketAddr>,
    cache: Arc<CacheEngine>,
    agent: Option<EdgeAgentHandle>,
    admin: Option<AdminServerHandle>,
    access_log: Option<AccessLogHandle>,
    retired_rx: watch::Receiver<bool>,
    shutdown_tx: watch::Sender<bool>,
    tasks: Vec<JoinHandle<()>>,
    data_sock_path: PathBuf,
    h3_dgram_paths: Vec<PathBuf>,
}

impl std::fmt::Debug for WorkerHandle {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("WorkerHandle")
            .field("incarnation", &self.incarnation)
            .field("admin_addr", &self.admin_addr)
            .finish_non_exhaustive()
    }
}

impl WorkerHandle {
    /// Returns this worker's incarnation ID.
    #[must_use]
    pub const fn incarnation(&self) -> u64 {
        self.incarnation
    }

    /// Returns this worker's admin HTTP address, if enabled.
    #[must_use]
    pub const fn admin_addr(&self) -> Option<SocketAddr> {
        self.admin_addr
    }

    /// Resolves once `Front` sends `Retire` after natural idle completion.
    pub async fn wait_retired(&self) {
        let mut rx = self.retired_rx.clone();
        while !*rx.borrow() {
            if rx.changed().await.is_err() {
                break;
            }
        }
    }

    /// Shuts down the worker gracefully and flushes L2 checkpoints.
    pub async fn shutdown(mut self) {
        let _ = self.shutdown_tx.send(true);
        for t in self.tasks.drain(..) {
            let _ = t.await;
        }
        if let Some(admin) = self.admin.take() {
            admin.shutdown().await;
        }
        if let Some(agent) = self.agent.take() {
            agent.shutdown().await;
        }
        if let Some(log) = self.access_log.take() {
            log.shutdown().await;
        }
        let _ = self.cache.flush_and_checkpoint();
        let _ = fs::remove_file(&self.data_sock_path);
        for p in &self.h3_dgram_paths {
            let _ = fs::remove_file(p);
        }
    }
}

struct WorkerRuntimeState {
    incarnation: u64,
    lease_epoch: AtomicU64,
    auto_tls: Option<nozdormu_gateway_ir::AutoTlsSpec>,
    sealed: AtomicBool,
    pipeline: Arc<ProxyPipeline>,
    tls_state: Arc<TlsIngressState>,
    cache: Arc<CacheEngine>,
    status: Arc<AgentStatus>,
    metrics: Arc<MetricsRegistry>,
    deferred_l2_dir: Option<PathBuf>,
    l2_writer_lock: StdMutex<Option<fs::File>>,
    http_listeners: Vec<std::net::SocketAddr>,
    listeners: nozdormu_edge_tls::ServingListeners,
    retired_tx: watch::Sender<bool>,
    drain_timeout: Duration,
    h3_pqc_strict: bool,
    h3_options: H3TransportOptions,
    ingress_tuning: nozdormu_edge_upstream::IngressTransportTuning,
    h3_dgram_paths: Vec<PathBuf>,
    h3_seal_senders: StdMutex<Vec<oneshot::Sender<()>>>,
    h3_tasks: tokio::sync::Mutex<Vec<JoinHandle<Result<u64, std::io::Error>>>>,
    tcp_idle_notify: Notify,
    admit_notify: Notify,
}

/// Runtime launcher for `--role worker`.
#[derive(Debug)]
pub struct WorkerRuntime;

impl WorkerRuntime {
    /// Starts a `--role worker`, initializes data-plane & optional `EdgeAgent`, and joins `Front`.
    ///
    /// # Errors
    ///
    /// Returns [`EdgeError`] if config, socket setup, enrollment, or `Front` connection fails.
    #[allow(clippy::too_many_lines)]
    pub async fn start_async(config: &EdgeConfig) -> Result<WorkerHandle, EdgeError> {
        Self::start_async_with_extensions(config, crate::extensions::EdgeExtensions::default())
            .await
    }

    /// Starts a `--role worker` with the supplied [`EdgeExtensions`](crate::EdgeExtensions).
    ///
    /// # Errors
    ///
    /// Returns [`EdgeError`] if config, WAF availability, socket setup, enrollment, or `Front`
    /// connection fails.
    #[allow(clippy::too_many_lines)]
    pub async fn start_async_with_extensions(
        config: &EdgeConfig,
        extensions: crate::extensions::EdgeExtensions,
    ) -> Result<WorkerHandle, EdgeError> {
        let ipc_dir = config
            .front_ipc_dir
            .clone()
            .unwrap_or_else(|| PathBuf::from("/tmp/nozdormu-front-ipc"));
        fs::create_dir_all(&ipc_dir).map_err(|source| EdgeError::IoPath {
            path: ipc_dir.clone(),
            source,
        })?;
        let incarnation = config
            .worker_incarnation
            .unwrap_or_else(default_incarnation);
        let shards = config.front_shards.max(4);

        let mut auto_tls = None;
        let mut local_pools = Vec::new();
        let mut cache_cfg = config.cache.to_cache_config();
        let deferred_l2_dir = cache_cfg.cache_dir.take();
        let (tls_state, upstreams, cache, metrics, access_log_handle, pipeline, agent_opt, status) =
            match config.mode {
                EdgeMode::Standalone => {
                    let compiled = config.validate_and_compile()?;
                    auto_tls = compiled.auto_tls;
                    let upstreams = Arc::new(UpstreamPoolManager::from_configs(
                        &compiled.upstream_configs,
                    )?);
                    local_pools = compiled.upstream_configs;
                    upstreams.set_transport_tuning(config.ingress_transport_tuning());
                    let sni_router = Arc::new(SniCertRouter::with_table(compiled.cert_table));
                    let tls_state = Arc::new(TlsIngressState::new_with_pqc(
                        sni_router,
                        config.tls.pqc_strict,
                    )?);
                    let cache = Arc::new(CacheEngine::open(cache_cfg)?);
                    let sites_list = compiled.site_table.all_sites();
                    let need_waf = config.features.waf.allows_activation()
                        && (!compiled.waf_profiles.is_empty()
                            || sites_list
                                .iter()
                                .any(|s| s.waf.mode != WafMode::Off && s.waf.profile_id.is_some()));
                    let waf_subsystem = if need_waf {
                        let engine = extensions.waf_engine();
                        if !engine.is_available() {
                            return Err(EdgeError::Waf(WafError::EngineUnavailable(
                                "worker standalone configuration enables WAF or defines `[[waf_profiles]]`"
                                    .to_owned(),
                            )));
                        }
                        let waf_store = engine.create_store()?;
                        waf_store.reload_profiles_sync(&compiled.waf_profiles)?;
                        Arc::new(nozdormu_edge_proxy::WafSubsystem::from_engine_and_store(
                            Arc::clone(engine),
                            waf_store,
                        ))
                    } else {
                        Arc::new(nozdormu_edge_proxy::WafSubsystem::dormant_with_engine(
                            Arc::clone(extensions.waf_engine()),
                        ))
                    };
                    let metrics = Arc::new(MetricsRegistry::new());
                    metrics.set_h3_congestion_algo(config.h3_congestion.as_str());
                    let (writer, log_h) = match config.access_log.to_access_log_config()? {
                        Some(cfg) => {
                            let (w, h) = AccessLogWriter::spawn(&cfg)?;
                            (Some(w), Some(h))
                        }
                        None => (None, None),
                    };
                    let tel: Arc<dyn ProxyTelemetry> =
                        Arc::new(EdgeTelemetrySink::new(Arc::clone(&metrics), writer));
                    let audit_sink = extensions
                        .waf_audit_sink()
                        .cloned()
                        .unwrap_or_else(noop_audit_sink);
                    let pipeline = Arc::new(
                        ProxyPipeline::new(Arc::clone(&upstreams), tls_state.challenges().clone())
                            .with_tls_router(Arc::clone(tls_state.sni_router()))
                            .with_cache(Arc::clone(&cache))
                            .with_skip_waf_on_cache_hit(config.cache.skip_waf_on_cache_hit)
                            .with_governance(Arc::new(compiled.governance_table))
                            .with_waf_subsystem(waf_subsystem)
                            .with_waf_audit_sink(audit_sink)
                            .with_waf_spool_config(config.waf_spool.clone())
                            .with_modules(Arc::clone(extensions.modules()))
                            .with_telemetry(tel),
                    );
                    pipeline.reload_sites(compiled.site_table);
                    let status = Arc::new(AgentStatus::default());
                    (
                        tls_state, upstreams, cache, metrics, log_h, pipeline, None, status,
                    )
                }
                EdgeMode::FileWatch | EdgeMode::Kubernetes => {
                    return Err(EdgeError::Config(
                        "`file-watch` and `kubernetes` modes are supported under `--role native`"
                            .to_owned(),
                    ));
                }
                EdgeMode::Cluster => {
                    let (agent_cfg, sni_router) = config.validate_cluster()?;
                    let cluster_cfg = config
                        .cluster
                        .as_ref()
                        .ok_or_else(|| EdgeError::Config("missing `[cluster]` section".into()))?;
                    cache_cfg.enforce_l2_epoch_proof = true;
                    let upstreams = Arc::new(UpstreamPoolManager::new());
                    upstreams.set_transport_tuning(config.ingress_transport_tuning());
                    let tls_state = Arc::new(TlsIngressState::new_with_pqc(
                        sni_router,
                        config.tls.pqc_strict,
                    )?);
                    let cache = Arc::new(CacheEngine::open(cache_cfg)?);
                    let waf_store = extensions.waf_engine().create_store()?;
                    let governance = Arc::new(SiteGovernanceTable::new());
                    let metrics = Arc::new(MetricsRegistry::new());
                    metrics.set_h3_congestion_algo(config.h3_congestion.as_str());
                    let (writer, log_h) = match config.access_log.to_access_log_config()? {
                        Some(cfg) => {
                            let (w, h) = AccessLogWriter::spawn(&cfg)?;
                            (Some(w), Some(h))
                        }
                        None => (None, None),
                    };
                    let tel: Arc<dyn ProxyTelemetry> =
                        Arc::new(EdgeTelemetrySink::new(Arc::clone(&metrics), writer));
                    let (waf_sink, waf_rx) = ChannelWafAuditSink::bounded(4096);
                    let waf_audit_sink: Arc<dyn WafAuditSink> = Arc::new(waf_sink);
                    let waf_subsystem =
                        Arc::new(nozdormu_edge_proxy::WafSubsystem::from_engine_and_store(
                            Arc::clone(extensions.waf_engine()),
                            waf_store.clone(),
                        ));
                    let mut pb =
                        ProxyPipeline::new(Arc::clone(&upstreams), tls_state.challenges().clone())
                            .with_tls_router(Arc::clone(tls_state.sni_router()))
                            .with_cache(Arc::clone(&cache))
                            .with_skip_waf_on_cache_hit(config.cache.skip_waf_on_cache_hit)
                            .with_governance(governance)
                            .with_waf_subsystem(waf_subsystem)
                            .with_waf_audit_sink(waf_audit_sink)
                            .with_waf_spool_config(config.waf_spool.clone())
                            .with_modules(Arc::clone(extensions.modules()))
                            .with_telemetry(tel);
                    if let Some(fb_url) = &cluster_cfg.http01_fallback_url {
                        let ca_pem = cluster_cfg.resolve_ctrl_ca_pem()?;
                        let client: Arc<dyn Http01FallbackClient> =
                            Arc::new(HubHttp01FallbackClient::new(fb_url, ca_pem.as_deref())?);
                        pb = pb.with_http01_fallback(client);
                    }
                    let pipeline = Arc::new(pb);
                    let agent_handle = EdgeAgent::start(
                        agent_cfg,
                        Arc::clone(&tls_state),
                        Arc::clone(&upstreams),
                        Arc::clone(&pipeline),
                        waf_store,
                        Arc::clone(&cache),
                        Arc::clone(&metrics),
                        waf_rx,
                    )
                    .await?;
                    let status = Arc::clone(agent_handle.status());
                    (
                        tls_state,
                        upstreams,
                        cache,
                        metrics,
                        log_h,
                        pipeline,
                        Some(agent_handle),
                        status,
                    )
                }
            };

        "worker".clone_into(&mut status.role.lock());
        metrics.attach_obs(Arc::clone(&status.obs));
        // Defer L2 attachment and keep writes fenced until Front grants Admit lease (`D1`).
        cache.set_draining_readonly(true);
        status.draining_readonly.store(true, Ordering::Relaxed);
        status
            .worker_incarnation
            .store(incarnation, Ordering::Relaxed);
        status
            .data_plane_ready
            .store(pipeline.is_data_plane_ready(), Ordering::Relaxed);

        let (admin_addr, admin_handle) = match config.admin.to_admin_server_config() {
            Some(admin_cfg) => {
                let h = spawn_admin_server(admin_cfg, Arc::clone(&metrics), Arc::clone(&status))
                    .await?;
                (Some(h.listen_addr()), Some(h))
            }
            None => (None, None),
        };

        let (shutdown_tx, shutdown_rx) = watch::channel(false);
        let (retired_tx, retired_rx) = watch::channel(false);
        let data_sock_path = ipc_dir.join(format!("worker_{incarnation}_data.sock"));
        let _ = fs::remove_file(&data_sock_path);
        let data_listener =
            UnixListener::bind(&data_sock_path).map_err(|source| EdgeError::IoPath {
                path: data_sock_path.clone(),
                source,
            })?;

        let mut h3_dgram_paths = Vec::with_capacity(shards);
        for s in 0..shards {
            h3_dgram_paths.push(ipc_dir.join(format!("worker_{incarnation}_h3_s{s}.dgram")));
        }

        let state = Arc::new(WorkerRuntimeState {
            incarnation,
            lease_epoch: AtomicU64::new(0),
            auto_tls,
            sealed: AtomicBool::new(false),
            pipeline: Arc::clone(&pipeline),
            tls_state,
            cache: Arc::clone(&cache),
            status: Arc::clone(&status),
            metrics,
            deferred_l2_dir,
            l2_writer_lock: StdMutex::new(None),
            http_listeners: config.listeners.http.clone(),
            listeners: nozdormu_edge_tls::ServingListeners {
                dot: Vec::new(),
                https: config.listeners.https.clone(),
                h3: config.h3_listen_addrs.clone(),
            },
            retired_tx,
            drain_timeout: Duration::from_secs(config.drain_timeout_secs.max(1)),
            h3_pqc_strict: config.h3_pqc_strict,
            h3_options: config.h3_transport_options(),
            ingress_tuning: config.ingress_transport_tuning(),
            h3_dgram_paths: h3_dgram_paths.clone(),
            h3_seal_senders: StdMutex::new(Vec::new()),
            h3_tasks: tokio::sync::Mutex::new(Vec::new()),
            tcp_idle_notify: Notify::new(),
            admit_notify: Notify::new(),
        });
        // Keep agent handle inside WorkerHandle so shutdown cleanly stops EdgeAgent.

        let mut tasks = Vec::new();
        if let Some(prefetch_h) =
            cache.start_prefetch_worker(pipeline.prefetch_fetcher(), shutdown_rx.clone())
        {
            tasks.push(prefetch_h);
        }
        tasks.extend(config.watch_credential_files(
            local_pools,
            &upstreams,
            &state.tls_state,
            shutdown_rx.clone(),
        ));
        tasks.push(spawn_health_prober(upstreams, shutdown_rx.clone()));
        tasks.push(tokio::spawn(accept_handed_tcp(
            data_listener,
            Arc::clone(&state),
            shutdown_rx.clone(),
        )));

        let front_ctrl_path = ipc_dir.join("front_ctrl.sock");
        let ctrl_stream = UnixStream::connect(&front_ctrl_path)
            .await
            .map_err(|source| EdgeError::IoPath {
                path: front_ctrl_path,
                source,
            })?;
        let applier_opt = agent_opt.as_ref().map(|a| Arc::clone(a.applier()));
        tasks.push(tokio::spawn(run_worker_ctrl(
            ctrl_stream,
            state,
            applier_opt,
            shutdown_rx,
        )));

        Ok(WorkerHandle {
            incarnation,
            admin_addr,
            cache,
            agent: agent_opt,
            admin: admin_handle,
            access_log: access_log_handle,
            retired_rx,
            shutdown_tx,
            tasks,
            data_sock_path,
            h3_dgram_paths,
        })
    }
}

async fn accept_handed_tcp(
    listener: UnixListener,
    state: Arc<WorkerRuntimeState>,
    mut shutdown: watch::Receiver<bool>,
) {
    loop {
        if *shutdown.borrow() || state.sealed.load(Ordering::Acquire) {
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
                let Ok((mut unix, _)) = accepted else {
                    continue;
                };
                if state.sealed.load(Ordering::Acquire) {
                    drop(unix);
                    continue;
                }
                let state = Arc::clone(&state);
                let rx = shutdown.clone();
                tokio::spawn(async move {
                    let Ok(hdr) = TcpHandoffHeader::read_from(&mut unix).await else {
                        return;
                    };
                    if hdr.worker_incarnation != state.incarnation {
                        return;
                    }
                    let deadline = tokio::time::Instant::now() + Duration::from_secs(2);
                    loop {
                        let min_epoch = state.lease_epoch.load(Ordering::Acquire);
                        if state.sealed.load(Ordering::Acquire) {
                            return;
                        }
                        if min_epoch >= hdr.lease_epoch {
                            break;
                        }
                        if min_epoch > 0 {
                            return;
                        }
                        let rem = deadline.saturating_duration_since(tokio::time::Instant::now());
                        if rem.is_zero() {
                            return;
                        }
                        let _ = tokio::time::timeout(rem, state.admit_notify.notified()).await;
                    }
                    state.metrics.on_connection_open();
                    if hdr.is_tls {
                        serve_https_stream_with_tuning(
                            unix,
                            hdr.client_addr,
                            hdr.local_addr,
                            Arc::clone(&state.tls_state),
                            Arc::clone(&state.pipeline),
                            rx,
                            &state.ingress_tuning,
                        )
                        .await;
                    } else {
                        serve_http_stream_with_tuning(
                            unix,
                            hdr.client_addr,
                            hdr.local_addr,
                            Arc::clone(&state.pipeline),
                            rx,
                            &state.ingress_tuning,
                        )
                        .await;
                    }
                    state.metrics.on_connection_close();
                    if state.pipeline.active_connections() == 0 {
                        state.tcp_idle_notify.notify_waiters();
                    }
                });
            }
        }
    }
}

#[allow(clippy::too_many_lines)]
async fn run_worker_ctrl(
    stream: UnixStream,
    state: Arc<WorkerRuntimeState>,
    applier: Option<Arc<nozdormu_edge_agent::ClusterStateApplier>>,
    mut shutdown: watch::Receiver<bool>,
) {
    let (rd, mut wr) = stream.into_split();
    let (tx, mut rx) = tokio::sync::mpsc::channel::<WorkerToFrontMsg>(32);
    let wr_task = tokio::spawn(async move {
        while let Some(msg) = rx.recv().await {
            let Ok(mut line) = serde_json::to_string(&msg) else {
                break;
            };
            line.push('\n');
            if wr.write_all(line.as_bytes()).await.is_err() {
                break;
            }
        }
    });

    if let Some(app) = &applier {
        let deadline = tokio::time::Instant::now() + Duration::from_secs(2);
        while !state.status.connected.load(Ordering::Relaxed)
            && tokio::time::Instant::now() < deadline
        {
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
        let _ = app;
    }

    let watchhub_registered = if applier.is_some() {
        state.status.connected.load(Ordering::Relaxed)
    } else {
        true
    };
    let hello = WorkerToFrontMsg::Hello {
        incarnation: state.incarnation,
        data_sock: state
            .h3_dgram_paths
            .first()
            .and_then(|p| p.parent())
            .unwrap_or_else(|| std::path::Path::new("/tmp"))
            .join(format!("worker_{}_data.sock", state.incarnation)),
        h3_dgram_paths: state.h3_dgram_paths.clone(),
        ready: state.pipeline.is_data_plane_ready(),
        watchhub_registered,
        applied_rev: state.status.applied_rev.load(Ordering::Relaxed),
        cache_epoch: state.cache.active_cache_epoch(),
        binary_sha256: state.status.witness.lock().binary_sha256.clone(),
    };
    if tx.send(hello).await.is_err() {
        return;
    }

    let owner = nozdormu_edge_acme::AutoTlsSubsystem::dormant();
    let mut restore = tokio::time::interval(Duration::from_secs(1));
    let mut lines = TokioBufReader::new(rd).lines();
    loop {
        tokio::select! {
            biased;
            changed = shutdown.changed() => {
                if changed.is_err() || *shutdown.borrow() {
                    break;
                }
            }
            _ = restore.tick(), if state.auto_tls.is_some() && state.lease_epoch.load(Ordering::Acquire) > 0 && !state.sealed.load(Ordering::Acquire) && !owner.is_active() => {
                match owner.reconcile_fs(
                    state.auto_tls.as_ref(),
                    nozdormu_gateway_ir::GlobalFeatureMode::On,
                    Arc::clone(&state.tls_state),
                    state.listeners.clone(),
                ).await {
                    Ok(active) => state.status.feature_auto_tls_active.store(active, Ordering::Release),
                    Err(error) => tracing::warn!(%error, "worker waiting for certificate ownership"),
                }
            }
            next = lines.next_line() => {
                let Ok(Some(line)) = next else {
                    break;
                };
                let Ok(msg) = serde_json::from_str::<FrontToWorkerMsg>(&line) else {
                    continue;
                };
                match msg {
                    FrontToWorkerMsg::Prepare { op_id, lease_epoch, shard_bootstraps } => {
                        let mut seals = Vec::with_capacity(shard_bootstraps.len());
                        let mut endpoints = Vec::with_capacity(shard_bootstraps.len());
                        for bs in shard_bootstraps {
                            let idx = usize::from(bs.shard_id);
                            if let Some(worker_dgram) = state.h3_dgram_paths.get(idx)
                                && let Ok(srv_cfg) = build_quic_server_config_with_options(
                                    &state.tls_state,
                                    Some(bs.local_addr.ip()),
                                    state.h3_pqc_strict,
                                    state.h3_options,
                                )
                                && let Ok(ep) = worker_endpoint_ipc(
                                    worker_dgram,
                                    bs.front_dgram_path,
                                    bs.local_addr,
                                    bs.route_seed,
                                    srv_cfg,
                                )
                            {
                                let (seal_tx, seal_rx) = oneshot::channel();
                                let p = Arc::clone(&state.pipeline);
                                let drain = ServerDrainConfig {
                                    drain_timeout: state.drain_timeout,
                                };
                                let jh = tokio::spawn(serve_ipc_worker_endpoint(ep, p, seal_rx, drain));
                                seals.push(seal_tx);
                                endpoints.push(jh);
                            }
                        }
                        *state
                            .h3_seal_senders
                            .lock()
                            .unwrap_or_else(PoisonError::into_inner) = seals;
                        *state.h3_tasks.lock().await = endpoints;
                        let snap_v2: Option<EdgeClusterSnapshotV2> = if let Some(app) = &applier {
                            app.export_readonly_state().await
                        } else {
                            None
                        };
                        let ack = WorkerToFrontMsg::PrepareAck {
                            op_id,
                            lease_epoch,
                            incarnation: state.incarnation,
                            ready: state.pipeline.is_data_plane_ready(),
                            watchhub_registered,
                            snapshot_v2: snap_v2,
                        };
                        let _ = tx.send(ack).await;
                    }
                    FrontToWorkerMsg::Admit { op_id: _, lease_epoch } => {
                        let prev = state.lease_epoch.load(Ordering::Acquire);
                        if lease_epoch >= prev && !state.sealed.load(Ordering::Acquire) {
                            if let Some(l2_dir) = state.deferred_l2_dir.clone() {
                                let has_lock = state
                                    .l2_writer_lock
                                    .lock()
                                    .unwrap_or_else(PoisonError::into_inner)
                                    .is_some();
                                if !has_lock {
                                    let lock_path = l2_dir.join("l2_writer.lock");
                                    let acquired = tokio::task::spawn_blocking(move || {
                                        fs::create_dir_all(&l2_dir)?;
                                        let lock_file = fs::OpenOptions::new()
                                            .create(true)
                                            .truncate(false)
                                            .read(true)
                                            .write(true)
                                            .open(&lock_path)?;
                                        lock_file.lock()?;
                                        Ok::<_, std::io::Error>((l2_dir, lock_file))
                                    })
                                    .await;
                                    match acquired {
                                        Ok(Ok((dir, lock_file))) => {
                                            *state
                                                .l2_writer_lock
                                                .lock()
                                                .unwrap_or_else(PoisonError::into_inner) =
                                                Some(lock_file);
                                            if let Err(err) = state.cache.attach_l2(dir) {
                                                tracing::warn!(error = %err, "worker failed attaching L2 NVMe on Admit");
                                            } else if let Some(app) = &applier {
                                                let _ = state.cache.verify_or_reset_l2_epoch(
                                                    app.cache_epoch(),
                                                    app.earliest_valid_cache_epoch(),
                                                    true,
                                                );
                                            } else if let Some(l2) = state.cache.l2_store() {
                                                let ep = l2.cache_epoch();
                                                let _ = state
                                                    .cache
                                                    .verify_or_reset_l2_epoch(ep, 0, true);
                                            }
                                        }
                                        Ok(Err(err)) => {
                                            tracing::warn!(error = %err, "worker failed acquiring L2 writer flock on Admit");
                                        }
                                        Err(err) => {
                                            tracing::warn!(error = %err, "L2 writer flock task failed on Admit");
                                        }
                                    }
                                }
                            }
                            state.cache.set_draining_readonly(false);
                            state.status.draining_readonly.store(false, Ordering::Relaxed);
                            state.lease_epoch.store(lease_epoch, Ordering::Release);
                            state.status.lease_epoch.store(lease_epoch, Ordering::Relaxed);
                            state.admit_notify.notify_waiters();
                            if let Some(app) = &applier {
                                app.set_serving_listeners(&state.http_listeners, state.listeners.clone());
                            }
                        }
                    }
                    FrontToWorkerMsg::ReadonlySync { op_id, lease_epoch, snapshot_v2 } => {
                        state.cache.set_draining_readonly(true);
                        state.status.draining_readonly.store(true, Ordering::Relaxed);
                        if let Some(v2) = snapshot_v2
                            && let Some(app) = &applier
                        {
                            let _ = app.apply_readonly_sync(v2).await;
                        }
                        let l2_checkpoint_seq = match state.cache.detach_l2() {
                            Ok(seq) => seq,
                            Err(err) => {
                                tracing::warn!(error = %err, "worker failed flushing L2 checkpoint during ReadonlySync");
                                0
                            }
                        };
                        let _ = state
                            .l2_writer_lock
                            .lock()
                            .unwrap_or_else(PoisonError::into_inner)
                            .take();
                        let _ = tx.send(WorkerToFrontMsg::ReadonlySyncAck {
                            op_id,
                            lease_epoch,
                            incarnation: state.incarnation,
                            applied_rev: state.status.applied_rev.load(Ordering::Relaxed),
                            cache_epoch: state.cache.active_cache_epoch(),
                            l2_checkpoint_seq,
                        }).await;
                    }
                    FrontToWorkerMsg::Seal { op_id: _, lease_epoch } => {
                        if lease_epoch < state.lease_epoch.load(Ordering::Acquire) { continue; }
                        if let Some(app) = &applier {
                            app.set_serving_listeners(&[], nozdormu_edge_tls::ServingListeners::default());
                        }
                        owner.shutdown().await;
                        state.status.feature_auto_tls_active.store(false,Ordering::Release);
                        state.sealed.store(true, Ordering::Release);
                        state.cache.set_draining_readonly(true);
                        state.status.draining_readonly.store(true, Ordering::Relaxed);
                        let _ = state.cache.detach_l2();
                        let _ = state
                            .l2_writer_lock
                            .lock()
                            .unwrap_or_else(PoisonError::into_inner)
                            .take();
                        state.admit_notify.notify_waiters();
                        let seals: Vec<_> = state
                            .h3_seal_senders
                            .lock()
                            .unwrap_or_else(PoisonError::into_inner)
                            .drain(..)
                            .collect();
                        for s in seals {
                            let _ = s.send(());
                        }
                    }
                    FrontToWorkerMsg::Drain { op_id, lease_epoch, timeout_ms } => {
                        let budget = Duration::from_millis(timeout_ms.max(50));
                        let deadline = tokio::time::Instant::now() + budget;
                        while state.pipeline.active_connections() > 0 {
                            let rem = deadline.saturating_duration_since(tokio::time::Instant::now());
                            if rem.is_zero() {
                                break;
                            }
                            let _ = tokio::time::timeout(rem, state.tcp_idle_notify.notified()).await;
                        }
                        let h3_handles: Vec<_> = state.h3_tasks.lock().await.drain(..).collect();
                        let mut h3_idle = true;
                        for jh in h3_handles {
                            let rem = deadline.saturating_duration_since(tokio::time::Instant::now());
                            if !matches!(tokio::time::timeout(rem, jh).await, Ok(Ok(Ok(_)))) {
                                h3_idle = false;
                            }
                        }
                        let active = state.pipeline.active_connections();
                        let idle = active == 0 && h3_idle;
                        let _ = tx.send(WorkerToFrontMsg::DrainAck {
                            op_id,
                            lease_epoch,
                            incarnation: state.incarnation,
                            idle,
                            active_conns: active,
                        }).await;
                    }
                    FrontToWorkerMsg::Retire { op_id: _, lease_epoch: _ } => {
                        let _ = state.retired_tx.send(true);
                        break;
                    }
                    FrontToWorkerMsg::Reject { lease_epoch: _, reason } => {
                        tracing::warn!(incarnation = state.incarnation, reason = %reason, "worker rejected by Front");
                        let _ = state.retired_tx.send(true);
                        break;
                    }
                }
            }
        }
    }
    owner.shutdown().await;
    drop(tx);
    let _ = wr_task.await;
}

fn default_incarnation() -> u64 {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_nanos();
    u64::try_from(nanos & 0xFFFF_FFFF_FFFF_FFFF).unwrap_or(1) ^ u64::from(std::process::id())
}
