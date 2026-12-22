//! Edge runtime orchestrating standalone and cluster modes (`SO_REUSEPORT` listeners, TLS state,
//! upstream pools, cache engine, WAF pool, `EdgeAgent`, Prometheus `/metrics`, access logs, and
//! graceful drain).

use std::collections::HashSet;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use nozdormu_edge_agent::{
    AccessLogHandle, AccessLogWriter, AdminServerHandle, AgentStatus, EdgeAgent, EdgeAgentHandle,
    EdgeTelemetrySink, HubHttp01FallbackClient, MetricsRegistry, spawn_admin_server,
};
use nozdormu_edge_cache::CacheEngine;
use nozdormu_edge_h3::{bind_h3_endpoint_with_pqc, serve_h3_endpoint};
use nozdormu_edge_proxy::{
    Http01FallbackClient, ProxyPipeline, ProxyTelemetry, ServerDrainConfig, serve_http_listener,
    serve_https_listener,
};
use nozdormu_edge_rules::SiteGovernanceTable;
use nozdormu_edge_tls::{CertRoutingTable, SniCertRouter, TlsIngressState};
use nozdormu_edge_upstream::{UpstreamPoolManager, spawn_health_prober};
use nozdormu_edge_waf::{ChannelWafAuditSink, WafAuditSink, WafProfilePool, noop_audit_sink};
use tokio::sync::watch;
use tokio::task::JoinHandle;

use crate::config::{EdgeConfig, EdgeMode, EdgeRole};
use crate::error::EdgeError;
use crate::front::{FrontHandle, FrontRuntime};
use crate::socket::{bind_std_tcp_listener, bind_tcp_listener, bind_udp_socket};
use crate::worker::{WorkerHandle, WorkerRuntime};

/// Running edge server handle exposing bound addresses, subsystem accessors, and graceful drain.
pub struct EdgeServerHandle {
    http_addrs: Vec<SocketAddr>,
    https_addrs: Vec<SocketAddr>,
    h3_addrs: Vec<SocketAddr>,
    admin_addr: Option<SocketAddr>,
    pipeline: Option<Arc<ProxyPipeline>>,
    cache: Option<Arc<CacheEngine>>,
    waf_pool: Option<Arc<WafProfilePool>>,
    tls_state: Option<Arc<TlsIngressState>>,
    upstreams: Option<Arc<UpstreamPoolManager>>,
    metrics: Arc<MetricsRegistry>,
    agent: Option<EdgeAgentHandle>,
    admin: Option<AdminServerHandle>,
    access_log: Option<AccessLogHandle>,
    shutdown_tx: watch::Sender<bool>,
    tasks: Vec<JoinHandle<()>>,
    front: Option<FrontHandle>,
    worker: Option<WorkerHandle>,
}

impl std::fmt::Debug for EdgeServerHandle {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("EdgeServerHandle")
            .field("http_addrs", &self.http_addrs)
            .field("https_addrs", &self.https_addrs)
            .field("h3_addrs", &self.h3_addrs)
            .field("admin_addr", &self.admin_addr)
            .finish_non_exhaustive()
    }
}

impl EdgeServerHandle {
    /// Returns the actual bound HTTP listener socket addresses.
    #[must_use]
    pub fn http_addrs(&self) -> &[SocketAddr] {
        &self.http_addrs
    }

    /// Returns the actual bound HTTPS listener socket addresses.
    #[must_use]
    pub fn https_addrs(&self) -> &[SocketAddr] {
        &self.https_addrs
    }

    /// Returns the actual bound HTTP/3 UDP listener socket addresses.
    #[must_use]
    pub fn h3_addrs(&self) -> &[SocketAddr] {
        &self.h3_addrs
    }

    /// Returns the bound admin HTTP socket address (`/metrics` and `/healthz`), if enabled.
    #[must_use]
    pub const fn admin_addr(&self) -> Option<SocketAddr> {
        self.admin_addr
    }

    /// Returns the active [`ProxyPipeline`] (native or worker role).
    ///
    /// # Panics
    ///
    /// Panics only if called on a `--role front` handle that delegates traffic to workers.
    #[must_use]
    #[allow(clippy::expect_used)]
    pub fn pipeline(&self) -> &Arc<ProxyPipeline> {
        self.pipeline
            .as_ref()
            .expect("front role handle has no local ProxyPipeline")
    }

    /// Returns the active multi-tier [`CacheEngine`] (native or worker role).
    ///
    /// # Panics
    ///
    /// Panics only if called on a `--role front` handle.
    #[must_use]
    #[allow(clippy::expect_used)]
    pub fn cache(&self) -> &Arc<CacheEngine> {
        self.cache
            .as_ref()
            .expect("front role handle has no local CacheEngine")
    }

    /// Returns the shared content-hashed [`WafProfilePool`].
    ///
    /// # Panics
    ///
    /// Panics only if called on a `--role front` handle.
    #[must_use]
    #[allow(clippy::expect_used)]
    pub fn waf_pool(&self) -> &Arc<WafProfilePool> {
        self.waf_pool
            .as_ref()
            .expect("front role handle has no local WafProfilePool")
    }

    /// Returns the active [`TlsIngressState`].
    ///
    /// # Panics
    ///
    /// Panics only if called on a `--role front` handle.
    #[must_use]
    #[allow(clippy::expect_used)]
    pub fn tls_state(&self) -> &Arc<TlsIngressState> {
        self.tls_state
            .as_ref()
            .expect("front role handle has no local TlsIngressState")
    }

    /// Returns the active [`UpstreamPoolManager`].
    ///
    /// # Panics
    ///
    /// Panics only if called on a `--role front` handle.
    #[must_use]
    #[allow(clippy::expect_used)]
    pub fn upstreams(&self) -> &Arc<UpstreamPoolManager> {
        self.upstreams
            .as_ref()
            .expect("front role handle has no local UpstreamPoolManager")
    }

    /// Returns the lock-free Prometheus [`MetricsRegistry`].
    #[must_use]
    pub fn metrics(&self) -> &Arc<MetricsRegistry> {
        &self.metrics
    }

    /// Returns the cluster [`EdgeAgentHandle`] when running in `--mode cluster`.
    #[must_use]
    pub const fn agent(&self) -> Option<&EdgeAgentHandle> {
        self.agent.as_ref()
    }

    /// Resolves when a `--role worker` receives `Retire` from `Front` (pending forever otherwise).
    pub async fn wait_retired(&self) {
        if let Some(worker) = &self.worker {
            worker.wait_retired().await;
        } else {
            std::future::pending::<()>().await;
        }
    }

    /// Triggers graceful drain across all listeners, shuts down `EdgeAgent` & admin server,
    /// flushes queued access logs & L2 cache checkpoints, and releases ACME challenge leases.
    pub async fn shutdown(mut self) {
        if let Some(front) = self.front.take() {
            front.shutdown().await;
            return;
        }
        if let Some(worker) = self.worker.take() {
            worker.shutdown().await;
            return;
        }
        let _ = self.shutdown_tx.send(true);
        for task in self.tasks.drain(..) {
            if let Err(err) = task.await {
                tracing::warn!(error = %err, "edge runtime task terminated abnormally");
            }
        }
        if let Some(admin) = self.admin.take() {
            admin.shutdown().await;
        }
        if let Some(agent) = self.agent.take() {
            agent.shutdown().await;
        }
        if let Some(access_log) = self.access_log.take() {
            access_log.shutdown().await;
        }
        if let Some(cache) = &self.cache
            && let Err(err) = cache.flush_and_checkpoint()
        {
            tracing::warn!(error = %err, "failed to flush L2 cache checkpoints on graceful drain");
        }
        if let Some(tls_state) = &self.tls_state {
            tls_state.shutdown().await;
        }
    }
}

/// Builder and runner for standalone and cluster `nozdormu-edge` instances.
#[derive(Debug)]
pub struct EdgeRuntime;

impl EdgeRuntime {
    /// Starts a standalone `nozdormu-edge` instance inside the current Tokio runtime.
    ///
    /// # Errors
    ///
    /// Returns [`EdgeError`] if config validation, TLS setup, or socket binding fails, or if
    /// `config.mode` is [`EdgeMode::Cluster`] (use [`EdgeRuntime::start_async`] for cluster mode).
    pub fn start(config: &EdgeConfig) -> Result<EdgeServerHandle, EdgeError> {
        Self::start_with_waf_sink(config, noop_audit_sink())
    }

    /// Starts a standalone `nozdormu-edge` instance with an explicit [`WafAuditSink`].
    ///
    /// # Errors
    ///
    /// Returns [`EdgeError`] if config validation, WAF compilation, TLS setup, or socket binding
    /// fails.
    pub fn start_with_waf_sink(
        config: &EdgeConfig,
        waf_audit_sink: Arc<dyn WafAuditSink>,
    ) -> Result<EdgeServerHandle, EdgeError> {
        let compiled = config.validate_and_compile()?;
        let upstreams = Arc::new(UpstreamPoolManager::from_configs(
            &compiled.upstream_configs,
        )?);
        let sni_router = Arc::new(SniCertRouter::with_table(compiled.cert_table));
        let tls_state = Arc::new(TlsIngressState::new_with_pqc(
            sni_router,
            config.tls.pqc_strict,
        )?);
        let cache = Arc::new(CacheEngine::open(config.cache.to_cache_config())?);
        let waf_pool = Arc::new(WafProfilePool::new());
        waf_pool.reload_profiles_sync(&compiled.waf_profiles)?;

        let metrics = Arc::new(MetricsRegistry::new());
        let (access_log_writer, access_log_handle) =
            match config.access_log.to_access_log_config()? {
                Some(cfg) => {
                    let (w, h) = AccessLogWriter::spawn(&cfg)?;
                    (Some(w), Some(h))
                }
                None => (None, None),
            };
        let telemetry: Arc<dyn ProxyTelemetry> = Arc::new(EdgeTelemetrySink::new(
            Arc::clone(&metrics),
            access_log_writer,
        ));

        let pipeline = Arc::new(
            ProxyPipeline::new(Arc::clone(&upstreams), tls_state.http01_responder().clone())
                .with_cache(Arc::clone(&cache))
                .with_skip_waf_on_cache_hit(config.cache.skip_waf_on_cache_hit)
                .with_governance(Arc::new(compiled.governance_table))
                .with_waf_pool(Arc::clone(&waf_pool))
                .with_waf_audit_sink(waf_audit_sink)
                .with_waf_spool_config(config.waf_spool.clone())
                .with_telemetry(telemetry),
        );
        pipeline.reload_sites(compiled.site_table);

        let (shutdown_tx, _shutdown_rx, plain_addrs, tls_addrs, h3_addrs, tasks) =
            spawn_listeners_and_workers(config, &pipeline, &tls_state, &cache, &upstreams)?;

        Ok(EdgeServerHandle {
            http_addrs: plain_addrs,
            https_addrs: tls_addrs,
            h3_addrs,
            admin_addr: None,
            pipeline: Some(pipeline),
            cache: Some(cache),
            waf_pool: Some(waf_pool),
            tls_state: Some(tls_state),
            upstreams: Some(upstreams),
            metrics,
            agent: None,
            admin: None,
            access_log: access_log_handle,
            shutdown_tx,
            tasks,
            front: None,
            worker: None,
        })
    }

    /// Starts `nozdormu-edge` asynchronously in either [`EdgeMode::Standalone`] or
    /// [`EdgeMode::Cluster`], respecting [`EdgeRole`] (`Native`, `Front`, or `Worker`).
    ///
    /// # Errors
    ///
    /// Returns [`EdgeError`] if configuration, enrollment, encrypted snapshot recovery, TLS, or
    /// listener setup fails.
    pub async fn start_async(config: &EdgeConfig) -> Result<EdgeServerHandle, EdgeError> {
        match config.role {
            EdgeRole::Front => {
                let front = FrontRuntime::start_async(config).await?;
                let (shutdown_tx, _) = watch::channel(false);
                return Ok(EdgeServerHandle {
                    http_addrs: front.http_addrs().to_vec(),
                    https_addrs: front.https_addrs().to_vec(),
                    h3_addrs: front.h3_addrs().to_vec(),
                    admin_addr: front.admin_addr(),
                    pipeline: None,
                    cache: None,
                    waf_pool: None,
                    tls_state: None,
                    upstreams: None,
                    metrics: Arc::new(MetricsRegistry::new()),
                    agent: None,
                    admin: None,
                    access_log: None,
                    shutdown_tx,
                    tasks: Vec::new(),
                    front: Some(front),
                    worker: None,
                });
            }
            EdgeRole::Worker => {
                let worker = WorkerRuntime::start_async(config).await?;
                let (shutdown_tx, _) = watch::channel(false);
                return Ok(EdgeServerHandle {
                    http_addrs: Vec::new(),
                    https_addrs: Vec::new(),
                    h3_addrs: Vec::new(),
                    admin_addr: worker.admin_addr(),
                    pipeline: None,
                    cache: None,
                    waf_pool: None,
                    tls_state: None,
                    upstreams: None,
                    metrics: Arc::new(MetricsRegistry::new()),
                    agent: None,
                    admin: None,
                    access_log: None,
                    shutdown_tx,
                    tasks: Vec::new(),
                    front: None,
                    worker: Some(worker),
                });
            }
            EdgeRole::Native => {}
        }

        match config.mode {
            EdgeMode::Standalone => {
                let mut handle = Self::start(config)?;
                if let Some(admin_cfg) = config.admin.to_admin_server_config() {
                    let admin_handle = spawn_admin_server(
                        admin_cfg,
                        Arc::clone(&handle.metrics),
                        Arc::new(AgentStatus::default()),
                    )
                    .await?;
                    handle.admin_addr = Some(admin_handle.listen_addr());
                    handle.admin = Some(admin_handle);
                }
                Ok(handle)
            }
            EdgeMode::Cluster => Self::start_cluster(config).await,
        }
    }

    async fn start_cluster(config: &EdgeConfig) -> Result<EdgeServerHandle, EdgeError> {
        let (agent_cfg, fallback_cert) = config.validate_cluster()?;
        let cluster_cfg = config
            .cluster
            .as_ref()
            .ok_or_else(|| EdgeError::Config("missing `[cluster]` section".to_owned()))?;

        let upstreams = Arc::new(UpstreamPoolManager::new());
        let mut cert_table = CertRoutingTable::new().with_fallback(fallback_cert);
        for extra_fb in config.load_fallback_certs()? {
            cert_table.insert_fallback(extra_fb);
        }
        let sni_router = Arc::new(SniCertRouter::with_table(cert_table));
        let tls_state = Arc::new(TlsIngressState::new_with_pqc(
            sni_router,
            config.tls.pqc_strict,
        )?);
        let mut cache_cfg = config.cache.to_cache_config();
        cache_cfg.enforce_l2_epoch_proof = true;
        let cache = Arc::new(CacheEngine::open(cache_cfg)?);
        let waf_pool = Arc::new(WafProfilePool::new());
        let governance = Arc::new(SiteGovernanceTable::new());

        let metrics = Arc::new(MetricsRegistry::new());
        let (access_log_writer, access_log_handle) =
            match config.access_log.to_access_log_config()? {
                Some(cfg) => {
                    let (w, h) = AccessLogWriter::spawn(&cfg)?;
                    (Some(w), Some(h))
                }
                None => (None, None),
            };
        let telemetry: Arc<dyn ProxyTelemetry> = Arc::new(EdgeTelemetrySink::new(
            Arc::clone(&metrics),
            access_log_writer,
        ));

        let (waf_sink, waf_audit_rx) = ChannelWafAuditSink::bounded(4096);
        let waf_audit_sink: Arc<dyn WafAuditSink> = Arc::new(waf_sink);

        let mut pipeline_builder =
            ProxyPipeline::new(Arc::clone(&upstreams), tls_state.http01_responder().clone())
                .with_cache(Arc::clone(&cache))
                .with_skip_waf_on_cache_hit(config.cache.skip_waf_on_cache_hit)
                .with_governance(governance)
                .with_waf_pool(Arc::clone(&waf_pool))
                .with_waf_audit_sink(waf_audit_sink)
                .with_waf_spool_config(config.waf_spool.clone())
                .with_telemetry(telemetry);

        if let Some(fallback_url) = &cluster_cfg.http01_fallback_url {
            let ca_pem = cluster_cfg.resolve_ctrl_ca_pem()?;
            let client: Arc<dyn Http01FallbackClient> = Arc::new(HubHttp01FallbackClient::new(
                fallback_url,
                ca_pem.as_deref(),
            )?);
            pipeline_builder = pipeline_builder.with_http01_fallback(client);
        }

        let pipeline = Arc::new(pipeline_builder);

        let agent_handle = EdgeAgent::start(
            agent_cfg,
            Arc::clone(&tls_state),
            Arc::clone(&upstreams),
            Arc::clone(&pipeline),
            Arc::clone(&waf_pool),
            Arc::clone(&cache),
            Arc::clone(&metrics),
            waf_audit_rx,
        )
        .await?;

        let (admin_addr, admin_handle) = match config.admin.to_admin_server_config() {
            Some(admin_cfg) => {
                let h = spawn_admin_server(
                    admin_cfg,
                    Arc::clone(&metrics),
                    Arc::clone(agent_handle.status()),
                )
                .await?;
                (Some(h.listen_addr()), Some(h))
            }
            None => (None, None),
        };

        let (shutdown_tx, _shutdown_rx, plain_addrs, tls_addrs, h3_addrs, tasks) =
            spawn_listeners_and_workers(config, &pipeline, &tls_state, &cache, &upstreams)?;

        Ok(EdgeServerHandle {
            http_addrs: plain_addrs,
            https_addrs: tls_addrs,
            h3_addrs,
            admin_addr,
            pipeline: Some(pipeline),
            cache: Some(cache),
            waf_pool: Some(waf_pool),
            tls_state: Some(tls_state),
            upstreams: Some(upstreams),
            metrics,
            agent: Some(agent_handle),
            admin: admin_handle,
            access_log: access_log_handle,
            shutdown_tx,
            tasks,
            front: None,
            worker: None,
        })
    }
}

type ListenerSpawnTuple = (
    watch::Sender<bool>,
    watch::Receiver<bool>,
    Vec<SocketAddr>,
    Vec<SocketAddr>,
    Vec<SocketAddr>,
    Vec<JoinHandle<()>>,
);

#[allow(clippy::too_many_lines)]
fn spawn_listeners_and_workers(
    config: &EdgeConfig,
    pipeline: &Arc<ProxyPipeline>,
    tls_state: &Arc<TlsIngressState>,
    cache: &Arc<CacheEngine>,
    upstreams: &Arc<UpstreamPoolManager>,
) -> Result<ListenerSpawnTuple, EdgeError> {
    let (shutdown_tx, shutdown_rx) = watch::channel(false);
    let drain = ServerDrainConfig {
        drain_timeout: Duration::from_secs(config.drain_timeout_secs.max(1)),
    };

    let shards = config.listeners_per_addr.max(1);
    let mut plain_addrs = Vec::new();
    let mut tls_addrs = Vec::new();
    let mut h3_addrs = Vec::new();
    let mut self_endpoints = HashSet::new();
    let mut tasks = Vec::new();

    let use_dedicated_io = config.reuse_port
        && shards > 1
        && (!config.listeners.http.is_empty() || !config.listeners.https.is_empty());

    if use_dedicated_io {
        let mut worker_http: Vec<Vec<std::net::TcpListener>> =
            (0..shards).map(|_| Vec::new()).collect();
        let mut worker_https: Vec<Vec<std::net::TcpListener>> =
            (0..shards).map(|_| Vec::new()).collect();

        for &addr in &config.listeners.http {
            let primary = bind_std_tcp_listener(addr, true)?;
            let bound_addr = primary.local_addr()?;
            plain_addrs.push(bound_addr);
            self_endpoints.insert(bound_addr.to_string());
            worker_http[0].push(primary);
            for slot in worker_http.iter_mut().skip(1) {
                slot.push(bind_std_tcp_listener(bound_addr, true)?);
            }
        }

        for &addr in &config.listeners.https {
            let primary = bind_std_tcp_listener(addr, true)?;
            let bound_addr = primary.local_addr()?;
            tls_addrs.push(bound_addr);
            self_endpoints.insert(bound_addr.to_string());
            worker_https[0].push(primary);
            for slot in worker_https.iter_mut().skip(1) {
                slot.push(bind_std_tcp_listener(bound_addr, true)?);
            }
        }

        for (worker_idx, (http_listeners, https_listeners)) in worker_http
            .into_iter()
            .zip(worker_https)
            .enumerate()
        {
            let p = Arc::clone(pipeline);
            let t = Arc::clone(tls_state);
            let rx = shutdown_rx.clone();
            let join_handle = std::thread::Builder::new()
                .name(format!("nozdormu-io-{worker_idx}"))
                .spawn(move || {
                    let rt = match tokio::runtime::Builder::new_current_thread()
                        .max_blocking_threads(4)
                        .enable_all()
                        .build()
                    {
                        Ok(rt) => rt,
                        Err(err) => {
                            tracing::error!(
                                error = %err,
                                worker_idx,
                                "failed to build dedicated IO worker runtime"
                            );
                            return;
                        }
                    };
                    rt.block_on(async move {
                        let mut local_tasks =
                            Vec::with_capacity(http_listeners.len() + https_listeners.len());
                        for std_listener in http_listeners {
                            match tokio::net::TcpListener::from_std(std_listener) {
                                Ok(listener) => {
                                    let p_l = Arc::clone(&p);
                                    let rx_l = rx.clone();
                                    local_tasks.push(tokio::spawn(async move {
                                        serve_http_listener(listener, p_l, rx_l, drain).await;
                                    }));
                                }
                                Err(err) => {
                                    tracing::error!(
                                        error = %err,
                                        worker_idx,
                                        "failed to register HTTP listener on IO worker"
                                    );
                                }
                            }
                        }
                        for std_listener in https_listeners {
                            match tokio::net::TcpListener::from_std(std_listener) {
                                Ok(listener) => {
                                    let t_l = Arc::clone(&t);
                                    let p_l = Arc::clone(&p);
                                    let rx_l = rx.clone();
                                    local_tasks.push(tokio::spawn(async move {
                                        serve_https_listener(listener, t_l, p_l, rx_l, drain).await;
                                    }));
                                }
                                Err(err) => {
                                    tracing::error!(
                                        error = %err,
                                        worker_idx,
                                        "failed to register HTTPS listener on IO worker"
                                    );
                                }
                            }
                        }
                        for task in local_tasks {
                            let _ = task.await;
                        }
                        nozdormu_edge_upstream::clear_thread_local_h1_pool();
                    });
                })?;

            tasks.push(tokio::task::spawn_blocking(move || {
                let _ = join_handle.join();
            }));
        }
    } else {
        for &addr in &config.listeners.http {
            let primary = bind_tcp_listener(addr, config.reuse_port)?;
            let bound_addr = primary.local_addr()?;
            plain_addrs.push(bound_addr);
            self_endpoints.insert(bound_addr.to_string());

            let mut listeners = Vec::with_capacity(shards);
            listeners.push(primary);
            if config.reuse_port && shards > 1 {
                for _ in 1..shards {
                    listeners.push(bind_tcp_listener(bound_addr, true)?);
                }
            }

            for listener in listeners {
                let p = Arc::clone(pipeline);
                let rx = shutdown_rx.clone();
                tasks.push(tokio::spawn(async move {
                    serve_http_listener(listener, p, rx, drain).await;
                }));
            }
        }

        for &addr in &config.listeners.https {
            let primary = bind_tcp_listener(addr, config.reuse_port)?;
            let bound_addr = primary.local_addr()?;
            tls_addrs.push(bound_addr);
            self_endpoints.insert(bound_addr.to_string());

            let mut listeners = Vec::with_capacity(shards);
            listeners.push(primary);
            if config.reuse_port && shards > 1 {
                for _ in 1..shards {
                    listeners.push(bind_tcp_listener(bound_addr, true)?);
                }
            }

            for listener in listeners {
                let t = Arc::clone(tls_state);
                let p = Arc::clone(pipeline);
                let rx = shutdown_rx.clone();
                tasks.push(tokio::spawn(async move {
                    serve_https_listener(listener, t, p, rx, drain).await;
                }));
            }
        }
    }

    for &addr in &config.h3_listen_addrs {
        let primary = bind_udp_socket(addr, config.reuse_port)?;
        let bound_addr = primary.local_addr()?;
        h3_addrs.push(bound_addr);

        let mut sockets = Vec::with_capacity(shards);
        sockets.push(primary);
        if config.reuse_port && shards > 1 {
            for _ in 1..shards {
                sockets.push(bind_udp_socket(bound_addr, true)?);
            }
        }

        for socket in sockets {
            let endpoint = bind_h3_endpoint_with_pqc(socket, tls_state, config.h3_pqc_strict)?;
            let p = Arc::clone(pipeline);
            let rx = shutdown_rx.clone();
            tasks.push(tokio::spawn(async move {
                serve_h3_endpoint(endpoint, p, rx, drain).await;
            }));
        }
    }

    pipeline.set_h3_alt_svc_port(h3_addrs.first().map(SocketAddr::port));
    pipeline.set_self_endpoints(self_endpoints);
    if let Some(prefetch_handle) =
        cache.start_prefetch_worker(pipeline.prefetch_fetcher(), shutdown_rx.clone())
    {
        tasks.push(prefetch_handle);
    }
    tasks.push(spawn_health_prober(
        Arc::clone(upstreams),
        shutdown_rx.clone(),
    ));

    Ok((
        shutdown_tx,
        shutdown_rx,
        plain_addrs,
        tls_addrs,
        h3_addrs,
        tasks,
    ))
}
