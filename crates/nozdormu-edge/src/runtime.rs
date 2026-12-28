//! Edge runtime orchestrating standalone and cluster modes (`SO_REUSEPORT` listeners, TLS state,
//! upstream pools, cache engine, WAF pool, `EdgeAgent`, Prometheus `/metrics`, access logs, and
//! graceful drain).

use std::collections::HashSet;
use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::Duration;

use nozdormu_edge_acme::AutoTlsSubsystem;
use nozdormu_edge_agent::{
    AccessLogHandle, AccessLogWriter, AdminServerHandle, AgentStatus, EdgeAgent, EdgeAgentHandle,
    EdgeMeshAgentBridge, EdgeTelemetrySink, HubHttp01FallbackClient, MetricsRegistry,
    spawn_admin_server,
};
use nozdormu_edge_cache::{CacheEngine, CacheSubsystem};
use nozdormu_edge_h3::{bind_h3_endpoint_with_options, serve_h3_endpoint};
use nozdormu_edge_proxy::{
    Http01FallbackClient, ProxyPipeline, ProxyTelemetry, ServerDrainConfig,
    serve_http_listener_with_tuning, serve_https_listener_with_tuning,
};
use nozdormu_edge_rules::SiteGovernanceTable;
use nozdormu_edge_tls::{CertRoutingTable, SniCertRouter, TlsIngressState};
use nozdormu_edge_upstream::{MeshTerminalL7Handler, UpstreamPoolManager, spawn_health_prober};
use nozdormu_edge_waf::{
    ChannelWafAuditSink, WafAuditSink, WafProfilePool, WafSubsystem, noop_audit_sink,
};
use nozdormu_gateway_file::{FileWatchHandle, FileWatchOptions, FileWatchProvider};
use nozdormu_gateway_ir::{
    ClientMtlsSpec, GatewayFeatureDefaults, GlobalFeatureMode, ListenerId, ListenerProtocol,
    ListenerSpec, TlsMode,
};
use nozdormu_gateway_l4::ListenerManager;
use nozdormu_mesh_te::{
    MeshEngineState, MeshProbeHandle, MeshQuicRelay, MeshRelayTlsConfig, OriginLegEdgeV1,
    spawn_mesh_probe_runtime,
};
use nozdormu_proto::{MeshNodeTelemetryDto, MeshRosterPayloadV1, NodeId, WafMode};
use tokio::sync::{mpsc, watch};
use tokio::task::JoinHandle;
use zeroize::Zeroizing;

use crate::applier::GatewayApplier;

use crate::config::{EdgeConfig, EdgeMode, EdgeRole, MeshConfig};
use crate::error::EdgeError;
use crate::front::{FrontHandle, FrontRuntime};
use crate::socket::{bind_std_tcp_listener, bind_tcp_listener, bind_udp_socket_with_buf};
use crate::worker::{WorkerHandle, WorkerRuntime};

/// Running edge server handle exposing bound addresses, subsystem accessors, and graceful drain.
pub struct EdgeServerHandle {
    http_addrs: Vec<SocketAddr>,
    https_addrs: Vec<SocketAddr>,
    h3_addrs: Vec<SocketAddr>,
    admin_addr: Option<SocketAddr>,
    pipeline: Option<Arc<ProxyPipeline>>,
    cache_subsystem: Option<Arc<CacheSubsystem>>,
    waf_subsystem: Option<Arc<WafSubsystem>>,
    auto_tls: Option<Arc<AutoTlsSubsystem>>,
    listener_manager: Option<Arc<ListenerManager>>,
    file_watch: Option<FileWatchHandle>,
    kube_provider: Option<nozdormu_gateway_k8s::KubeProviderHandle>,
    tls_state: Option<Arc<TlsIngressState>>,
    upstreams: Option<Arc<UpstreamPoolManager>>,
    metrics: Arc<MetricsRegistry>,
    admin_status: Arc<AgentStatus>,
    agent: Option<EdgeAgentHandle>,
    admin: Option<AdminServerHandle>,
    access_log: Option<AccessLogHandle>,
    shutdown_tx: watch::Sender<bool>,
    tasks: Vec<JoinHandle<()>>,
    front: Option<FrontHandle>,
    worker: Option<WorkerHandle>,
    mesh: Option<MeshRuntimeBundle>,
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
    /// Panics if called on a `--role front` handle or when the cache subsystem is dormant.
    #[must_use]
    #[allow(clippy::expect_used)]
    pub fn cache(&self) -> Arc<CacheEngine> {
        self.try_cache()
            .expect("cache engine is dormant or handle has no local CacheEngine")
    }

    /// Returns the active [`CacheEngine`] if initialized, or `None` when dormant / front role.
    #[must_use]
    pub fn try_cache(&self) -> Option<Arc<CacheEngine>> {
        self.cache_subsystem.as_ref().and_then(|s| s.current())
    }

    /// Returns the lazy [`CacheSubsystem`] handle when available.
    #[must_use]
    pub const fn cache_subsystem(&self) -> Option<&Arc<CacheSubsystem>> {
        self.cache_subsystem.as_ref()
    }

    /// Returns the shared content-hashed [`WafProfilePool`].
    ///
    /// # Panics
    ///
    /// Panics if called on a `--role front` handle or when the WAF subsystem is dormant.
    #[must_use]
    #[allow(clippy::expect_used)]
    pub fn waf_pool(&self) -> Arc<WafProfilePool> {
        self.try_waf_pool()
            .expect("WAF pool is dormant or handle has no local WafProfilePool")
    }

    /// Returns the active [`WafProfilePool`] if initialized, or `None` when dormant / front role.
    #[must_use]
    pub fn try_waf_pool(&self) -> Option<Arc<WafProfilePool>> {
        self.waf_subsystem.as_ref().and_then(|s| s.current())
    }

    /// Returns the lazy [`WafSubsystem`] handle when available.
    #[must_use]
    pub const fn waf_subsystem(&self) -> Option<&Arc<WafSubsystem>> {
        self.waf_subsystem.as_ref()
    }

    /// Returns the lazy embedded `lers-core` [`AutoTlsSubsystem`] handle when available.
    #[must_use]
    pub const fn auto_tls_subsystem(&self) -> Option<&Arc<AutoTlsSubsystem>> {
        self.auto_tls.as_ref()
    }

    /// Returns the dynamic [`ListenerManager`] when running in `file-watch` (or K8s) mode.
    #[must_use]
    pub const fn listener_manager(&self) -> Option<&Arc<ListenerManager>> {
        self.listener_manager.as_ref()
    }

    /// Returns the [`FileWatchHandle`] when running in `--mode file-watch`.
    #[must_use]
    pub const fn file_watch(&self) -> Option<&FileWatchHandle> {
        self.file_watch.as_ref()
    }

    /// Returns all dynamic listener addresses bound by [`ListenerManager`].
    pub async fn bound_listeners(
        &self,
    ) -> Vec<(
        nozdormu_gateway_ir::ListenerId,
        nozdormu_gateway_ir::ListenerProtocol,
        SocketAddr,
    )> {
        if let Some(lm) = &self.listener_manager {
            lm.bound_listeners().await
        } else {
            Vec::new()
        }
    }

    /// Returns the shared [`AgentStatus`] backing `/healthz` and `/readyz`.
    #[must_use]
    pub fn admin_status(&self) -> &Arc<AgentStatus> {
        &self.admin_status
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

    /// Returns the running directional mesh engine when `[mesh].enabled = true`.
    #[must_use]
    pub fn mesh_engine(&self) -> Option<&Arc<MeshEngineState>> {
        self.mesh.as_ref().map(|m| &m.engine)
    }

    /// Returns the running mTLS QUIC mesh relay when `[mesh].enabled = true` with TLS credentials.
    #[must_use]
    pub fn mesh_relay(&self) -> Option<&MeshQuicRelay> {
        self.mesh.as_ref().and_then(|m| m.relay.as_ref())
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
        self.admin_status
            .shutting_down
            .store(true, Ordering::Release);
        if let Some(front) = self.front.take() {
            front.shutdown().await;
            return;
        }
        if let Some(worker) = self.worker.take() {
            worker.shutdown().await;
            return;
        }
        let _ = self.shutdown_tx.send(true);
        if let Some(fw) = self.file_watch.take() {
            fw.join().await;
        }
        if let Some(kp) = self.kube_provider.take() {
            kp.join().await;
        }
        if let Some(lm) = &self.listener_manager {
            lm.shutdown_all().await;
        }
        for task in self.tasks.drain(..) {
            if let Err(err) = task.await {
                tracing::warn!(error = %err, "edge runtime task terminated abnormally");
            }
        }
        if let Some(auto_tls) = &self.auto_tls {
            auto_tls.shutdown().await;
        }
        if let Some(admin) = self.admin.take() {
            admin.shutdown().await;
        }
        if let Some(agent) = self.agent.take() {
            agent.shutdown().await;
        }
        if let Some(mesh) = self.mesh.take() {
            mesh.shutdown().await;
        }
        if let Some(access_log) = self.access_log.take() {
            access_log.shutdown().await;
        }
        if let Some(cache_subsystem) = &self.cache_subsystem {
            cache_subsystem.shutdown().await;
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
    #[allow(clippy::too_many_lines)]
    pub fn start_with_waf_sink(
        config: &EdgeConfig,
        waf_audit_sink: Arc<dyn WafAuditSink>,
    ) -> Result<EdgeServerHandle, EdgeError> {
        let compiled = config.validate_and_compile()?;
        let upstreams = Arc::new(UpstreamPoolManager::from_configs(
            &compiled.upstream_configs,
        )?);
        upstreams.set_transport_tuning(config.ingress_transport_tuning());
        let sni_router = Arc::new(SniCertRouter::with_table(compiled.cert_table));
        let tls_state = Arc::new(TlsIngressState::new_with_pqc(
            sni_router,
            config.tls.pqc_strict,
        )?);
        let sites_list = compiled.site_table.all_sites();
        let need_cache_l1 = config.cache.enabled
            && config.features.cache_l1.allows_activation()
            && (config.features.cache_l1 == GlobalFeatureMode::On
                || sites_list.iter().any(|s| s.cache_policy.enabled));
        let need_cache_l2 = need_cache_l1
            && config.features.cache_l2_nvme.allows_activation()
            && config.cache.cache_dir.is_some();

        let base_cache_cfg = config.cache.to_cache_config();
        let cache_subsystem = if need_cache_l1 {
            let mut open_cfg = base_cache_cfg;
            open_cfg.enabled = true;
            if !need_cache_l2 {
                open_cfg.cache_dir = None;
            }
            let cache = Arc::new(CacheEngine::open(open_cfg)?);
            Arc::new(CacheSubsystem::from_active(cache))
        } else {
            Arc::new(CacheSubsystem::dormant(base_cache_cfg))
        };

        let need_waf = config.features.waf.allows_activation()
            && (!compiled.waf_profiles.is_empty()
                || sites_list
                    .iter()
                    .any(|s| s.waf.mode != WafMode::Off && s.waf.profile_id.is_some()));
        let waf_subsystem = if need_waf {
            let waf_pool = Arc::new(WafProfilePool::new());
            waf_pool.reload_profiles_sync(&compiled.waf_profiles)?;
            Arc::new(WafSubsystem::from_pool(waf_pool))
        } else {
            Arc::new(WafSubsystem::dormant())
        };

        let metrics = Arc::new(MetricsRegistry::new());
        metrics.set_h3_congestion_algo(config.h3_congestion.as_str());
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
                .with_tls_router(Arc::clone(tls_state.sni_router()))
                .with_global_features(config.features.clone())
                .with_cache_subsystem(Arc::clone(&cache_subsystem))
                .with_skip_waf_on_cache_hit(config.cache.skip_waf_on_cache_hit)
                .with_governance(Arc::new(compiled.governance_table))
                .with_waf_subsystem(Arc::clone(&waf_subsystem))
                .with_waf_audit_sink(waf_audit_sink)
                .with_waf_spool_config(config.waf_spool.clone())
                .with_telemetry(telemetry),
        );
        pipeline.reload_sites(compiled.site_table);

        let admin_status = Arc::new(AgentStatus::default());
        sync_status_feature_flags(&admin_status, &pipeline, &cache_subsystem, &waf_subsystem);

        let (shutdown_tx, _shutdown_rx, plain_addrs, tls_addrs, h3_addrs, tasks) =
            spawn_listeners_and_workers(
                config,
                &pipeline,
                &tls_state,
                &cache_subsystem,
                &upstreams,
            )?;

        let auto_tls = compiled
            .auto_tls
            .as_ref()
            .map(|spec| AutoTlsSubsystem::start_local(spec, &tls_state).map(Arc::new))
            .transpose()?;
        admin_status
            .feature_auto_tls_active
            .store(auto_tls.is_some(), Ordering::Release);
        Ok(EdgeServerHandle {
            http_addrs: plain_addrs,
            https_addrs: tls_addrs,
            h3_addrs,
            admin_addr: None,
            pipeline: Some(pipeline),
            cache_subsystem: Some(cache_subsystem),
            waf_subsystem: Some(waf_subsystem),
            auto_tls,
            listener_manager: None,
            file_watch: None,
            kube_provider: None,
            tls_state: Some(tls_state),
            upstreams: Some(upstreams),
            metrics,
            admin_status,
            agent: None,
            admin: None,
            access_log: access_log_handle,
            shutdown_tx,
            tasks,
            front: None,
            worker: None,
            mesh: None,
        })
    }

    /// Starts `nozdormu-edge` asynchronously in either [`EdgeMode::Standalone`] or
    /// [`EdgeMode::Cluster`], respecting [`EdgeRole`] (`Native`, `Front`, or `Worker`).
    ///
    /// # Errors
    ///
    /// Returns [`EdgeError`] if configuration, enrollment, encrypted snapshot recovery, TLS, or
    /// listener setup fails.
    #[allow(clippy::too_many_lines)]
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
                    cache_subsystem: None,
                    waf_subsystem: None,
                    auto_tls: None,
                    listener_manager: None,
                    file_watch: None,
                    kube_provider: None,
                    tls_state: None,
                    upstreams: None,
                    metrics: Arc::new(MetricsRegistry::new()),
                    admin_status: Arc::new(AgentStatus::default()),
                    agent: None,
                    admin: None,
                    access_log: None,
                    shutdown_tx,
                    tasks: Vec::new(),
                    front: Some(front),
                    worker: None,
                    mesh: None,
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
                    cache_subsystem: None,
                    waf_subsystem: None,
                    auto_tls: None,
                    listener_manager: None,
                    file_watch: None,
                    kube_provider: None,
                    tls_state: None,
                    upstreams: None,
                    metrics: Arc::new(MetricsRegistry::new()),
                    admin_status: Arc::new(AgentStatus::default()),
                    agent: None,
                    admin: None,
                    access_log: None,
                    shutdown_tx,
                    tasks: Vec::new(),
                    front: None,
                    worker: Some(worker),
                    mesh: None,
                });
            }
            EdgeRole::Native => {}
        }

        match config.mode {
            EdgeMode::Standalone => {
                let mut handle = Self::start(config)?;
                if config.mesh.enabled
                    && let (Some(pipeline), Some(upstreams)) =
                        (handle.pipeline.as_ref(), handle.upstreams.as_ref())
                {
                    let node_id = NodeId::new(
                        config
                            .mesh
                            .node_id
                            .clone()
                            .unwrap_or_else(|| "edge-local".to_owned()),
                    );
                    let bundle = start_mesh_runtime(
                        &config.mesh,
                        node_id,
                        Arc::clone(pipeline),
                        Arc::clone(upstreams),
                        Arc::clone(&handle.metrics),
                        Arc::clone(&handle.admin_status),
                    )
                    .await?;
                    handle.mesh = Some(bundle);
                }
                if let Some(admin_cfg) = config.admin.to_admin_server_config() {
                    let admin_handle = spawn_admin_server(
                        admin_cfg,
                        Arc::clone(&handle.metrics),
                        Arc::clone(&handle.admin_status),
                    )
                    .await?;
                    handle.admin_addr = Some(admin_handle.listen_addr());
                    handle.admin = Some(admin_handle);
                }
                Ok(handle)
            }
            EdgeMode::Cluster => Self::start_cluster(config).await,
            EdgeMode::FileWatch => Self::start_file_watch(config).await,
            EdgeMode::Kubernetes => Self::start_kubernetes(config).await,
        }
    }

    #[allow(clippy::too_many_lines)]
    async fn start_kubernetes(config: &EdgeConfig) -> Result<EdgeServerHandle, EdgeError> {
        let kc = config.kubernetes.clone().unwrap_or_default();
        let kube_cfg = if let Some(ref url) = kc.server_url {
            nozdormu_k8s_client::KubeClientConfig::plain(url.clone())
        } else if let Some(ref path) = kc.kubeconfig_path {
            nozdormu_k8s_client::KubeClientConfig::from_kubeconfig_path(path)?
        } else {
            nozdormu_k8s_client::KubeClientConfig::from_in_cluster(
                kc.in_cluster_host.as_deref(),
                kc.in_cluster_port.as_deref(),
            )
        };
        let kube_client = nozdormu_k8s_client::KubeClient::new(kube_cfg)?;

        let upstreams = Arc::new(UpstreamPoolManager::new());
        upstreams.set_transport_tuning(config.ingress_transport_tuning());
        let fallback_certs = config.load_fallback_certs()?;
        let sni_router = Arc::new(SniCertRouter::new());
        let tls_state = Arc::new(TlsIngressState::new_with_pqc(
            sni_router,
            config.tls.pqc_strict,
        )?);
        let base_cache_cfg = config.cache.to_cache_config();
        let cache_l2_dir = base_cache_cfg.cache_dir.clone();
        let cache_subsystem = Arc::new(CacheSubsystem::dormant(base_cache_cfg));
        let waf_subsystem = Arc::new(WafSubsystem::dormant());
        let auto_tls = Arc::new(AutoTlsSubsystem::dormant());
        let metrics = Arc::new(MetricsRegistry::new());
        metrics.set_h3_congestion_algo(config.h3_congestion.as_str());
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
                .with_tls_router(Arc::clone(tls_state.sni_router()))
                .with_global_features(config.features.clone())
                .with_cache_subsystem(Arc::clone(&cache_subsystem))
                .with_skip_waf_on_cache_hit(config.cache.skip_waf_on_cache_hit)
                .with_waf_subsystem(Arc::clone(&waf_subsystem))
                .with_waf_audit_sink(noop_audit_sink())
                .with_waf_spool_config(config.waf_spool.clone())
                .with_telemetry(telemetry),
        );
        let listener_manager = Arc::new(
            ListenerManager::new(
                Arc::clone(&pipeline),
                Arc::clone(&tls_state),
                Arc::clone(&upstreams),
                config.reuse_port,
                config.listeners_per_addr.max(1),
                Duration::from_secs(config.drain_timeout_secs.max(1)),
            )
            .with_h3_options(config.h3_transport_options())
            .with_ingress_tuning(config.ingress_transport_tuning()),
        );
        // Hold /readyz at 503 until initial K8s List barrier finishes and snapshot applies.
        let admin_status = Arc::new(AgentStatus::default());
        admin_status
            .initial_sync_complete
            .store(false, Ordering::Release);
        admin_status
            .data_plane_ready
            .store(false, Ordering::Release);

        let (admin_addr, admin_handle) = match config.admin.to_admin_server_config() {
            Some(admin_cfg) => {
                let h =
                    spawn_admin_server(admin_cfg, Arc::clone(&metrics), Arc::clone(&admin_status))
                        .await?;
                (Some(h.listen_addr()), Some(h))
            }
            None => (None, None),
        };

        let applier = Arc::new(
            GatewayApplier::new(
                Arc::clone(&pipeline),
                Arc::clone(&upstreams),
                Arc::clone(&tls_state),
                Arc::clone(&cache_subsystem),
                Arc::clone(&waf_subsystem),
                Arc::clone(&listener_manager),
                Arc::clone(&auto_tls),
                Arc::clone(&admin_status),
                fallback_certs,
                cache_l2_dir,
            )
            .with_static_h3_listeners(build_static_h3_listeners(config)),
        );

        let holder_identity = kc
            .pod_name
            .clone()
            .filter(|s| !s.trim().is_empty())
            .unwrap_or_else(|| "nozdormu-edge-0".to_owned());
        let pod_ip = kc.pod_ip.clone().filter(|s| !s.trim().is_empty());
        let auto_tls_spec = kc.auto_tls.clone();
        let lease_ns_acme = kc.lease_namespace.clone();
        let kube_client_acme = kube_client.clone();

        let provider_cfg = nozdormu_gateway_k8s::KubeProviderConfig {
            controller_name: kc.controller_name,
            namespaces: kc.namespaces,
            lease_namespace: kc.lease_namespace,
            lease_name: kc.lease_name,
            holder_identity,
            pod_ip,
            global_features: config.features.clone(),
            auto_tls: kc.auto_tls,
            shield_headless_service: kc.shield_headless_service,
            gateway_addresses: kc.gateway_addresses,
            auto_provision_service: kc.auto_provision_service,
            service_type: kc.service_type,
            service_selector: kc.service_selector,
            enable_status_updates: kc.enable_status_updates,
            debounce: Duration::from_millis(50),
            lease_duration: Duration::from_secs(15),
            lease_renew_interval: Duration::from_secs(5),
        };

        let (shutdown_tx, shutdown_rx) = watch::channel(false);
        let (event_tx, mut event_rx) = mpsc::channel(64);
        let kube_handle = nozdormu_gateway_k8s::KubeEmbeddedProvider::spawn(
            kube_client,
            provider_cfg,
            event_tx,
            shutdown_rx.clone(),
        );

        // Apply the initial snapshot emitted by the Initial-Sync Barrier before returning ready.
        if let Some(first_ev) = tokio::time::timeout(Duration::from_secs(30), event_rx.recv())
            .await
            .ok()
            .flatten()
        {
            applier.apply_event(first_ev).await?;
        }

        let applier_bg = Arc::clone(&applier);
        let mut applier_shutdown = shutdown_rx.clone();
        let applier_task = tokio::spawn(async move {
            loop {
                let grace_sleep = async {
                    match applier_bg.next_waf_reclaim_deadline() {
                        Some(deadline) => {
                            tokio::time::sleep_until(tokio::time::Instant::from_std(deadline))
                                .await;
                        }
                        None => std::future::pending::<()>().await,
                    }
                };
                tokio::select! {
                    ev = event_rx.recv() => {
                        let Some(ev) = ev else {
                            break;
                        };
                        if let Err(err) = applier_bg.apply_event(ev).await {
                            tracing::warn!(error = %err, "failed to apply K8s gateway event");
                        }
                    }
                    () = grace_sleep => {
                        let _ = applier_bg.reclaim_expired_waf().await;
                    }
                    changed = applier_shutdown.changed() => {
                        if changed.is_err() || *applier_shutdown.borrow() {
                            break;
                        }
                    }
                }
            }
        });

        let prober_task = spawn_health_prober(Arc::clone(&upstreams), shutdown_rx.clone());
        let mut tasks = vec![applier_task, prober_task];
        if let Some(spec) = auto_tls_spec
            && spec.enabled
            && config.features.auto_tls.allows_activation()
        {
            let mut leader_rx = kube_handle.subscribe_leader();
            let auto_tls_bg = Arc::clone(&auto_tls);
            let tls_bg = Arc::clone(&tls_state);
            let mode = config.features.auto_tls;
            let mut acme_shutdown = shutdown_rx;
            tasks.push(tokio::spawn(async move {
                let store =
                    nozdormu_gateway_k8s::KubeSecretLersStore::new(kube_client_acme, lease_ns_acme);
                loop {
                    if *leader_rx.borrow() {
                        if let Err(err) = auto_tls_bg
                            .reconcile_with_default_transport(
                                Some(&spec),
                                mode,
                                Arc::clone(&tls_bg),
                                store.clone(),
                            )
                            .await
                        {
                            tracing::warn!(error = %err, "Leader Auto-TLS reconcile failed");
                        }
                    } else {
                        auto_tls_bg.deactivate().await;
                    }
                    tokio::select! {
                        changed = leader_rx.changed() => {
                            if changed.is_err() {
                                break;
                            }
                        }
                        changed = acme_shutdown.changed() => {
                            if changed.is_err() || *acme_shutdown.borrow() {
                                break;
                            }
                        }
                    }
                }
            }));
        }
        let bound = listener_manager.bound_listeners().await;
        let mut http_addrs = Vec::new();
        let mut tls_addrs = Vec::new();
        let mut h3_addrs = Vec::new();
        for (_, proto, addr) in bound {
            match proto {
                nozdormu_gateway_ir::ListenerProtocol::Http => http_addrs.push(addr),
                nozdormu_gateway_ir::ListenerProtocol::Https => tls_addrs.push(addr),
                nozdormu_gateway_ir::ListenerProtocol::H3 => h3_addrs.push(addr),
                _ => {}
            }
        }

        Ok(EdgeServerHandle {
            http_addrs,
            https_addrs: tls_addrs,
            h3_addrs,
            admin_addr,
            pipeline: Some(pipeline),
            cache_subsystem: Some(cache_subsystem),
            waf_subsystem: Some(waf_subsystem),
            auto_tls: Some(auto_tls),
            listener_manager: Some(listener_manager),
            file_watch: None,
            kube_provider: Some(kube_handle),
            tls_state: Some(tls_state),
            upstreams: Some(upstreams),
            metrics,
            admin_status,
            agent: None,
            admin: admin_handle,
            access_log: access_log_handle,
            shutdown_tx,
            tasks,
            front: None,
            worker: None,
            mesh: None,
        })
    }

    #[allow(clippy::too_many_lines)]
    async fn start_file_watch(config: &EdgeConfig) -> Result<EdgeServerHandle, EdgeError> {
        let gw_path = config.gateway_file.clone().ok_or_else(|| {
            EdgeError::Config(
                "`file-watch` mode requires `gateway_file` (or `--gateway-file`)".to_owned(),
            )
        })?;
        let mut opts = FileWatchOptions::new(gw_path);
        opts.enable_sighup = config.enable_sighup_reload;
        opts.allow_automatic_https = config.features.auto_tls.allows_activation();
        let mut provider = FileWatchProvider::new(opts);
        let initial_snapshot = provider.load_initial()?;

        let upstreams = Arc::new(UpstreamPoolManager::new());
        upstreams.set_transport_tuning(config.ingress_transport_tuning());
        let fallback_certs = config.load_fallback_certs()?;
        let sni_router = Arc::new(SniCertRouter::new());
        let tls_state = Arc::new(TlsIngressState::new_with_pqc(
            sni_router,
            config.tls.pqc_strict,
        )?);
        let base_cache_cfg = config.cache.to_cache_config();
        let cache_l2_dir = base_cache_cfg.cache_dir.clone();
        let cache_subsystem = Arc::new(CacheSubsystem::dormant(base_cache_cfg));
        let waf_subsystem = Arc::new(WafSubsystem::dormant());
        let auto_tls = Arc::new(AutoTlsSubsystem::dormant());
        let metrics = Arc::new(MetricsRegistry::new());
        metrics.set_h3_congestion_algo(config.h3_congestion.as_str());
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
                .with_tls_router(Arc::clone(tls_state.sni_router()))
                .with_global_features(initial_snapshot.features.clone())
                .with_cache_subsystem(Arc::clone(&cache_subsystem))
                .with_skip_waf_on_cache_hit(config.cache.skip_waf_on_cache_hit)
                .with_waf_subsystem(Arc::clone(&waf_subsystem))
                .with_waf_audit_sink(noop_audit_sink())
                .with_waf_spool_config(config.waf_spool.clone())
                .with_telemetry(telemetry),
        );
        let listener_manager = Arc::new(
            ListenerManager::new(
                Arc::clone(&pipeline),
                Arc::clone(&tls_state),
                Arc::clone(&upstreams),
                config.reuse_port,
                config.listeners_per_addr.max(1),
                Duration::from_secs(config.drain_timeout_secs.max(1)),
            )
            .with_h3_options(config.h3_transport_options())
            .with_ingress_tuning(config.ingress_transport_tuning()),
        );
        let admin_status = Arc::new(AgentStatus::default());
        let applier = Arc::new(
            GatewayApplier::new(
                Arc::clone(&pipeline),
                Arc::clone(&upstreams),
                Arc::clone(&tls_state),
                Arc::clone(&cache_subsystem),
                Arc::clone(&waf_subsystem),
                Arc::clone(&listener_manager),
                Arc::clone(&auto_tls),
                Arc::clone(&admin_status),
                fallback_certs,
                cache_l2_dir,
            )
            .with_static_h3_listeners(build_static_h3_listeners(config)),
        );

        applier.apply_snapshot(initial_snapshot).await?;

        let (shutdown_tx, shutdown_rx) = watch::channel(false);
        let (event_tx, mut event_rx) = mpsc::channel(32);
        let watch_handle = provider.spawn(event_tx, shutdown_rx.clone());

        let applier_bg = Arc::clone(&applier);
        let mut applier_shutdown = shutdown_rx.clone();
        let applier_task = tokio::spawn(async move {
            loop {
                let grace_sleep = async {
                    match applier_bg.next_waf_reclaim_deadline() {
                        Some(deadline) => {
                            tokio::time::sleep_until(tokio::time::Instant::from_std(deadline))
                                .await;
                        }
                        None => std::future::pending::<()>().await,
                    }
                };
                tokio::select! {
                    ev = event_rx.recv() => {
                        let Some(ev) = ev else {
                            break;
                        };
                        if let Err(err) = applier_bg.apply_event(ev).await {
                            tracing::warn!(error = %err, "failed to apply gateway reload event");
                        }
                    }
                    () = grace_sleep => {
                        let _ = applier_bg.reclaim_expired_waf().await;
                    }
                    changed = applier_shutdown.changed() => {
                        if changed.is_err() || *applier_shutdown.borrow() {
                            break;
                        }
                    }
                }
            }
        });

        let prober_task = spawn_health_prober(Arc::clone(&upstreams), shutdown_rx);
        let (admin_addr, admin_handle) = match config.admin.to_admin_server_config() {
            Some(admin_cfg) => {
                let h =
                    spawn_admin_server(admin_cfg, Arc::clone(&metrics), Arc::clone(&admin_status))
                        .await?;
                (Some(h.listen_addr()), Some(h))
            }
            None => (None, None),
        };

        let bound = listener_manager.bound_listeners().await;
        let mut http_addrs = Vec::new();
        let mut tls_addrs = Vec::new();
        let mut h3_addrs = Vec::new();
        for (_, proto, addr) in bound {
            match proto {
                nozdormu_gateway_ir::ListenerProtocol::Http => http_addrs.push(addr),
                nozdormu_gateway_ir::ListenerProtocol::Https => tls_addrs.push(addr),
                nozdormu_gateway_ir::ListenerProtocol::H3 => h3_addrs.push(addr),
                _ => {}
            }
        }

        Ok(EdgeServerHandle {
            http_addrs,
            https_addrs: tls_addrs,
            h3_addrs,
            admin_addr,
            pipeline: Some(pipeline),
            cache_subsystem: Some(cache_subsystem),
            waf_subsystem: Some(waf_subsystem),
            auto_tls: Some(auto_tls),
            listener_manager: Some(listener_manager),
            file_watch: Some(watch_handle),
            kube_provider: None,
            tls_state: Some(tls_state),
            upstreams: Some(upstreams),
            metrics,
            admin_status,
            agent: None,
            admin: admin_handle,
            access_log: access_log_handle,
            shutdown_tx,
            tasks: vec![applier_task, prober_task],
            front: None,
            worker: None,
            mesh: None,
        })
    }

    #[allow(clippy::too_many_lines)]
    async fn start_cluster(config: &EdgeConfig) -> Result<EdgeServerHandle, EdgeError> {
        let (mut agent_cfg, fallback_cert) = config.validate_cluster()?;
        let cluster_cfg = config
            .cluster
            .as_ref()
            .ok_or_else(|| EdgeError::Config("missing `[cluster]` section".to_owned()))?;

        let upstreams = Arc::new(UpstreamPoolManager::new());
        upstreams.set_transport_tuning(config.ingress_transport_tuning());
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
        metrics.set_h3_congestion_algo(config.h3_congestion.as_str());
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
                .with_tls_router(Arc::clone(tls_state.sni_router()))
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
        let admin_status_pre = Arc::new(AgentStatus::default());
        let mesh_bundle = if config.mesh.enabled {
            let mesh_node_id = config
                .mesh
                .node_id
                .as_deref()
                .map_or_else(|| agent_cfg.node_id.clone(), NodeId::new);
            let bundle = start_mesh_runtime(
                &config.mesh,
                mesh_node_id,
                Arc::clone(&pipeline),
                Arc::clone(&upstreams),
                Arc::clone(&metrics),
                Arc::clone(&admin_status_pre),
            )
            .await?;
            agent_cfg.mesh_bridge = Some(Arc::clone(&bundle.bridge));
            Some(bundle)
        } else {
            None
        };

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

        if let Some(status_fn) = admin_status_pre.mesh_status_fn.lock().clone() {
            *agent_handle.status().mesh_status_fn.lock() = Some(status_fn);
        }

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

        let cache_subsystem = Arc::new(CacheSubsystem::from_active(Arc::clone(&cache)));
        let waf_subsystem = Arc::new(WafSubsystem::from_pool(Arc::clone(&waf_pool)));
        let admin_status = Arc::clone(agent_handle.status());
        sync_status_feature_flags(&admin_status, &pipeline, &cache_subsystem, &waf_subsystem);

        let (shutdown_tx, _shutdown_rx, plain_addrs, tls_addrs, h3_addrs, tasks) =
            spawn_listeners_and_workers(
                config,
                &pipeline,
                &tls_state,
                &cache_subsystem,
                &upstreams,
            )?;
        agent_handle
            .applier()
            .set_serving_listeners(nozdormu_edge_tls::ServingListeners {
                https: tls_addrs.clone(),
                h3: h3_addrs.clone(),
            });

        Ok(EdgeServerHandle {
            http_addrs: plain_addrs,
            https_addrs: tls_addrs,
            h3_addrs,
            admin_addr,
            pipeline: Some(pipeline),
            cache_subsystem: Some(cache_subsystem),
            waf_subsystem: Some(waf_subsystem),
            auto_tls: None,
            listener_manager: None,
            file_watch: None,
            kube_provider: None,
            tls_state: Some(tls_state),
            upstreams: Some(upstreams),
            metrics,
            admin_status,
            agent: Some(agent_handle),
            admin: admin_handle,
            access_log: access_log_handle,
            shutdown_tx,
            tasks,
            front: None,
            worker: None,
            mesh: mesh_bundle,
        })
    }
}

struct MeshRuntimeBundle {
    engine: Arc<MeshEngineState>,
    probe: Option<MeshProbeHandle>,
    relay: Option<MeshQuicRelay>,
    bridge: Arc<dyn EdgeMeshAgentBridge>,
    metrics_shutdown_tx: watch::Sender<bool>,
    metrics_task: Option<JoinHandle<()>>,
}

impl MeshRuntimeBundle {
    async fn shutdown(mut self) {
        let _ = self.metrics_shutdown_tx.send(true);
        if let Some(task) = self.metrics_task.take() {
            task.abort();
            let _ = task.await;
        }
        if let Some(relay) = self.relay.take() {
            relay.shutdown().await;
        }
        if let Some(probe) = self.probe.take() {
            probe.shutdown().await;
        }
    }
}

struct RuntimeMeshBridge {
    engine: Arc<MeshEngineState>,
    relay: Option<MeshQuicRelay>,
    probe_addr: SocketAddr,
    relay_addr: Option<SocketAddr>,
}

impl EdgeMeshAgentBridge for RuntimeMeshBridge {
    fn apply_roster(&self, roster: MeshRosterPayloadV1) {
        let secret_opt = if roster.cluster_secret.len() == 32 {
            let mut arr = [0u8; 32];
            arr.copy_from_slice(roster.cluster_secret.as_slice());
            Some(arr)
        } else {
            None
        };
        if let Err(err) = self.engine.apply_roster(
            secret_opt,
            &roster.peers,
            roster.mode,
            roster.max_relay_hops,
        ) {
            tracing::warn!(error = %err, "failed to apply MeshRosterV1");
        }
    }

    fn build_telemetry(&self) -> Option<MeshNodeTelemetryDto> {
        Some(self.engine.build_telemetry_report(now_unix_ms()))
    }

    fn status_json(&self) -> String {
        let table = self.engine.route_table();
        let report = self.engine.build_telemetry_report(now_unix_ms());
        let active_relays = self.relay.as_ref().map_or(0, MeshQuicRelay::active_relays);
        let loop_rejections = self
            .relay
            .as_ref()
            .map_or(0, MeshQuicRelay::loop_rejections);
        let payload = serde_json::json!({
            "enabled": true,
            "node_id": self.engine.self_node().as_str(),
            "mode": self.engine.mode().as_str(),
            "probe_addr": self.probe_addr.to_string(),
            "relay_addr": self.relay_addr.map(|a| a.to_string()),
            "active_peer_links": report.active_peer_links,
            "active_relays": active_relays,
            "active_relay_routes": table.active_relay_count(),
            "simulated_saved_us": table.simulated_saved_us,
            "reroutes_total": self.engine.reroutes_total(),
            "data_liveness_saves_total": self.engine.data_liveness_saves_total(),
            "loop_rejections": loop_rejections,
            "all_egress_isolated": report.all_egress_isolated,
            "pools": report.pools,
        });
        serde_json::to_string(&payload).unwrap_or_else(|_| r#"{"enabled":true}"#.to_owned())
    }
}

#[allow(clippy::too_many_lines)]
async fn start_mesh_runtime(
    cfg: &MeshConfig,
    node_id: NodeId,
    pipeline: Arc<ProxyPipeline>,
    upstreams: Arc<UpstreamPoolManager>,
    metrics: Arc<MetricsRegistry>,
    admin_status: Arc<AgentStatus>,
) -> Result<MeshRuntimeBundle, EdgeError> {
    let secret = parse_mesh_secret(
        cfg.cluster_secret_hex
            .as_ref()
            .map(nozdormu_proto::SecretText::expose_secret),
    )?;
    let engine = Arc::new(MeshEngineState::new(
        node_id.clone(),
        now_unix_ms().max(1),
        secret,
        cfg.mode,
        cfg.max_relay_hops,
    ));
    let upstreams_cb = Arc::clone(&upstreams);
    engine.set_origin_legs_callback(Arc::new(move || {
        upstreams_cb
            .collect_origin_leg_snapshots()
            .into_iter()
            .map(|s| OriginLegEdgeV1 {
                pool_id: s.pool_id,
                healthy: s.healthy,
                ttfb_ewma_us: s.ttfb_ewma_us,
                rev_goodput_kbps: s.rev_goodput_kbps,
                error_rate_bps: s.error_rate_bps,
                windlord_q_ema_u16: s.windlord_q_ema_u16,
            })
            .collect()
    }));

    let probe_bind = cfg
        .probe_bind_addr
        .unwrap_or_else(|| SocketAddr::from(([0, 0, 0, 0], 0)));
    let probe = spawn_mesh_probe_runtime(Arc::clone(&engine), probe_bind).await?;
    let adv_probe = cfg
        .probe_advertise_addr
        .unwrap_or_else(|| probe.local_addr());

    let relay = if let Some(tls) = load_mesh_tls_config(cfg)? {
        let relay_bind = cfg
            .relay_bind_addr
            .unwrap_or_else(|| SocketAddr::from(([0, 0, 0, 0], 0)));
        let r = MeshQuicRelay::bind(
            relay_bind,
            node_id,
            Arc::clone(&engine),
            Arc::clone(&upstreams),
            &tls,
        )?;
        let terminal: Arc<dyn MeshTerminalL7Handler> = pipeline;
        r.set_terminal_l7_handler(Some(terminal));
        upstreams.set_mesh_relay(Some(Arc::new(r.clone())));
        Some(r)
    } else {
        None
    };
    let adv_relay = relay
        .as_ref()
        .map(|r| cfg.relay_advertise_addr.unwrap_or_else(|| r.local_addr()));

    engine.set_advertised_info(
        Some(adv_probe.to_string()),
        adv_relay.map(|a| a.to_string()),
        cfg.region.clone(),
    );
    if !cfg.peers.is_empty() {
        engine.apply_roster(Some(secret), &cfg.peers, cfg.mode, cfg.max_relay_hops)?;
    }

    let bridge_impl = Arc::new(RuntimeMeshBridge {
        engine: Arc::clone(&engine),
        relay: relay.clone(),
        probe_addr: adv_probe,
        relay_addr: adv_relay,
    });
    let status_bridge = Arc::clone(&bridge_impl);
    *admin_status.mesh_status_fn.lock() = Some(Arc::new(move || status_bridge.status_json()));

    let (metrics_shutdown_tx, mut metrics_shutdown_rx) = watch::channel(false);
    let m_engine = Arc::clone(&engine);
    let m_relay = relay.clone();
    let metrics_task = tokio::spawn(async move {
        let mut tick = tokio::time::interval(Duration::from_millis(250));
        tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        loop {
            tokio::select! {
                _ = tick.tick() => {
                    let active = m_relay.as_ref().map_or(0, MeshQuicRelay::active_relays);
                    let table = m_engine.route_table();
                    metrics.mesh_active_relays.store(active, Ordering::Relaxed);
                    metrics.mesh_reroutes_total.store(m_engine.reroutes_total(), Ordering::Relaxed);
                    metrics.mesh_owd_shift_us.store(table.simulated_saved_us, Ordering::Relaxed);
                    metrics.mesh_data_liveness_saves_total.store(
                        m_engine.data_liveness_saves_total(),
                        Ordering::Relaxed,
                    );
                }
                changed = metrics_shutdown_rx.changed() => {
                    if changed.is_err() || *metrics_shutdown_rx.borrow() {
                        break;
                    }
                }
            }
        }
    });

    Ok(MeshRuntimeBundle {
        engine,
        probe: Some(probe),
        relay,
        bridge: bridge_impl,
        metrics_shutdown_tx,
        metrics_task: Some(metrics_task),
    })
}

fn load_mesh_tls_config(cfg: &MeshConfig) -> Result<Option<MeshRelayTlsConfig>, EdgeError> {
    let ca_pem = if let Some(ref pem) = cfg.ca_pem {
        Some(pem.clone())
    } else if let Some(ref path) = cfg.ca_path {
        Some(
            std::fs::read_to_string(path).map_err(|source| EdgeError::IoPath {
                path: path.clone(),
                source,
            })?,
        )
    } else {
        None
    };
    let cert_pem = if let Some(ref pem) = cfg.cert_pem {
        Some(pem.clone())
    } else if let Some(ref path) = cfg.cert_path {
        Some(
            std::fs::read_to_string(path).map_err(|source| EdgeError::IoPath {
                path: path.clone(),
                source,
            })?,
        )
    } else {
        None
    };
    let key_pem = if let Some(ref pem) = cfg.key_pem {
        Some(Zeroizing::new(pem.expose_secret().to_owned()))
    } else if let Some(ref path) = cfg.key_path {
        Some(Zeroizing::new(std::fs::read_to_string(path).map_err(
            |source| EdgeError::IoPath {
                path: path.clone(),
                source,
            },
        )?))
    } else {
        None
    };

    match (ca_pem, cert_pem, key_pem) {
        (None, None, None) => Ok(None),
        (Some(ca), Some(cert), Some(key)) => Ok(Some(MeshRelayTlsConfig {
            ca_pem: ca,
            cert_pem: cert,
            key_pem: key,
            server_name: cfg.server_name.clone(),
            pqc_strict: cfg.pqc_strict,
        })),
        _ => Err(EdgeError::Config(
            "mesh TLS requires ca, cert, and key together".to_owned(),
        )),
    }
}

fn parse_mesh_secret(hex_opt: Option<&str>) -> Result<[u8; 32], EdgeError> {
    let Some(raw) = hex_opt.map(str::trim).filter(|s| !s.is_empty()) else {
        return Ok([0u8; 32]);
    };
    if raw.len() != 64 {
        return Err(EdgeError::Config(
            "mesh.cluster_secret_hex must be exactly 64 hex characters (32 bytes)".to_owned(),
        ));
    }
    let mut out = [0u8; 32];
    for (i, slot) in out.iter_mut().enumerate() {
        let pair = &raw[i * 2..i * 2 + 2];
        *slot = u8::from_str_radix(pair, 16).map_err(|_| {
            EdgeError::Config("invalid hex byte in mesh.cluster_secret_hex".to_owned())
        })?;
    }
    Ok(out)
}

fn now_unix_ms() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX))
}

type ListenerSpawnTuple = (
    watch::Sender<bool>,
    watch::Receiver<bool>,
    Vec<SocketAddr>,
    Vec<SocketAddr>,
    Vec<SocketAddr>,
    Vec<JoinHandle<()>>,
);

fn sync_status_feature_flags(
    status: &AgentStatus,
    pipeline: &ProxyPipeline,
    cache_subsystem: &CacheSubsystem,
    waf_subsystem: &WafSubsystem,
) {
    status
        .feature_waf_active
        .store(waf_subsystem.is_active(), Ordering::Release);
    status
        .feature_cache_l1_active
        .store(cache_subsystem.is_active(), Ordering::Release);
    status
        .feature_cache_l2_active
        .store(cache_subsystem.is_l2_attached(), Ordering::Release);
    status
        .feature_shield_active
        .store(pipeline.is_shield_enabled(), Ordering::Release);
}

#[allow(clippy::too_many_lines)]
fn spawn_listeners_and_workers(
    config: &EdgeConfig,
    pipeline: &Arc<ProxyPipeline>,
    tls_state: &Arc<TlsIngressState>,
    cache_subsystem: &Arc<CacheSubsystem>,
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

        for (worker_idx, (http_listeners, https_listeners)) in
            worker_http.into_iter().zip(worker_https).enumerate()
        {
            let p = Arc::clone(pipeline);
            let t = Arc::clone(tls_state);
            let rx = shutdown_rx.clone();
            let worker_tuning = config.ingress_transport_tuning();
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
                            Vec::with_capacity(http_listeners.len() + https_listeners.len() + 1);
                        let mut gc_rx = rx.clone();
                        local_tasks.push(tokio::spawn(async move {
                            let mut ticker = tokio::time::interval(Duration::from_secs(5));
                            ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
                            let mut last_seen = nozdormu_edge_upstream::current_endpoint_gc_epoch();
                            loop {
                                tokio::select! {
                                    _ = ticker.tick() => {
                                        let cur =
                                            nozdormu_edge_upstream::current_endpoint_gc_epoch();
                                        if cur != last_seen {
                                            last_seen = cur;
                                            nozdormu_edge_upstream::sweep_dead_local_h1_endpoints();
                                        }
                                    }
                                    changed = gc_rx.changed() => {
                                        if changed.is_err() || *gc_rx.borrow() {
                                            break;
                                        }
                                    }
                                }
                            }
                        }));
                        for std_listener in http_listeners {
                            match tokio::net::TcpListener::from_std(std_listener) {
                                Ok(listener) => {
                                    let p_l = Arc::clone(&p);
                                    let rx_l = rx.clone();
                                    let tuning_l = worker_tuning.clone();
                                    local_tasks.push(tokio::spawn(async move {
                                        serve_http_listener_with_tuning(
                                            listener, p_l, rx_l, drain, tuning_l,
                                        )
                                        .await;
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
                                    let tuning_l = worker_tuning.clone();
                                    local_tasks.push(tokio::spawn(async move {
                                        serve_https_listener_with_tuning(
                                            listener, t_l, p_l, rx_l, drain, tuning_l,
                                        )
                                        .await;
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
                let tuning = config.ingress_transport_tuning();
                tasks.push(tokio::spawn(async move {
                    serve_http_listener_with_tuning(listener, p, rx, drain, tuning).await;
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
                let tuning = config.ingress_transport_tuning();
                tasks.push(tokio::spawn(async move {
                    serve_https_listener_with_tuning(listener, t, p, rx, drain, tuning).await;
                }));
            }
        }
    }

    for &addr in &config.h3_listen_addrs {
        let primary =
            bind_udp_socket_with_buf(addr, config.reuse_port, Some(config.h3_max_window_bytes))?;
        let bound_addr = primary.local_addr()?;
        h3_addrs.push(bound_addr);

        let mut sockets = Vec::with_capacity(shards);
        sockets.push(primary);
        if config.reuse_port && shards > 1 {
            for _ in 1..shards {
                sockets.push(bind_udp_socket_with_buf(
                    bound_addr,
                    true,
                    Some(config.h3_max_window_bytes),
                )?);
            }
        }

        for socket in sockets {
            let endpoint = bind_h3_endpoint_with_options(
                socket,
                tls_state,
                config.h3_pqc_strict,
                config.h3_transport_options(),
            )?;
            let p = Arc::clone(pipeline);
            let rx = shutdown_rx.clone();
            tasks.push(tokio::spawn(async move {
                serve_h3_endpoint(endpoint, p, rx, drain).await;
            }));
        }
    }

    pipeline.set_h3_alt_svc_port(h3_addrs.first().map(SocketAddr::port));
    pipeline.set_self_endpoints(self_endpoints);
    if cache_subsystem.is_active() {
        cache_subsystem.start_prefetch_if_active(pipeline.prefetch_fetcher());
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

fn build_static_h3_listeners(config: &EdgeConfig) -> Vec<ListenerSpec> {
    config
        .h3_listen_addrs
        .iter()
        .map(|addr| ListenerSpec {
            id: ListenerId::new(format!("static-h3-{addr}")),
            bind_addr: addr.ip().to_string(),
            port: addr.port(),
            protocol: ListenerProtocol::H3,
            hostnames: Vec::new(),
            tls_mode: TlsMode::Terminate,
            pqc_strict: config.h3_pqc_strict,
            client_mtls: ClientMtlsSpec::default(),
            proxy_protocol: false,
            trusted_proxy_cidrs: Vec::new(),
            feature_defaults: GatewayFeatureDefaults::default(),
        })
        .collect()
}
