//! `DnsRuntime` orchestrating `Standalone` and `Cluster` `nozdormu-dns` instances with
//! `ActiveVipProber`, `DnsAgent`, multi-protocol `DnsServer`, and graceful drain.

use std::fs;
use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use nozdormu_dns_agent::{DnsAgent, DnsAgentHandle};
use nozdormu_dns_geo::GeoEngine;
use nozdormu_dns_gslb::{AuthoritativeEngine, parse_hosts_file_str};
use nozdormu_dns_k8s::{
    DnsTranslatorConfig, KubeDnsProvider, KubeDnsProviderConfig, KubeDnsProviderHandle,
};
use nozdormu_dns_server::{
    DnsServer, DnsServerHandle, DrainReport, K8sMetricsView, K8sResourceMetricView,
};
use nozdormu_k8s_client::{KubeClient, KubeClientConfig};
use tokio::sync::{mpsc, watch};
use tokio::task::JoinHandle;

use crate::config::{DnsConfig, DnsMode};
use crate::error::DnsError;

/// Running `nozdormu-dns` daemon handle exposing bound addresses, [`AuthoritativeEngine`],
/// [`DnsServerHandle`], optional [`DnsAgentHandle`], and graceful drain shutdown.
pub struct DnsDaemonHandle {
    automation: Option<zilliax::gateway::Automation>,
    engine: Arc<AuthoritativeEngine>,
    server: DnsServerHandle,
    agent: Option<DnsAgentHandle>,
    kube_provider: Option<KubeDnsProviderHandle>,
    kube_apply_task: Option<JoinHandle<()>>,
    prober_shutdown_tx: watch::Sender<bool>,
    prober_task: Option<JoinHandle<()>>,
}

impl std::fmt::Debug for DnsDaemonHandle {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("DnsDaemonHandle")
            .field("server", &self.server)
            .finish_non_exhaustive()
    }
}

impl DnsDaemonHandle {
    /// Returns a reference to the backing [`AuthoritativeEngine`].
    #[must_use]
    pub const fn engine(&self) -> &Arc<AuthoritativeEngine> {
        &self.engine
    }

    /// Returns a reference to the underlying [`DnsServerHandle`].
    #[must_use]
    pub const fn server_handle(&self) -> &DnsServerHandle {
        &self.server
    }

    /// Returns the cluster [`DnsAgentHandle`] when running in [`DnsMode::Cluster`].
    #[must_use]
    pub const fn agent(&self) -> Option<&DnsAgentHandle> {
        self.agent.as_ref()
    }

    /// Returns the actual bound `UDP` socket addresses.
    #[must_use]
    pub fn udp_addrs(&self) -> &[SocketAddr] {
        self.server.udp_addrs()
    }

    /// Hot-reloads dynamic logger settings, observability thresholds, `debug_domains`, and
    /// forwarder upstream/TTL configuration without restarting listeners.
    ///
    /// # Errors
    ///
    /// Returns [`DnsError`] if the new config is invalid (leaving active state untouched).
    pub fn reload_from_config(&self, new_cfg: &DnsConfig) -> Result<(), DnsError> {
        if !crate::logging::is_valid_log_format(&new_cfg.log_format) {
            self.server.diagnostics().record_reload_err();
            return Err(DnsError::Config(format!(
                "invalid log_format `{}`",
                new_cfg.log_format
            )));
        }
        let fwd = match new_cfg.forward.to_forward_config() {
            Ok(f) => f,
            Err(err) => {
                self.server.diagnostics().record_reload_err();
                return Err(err);
            }
        };
        let obs = new_cfg.observability.to_server_config();
        self.server.reload(&fwd, &obs)?;
        crate::logging::apply_logger_config(&new_cfg.log_level, &new_cfg.log_format);
        Ok(())
    }

    /// Returns the actual bound `TCP` socket addresses.
    #[must_use]
    pub fn tcp_addrs(&self) -> &[SocketAddr] {
        self.server.tcp_addrs()
    }

    /// Returns the actual bound `DoT` socket addresses.
    #[must_use]
    pub fn dot_addrs(&self) -> &[SocketAddr] {
        self.server.dot_addrs()
    }

    /// Returns the actual bound `DoH` socket addresses.
    #[must_use]
    pub fn doh_addrs(&self) -> &[SocketAddr] {
        self.server.doh_addrs()
    }

    /// Returns the actual bound admin `HTTP` socket address (`/metrics` and `/healthz`).
    #[must_use]
    pub const fn admin_addr(&self) -> Option<SocketAddr> {
        self.server.admin_addr()
    }

    /// Stops the active `VIP` prober, `DnsAgent` / `KubeDnsProvider` (if present), then drains and
    /// shuts down the [`DnsServer`].
    pub async fn shutdown(mut self) -> DrainReport {
        let _ = self.prober_shutdown_tx.send(true);
        if let Some(owner) = self.automation.take() {
            owner.shutdown().await;
        }
        if let Some(prober_task) = self.prober_task.take() {
            let _ = prober_task.await;
        }
        if let Some(kp) = self.kube_provider.take() {
            kp.join().await;
        }
        if let Some(kt) = self.kube_apply_task.take() {
            let _ = kt.await;
        }
        if let Some(agent) = self.agent.take() {
            agent.shutdown().await;
        }
        self.server.shutdown().await
    }
}

/// Builder and launcher for `Standalone`, `Cluster`, and `Kubernetes` `nozdormu-dns` instances.
#[derive(Debug)]
pub struct DnsRuntime;

impl DnsRuntime {
    /// Starts `nozdormu-dns` asynchronously in [`DnsMode::Standalone`], [`DnsMode::Cluster`], or
    /// [`DnsMode::Kubernetes`].
    ///
    /// # Errors
    ///
    /// Returns [`DnsError`] if configuration validation, `MMDB` loading, standalone zone/key
    /// compilation, cluster enrollment / `NOZDNSS1` snapshot recovery, Kubernetes client init, or
    /// socket binding fails.
    #[allow(clippy::too_many_lines)]
    pub async fn start(config: &DnsConfig) -> Result<DnsDaemonHandle, DnsError> {
        let (mut server_cfg, service) = config.server_plan()?;
        let readiness_gate = Arc::new(AtomicBool::new(config.mode != DnsMode::Kubernetes));
        server_cfg.readiness_gate = Some(Arc::clone(&readiness_gate));
        let geo = Arc::new(if let Some(mmdb_path) = &config.geo.mmdb_path {
            GeoEngine::open_mmdb(mmdb_path)?
        } else {
            GeoEngine::new()
        });

        let engine = match config.mode {
            DnsMode::Standalone => {
                let snapshot = config.build_standalone_snapshot()?;
                Arc::new(AuthoritativeEngine::from_snapshot(geo, snapshot)?)
            }
            DnsMode::Cluster | DnsMode::Kubernetes => Arc::new(AuthoritativeEngine::new(geo)),
        };

        let (prober_shutdown_tx, prober_shutdown_rx) = watch::channel(false);

        let agent = match config.mode {
            DnsMode::Standalone | DnsMode::Kubernetes => None,
            DnsMode::Cluster => {
                let cluster_cfg = config.cluster.as_ref().ok_or_else(|| {
                    DnsError::Config("`[cluster]` section is required in cluster mode".to_owned())
                })?;
                let agent_cfg = cluster_cfg.to_agent_config()?;
                Some(DnsAgent::start(agent_cfg, Arc::clone(&engine)).await?)
            }
        };

        let (kube_provider, kube_apply_task) = if config.mode == DnsMode::Kubernetes {
            let kc = config.kubernetes.clone().unwrap_or_default();
            let kube_cfg = if let Some(ref url) = kc.server_url {
                KubeClientConfig::plain(url.clone())
            } else if let Some(ref path) = kc.kubeconfig_path {
                KubeClientConfig::from_kubeconfig_path(path)
                    .map_err(|e| DnsError::Config(e.to_string()))?
            } else {
                KubeClientConfig::from_in_cluster(
                    kc.in_cluster_host.as_deref(),
                    kc.in_cluster_port.as_deref(),
                )
            };
            let kube_client =
                KubeClient::new(kube_cfg).map_err(|e| DnsError::Config(e.to_string()))?;
            let static_hosts = if let Some(ref c) = kc.cluster_dns
                && let Some(ref hp) = c.hosts_file
                && hp.is_file()
            {
                fs::read_to_string(hp)
                    .map(|raw| parse_hosts_file_str(&raw))
                    .unwrap_or_default()
            } else {
                Vec::new()
            };
            let cluster_dns_cfg = kc
                .cluster_dns
                .as_ref()
                .filter(|c| c.enabled)
                .map(crate::config::DnsClusterDnsConfig::to_gslb_config);
            let watch_nodes = kc.cluster_dns.as_ref().is_none_or(|c| c.watch_nodes);
            let (snap_tx, mut snap_rx) = mpsc::channel(32);
            let kp = KubeDnsProvider::spawn_unified(
                &kube_client,
                KubeDnsProviderConfig {
                    translator: DnsTranslatorConfig {
                        default_zone_origin: kc.default_zone_origin,
                        default_ttl: kc.default_ttl,
                        enable_https_alpn_h3: kc.enable_https_alpn_h3,
                    },
                    enable_external_dns: kc.enable_external_dns,
                    cluster_dns: cluster_dns_cfg,
                    watch_nodes,
                    static_hosts,
                    debounce: Duration::from_millis(50),
                },
                snap_tx,
                prober_shutdown_rx.clone(),
            );
            if let Some(first_upd) = tokio::time::timeout(Duration::from_secs(30), snap_rx.recv())
                .await
                .ok()
                .flatten()
            {
                engine.apply_cluster_snapshot(first_upd.external)?;
                if let Some(cdns) = first_upd.cluster_dns {
                    engine.set_cluster_dns_snapshot(Some(cdns));
                }
                readiness_gate.store(true, Ordering::Release);
            }
            let tel_for_metrics = kp.telemetry();
            server_cfg.k8s_metrics_provider = Some(Arc::new(move || {
                let snap = tel_for_metrics.snapshot();
                K8sMetricsView {
                    resources: snap
                        .resources
                        .into_iter()
                        .map(|r| K8sResourceMetricView {
                            kind: r.kind,
                            synced: r.synced,
                            items: r.items,
                            relists_total: r.relists_total,
                            watch_events_total: r.watch_events_total,
                        })
                        .collect(),
                    last_sync_unix_secs: snap.last_sync_unix_secs,
                }
            }));
            let eng_bg = Arc::clone(&engine);
            let ready_bg = Arc::clone(&readiness_gate);
            let mut stop_bg = prober_shutdown_rx.clone();
            let apply_task = tokio::spawn(async move {
                loop {
                    tokio::select! {
                        maybe_upd = snap_rx.recv() => {
                            let Some(upd) = maybe_upd else {
                                break;
                            };
                            if let Err(err) = eng_bg.apply_cluster_snapshot(upd.external) {
                                tracing::warn!(error = %err, "failed to apply K8s DNS snapshot");
                            }
                            if let Some(cdns) = upd.cluster_dns {
                                eng_bg.set_cluster_dns_snapshot(Some(cdns));
                            }
                            ready_bg.store(true, Ordering::Release);
                        }
                        changed = stop_bg.changed() => {
                            if changed.is_err() || *stop_bg.borrow() {
                                break;
                            }
                        }
                    }
                }
            });
            (Some(kp), Some(apply_task))
        } else {
            (None, None)
        };

        let prober_task = if config.prober.enabled {
            Some(engine.spawn_vip_prober(config.prober.to_prober_config(), prober_shutdown_rx))
        } else {
            None
        };

        let server = match DnsServer::new(Arc::clone(&engine), server_cfg)
            .start()
            .await
        {
            Ok(srv) => srv,
            Err(err) => {
                let _ = prober_shutdown_tx.send(true);
                if let Some(task) = prober_task {
                    let _ = task.await;
                }
                if let Some(kp) = kube_provider {
                    kp.join().await;
                }
                if let Some(kt) = kube_apply_task {
                    let _ = kt.await;
                }
                if let Some(a) = agent {
                    a.shutdown().await;
                }
                return Err(err.into());
            }
        };

        let mut handle = DnsDaemonHandle {
            automation: None,
            engine,
            server,
            agent,
            kube_provider,
            kube_apply_task,
            prober_shutdown_tx,
            prober_task,
        };
        if let Some(owner) = service {
            let listeners = zilliax::probe::ServingListeners {
                dot: handle.dot_addrs().to_vec(),
                https: handle.doh_addrs().to_vec(),
                ..Default::default()
            };
            let started = zilliax::Store::open(owner.state_dir).and_then(|store| {
                owner.service.start(
                    store,
                    listeners,
                    nozdormu_proto::tls::provider_for_pqc_strict(config.tls.pqc_strict),
                    |view| owner.resolver.install(view),
                )
            });
            match started {
                Ok(owner) => handle.automation = Some(owner),
                Err(error) => {
                    handle.shutdown().await;
                    return Err(error.into());
                }
            }
        }
        Ok(handle)
    }
}
