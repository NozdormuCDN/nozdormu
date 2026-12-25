//! Kubernetes Watch provider emitting synthesized [`DnsClusterSnapshot`] updates.

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::time::Duration;

use nozdormu_dns_gslb::{ClusterDnsConfig, ClusterDnsSnapshot, NodeHostEntry};
use nozdormu_k8s_client::{KubeClient, Reflector, ReflectorStore};
use nozdormu_proto::DnsClusterSnapshot;
use tokio::sync::{Notify, mpsc, watch};
use tokio::task::JoinHandle;
use tracing::warn;

use crate::cluster_translator::{ClusterDnsInput, ClusterDnsTranslator};
use crate::models::{
    DnsGateway, DnsHttpRoute, KubeEndpointSlice, KubeNode, KubeService, NozdormuDnsZone,
    NozdormuGslbPool,
};
use crate::translator::{DnsClusterInput, DnsK8sTranslator, DnsTranslatorConfig};

/// Unified update emitted by [`KubeDnsProvider::spawn_unified`].
#[derive(Debug, Clone)]
pub struct KubeDnsUpdate {
    /// Translated `ExternalDNS` / `GSLB` / `ACME DNS-01` authoritative snapshot.
    pub external: DnsClusterSnapshot,
    /// Translated Kubernetes Cluster DNS (`cluster.local` + `NodeHosts` + `PTR`) snapshot.
    pub cluster_dns: Option<Arc<ClusterDnsSnapshot>>,
}

/// Configuration for [`KubeDnsProvider`].
#[derive(Debug, Clone)]
pub struct KubeDnsProviderConfig {
    /// Translator settings for `ExternalDNS` / `GSLB`.
    pub translator: DnsTranslatorConfig,
    /// Whether to watch `Gateway`, `HTTPRoute`, `NozdormuDnsZone`, and `NozdormuGslbPool`.
    pub enable_external_dns: bool,
    /// When `Some`, enables `Service`, `EndpointSlice`, and optional `Node` Cluster DNS sync.
    pub cluster_dns: Option<ClusterDnsConfig>,
    /// Whether to watch `/api/v1/nodes` when `cluster_dns` is enabled (replaces K3s `NodeHosts`).
    pub watch_nodes: bool,
    /// Optional static host entries merged into Cluster DNS `hosts_forward` and `PTR`.
    pub static_hosts: Vec<NodeHostEntry>,
    /// Debounce window coalescing Watch bursts.
    pub debounce: Duration,
}

impl Default for KubeDnsProviderConfig {
    fn default() -> Self {
        Self {
            translator: DnsTranslatorConfig::default(),
            enable_external_dns: true,
            cluster_dns: None,
            watch_nodes: true,
            static_hosts: Vec::new(),
            debounce: Duration::from_millis(50),
        }
    }
}

/// Handle controlling a running [`KubeDnsProvider`].
#[derive(Debug)]
pub struct KubeDnsProviderHandle {
    synced: Arc<AtomicBool>,
    sync_notify: Arc<Notify>,
    revision: Arc<AtomicU64>,
    tasks: Vec<JoinHandle<()>>,
}

impl KubeDnsProviderHandle {
    /// Returns `true` once all core reflectors completed their initial `List`.
    #[must_use]
    pub fn is_synced(&self) -> bool {
        self.synced.load(Ordering::Acquire)
    }

    /// Waits for initial Kubernetes sync completion.
    pub async fn wait_initial_sync(&self) {
        while !self.is_synced() {
            let n = self.sync_notify.notified();
            if self.is_synced() {
                return;
            }
            n.await;
        }
    }

    /// Returns the latest synthesized DNS snapshot revision.
    #[must_use]
    pub fn revision(&self) -> u64 {
        self.revision.load(Ordering::Acquire)
    }

    /// Awaits all background reflector and reconciler tasks after shutdown.
    pub async fn join(self) {
        for t in self.tasks {
            let _ = t.await;
        }
    }
}

/// Embedded Kubernetes ExternalDNS/GSLB/DNS-01 provider for `nozdormu-dns`.
#[derive(Debug)]
pub struct KubeDnsProvider;

impl KubeDnsProvider {
    /// Spawns reflectors for `Gateway`, `HTTPRoute`, `NozdormuDnsZone`, and `NozdormuGslbPool`,
    /// emitting debounced [`DnsClusterSnapshot`]s onto `tx`.
    #[must_use]
    pub fn spawn(
        client: &KubeClient,
        cfg: KubeDnsProviderConfig,
        tx: mpsc::Sender<DnsClusterSnapshot>,
        shutdown: watch::Receiver<bool>,
    ) -> KubeDnsProviderHandle {
        let (utx, mut urx) = mpsc::channel::<KubeDnsUpdate>(32);
        let handle = Self::spawn_unified(client, cfg, utx, shutdown);
        tokio::spawn(async move {
            while let Some(u) = urx.recv().await {
                if tx.send(u.external).await.is_err() {
                    break;
                }
            }
        });
        handle
    }

    /// Spawns unified reflectors for `ExternalDNS`/`GSLB` and/or Kubernetes Cluster DNS
    /// (`Service`, `EndpointSlice`, `Node`), emitting debounced [`KubeDnsUpdate`] snapshots.
    #[must_use]
    #[allow(clippy::too_many_lines)]
    pub fn spawn_unified(
        client: &KubeClient,
        cfg: KubeDnsProviderConfig,
        tx: mpsc::Sender<KubeDnsUpdate>,
        mut shutdown: watch::Receiver<bool>,
    ) -> KubeDnsProviderHandle {
        let gateways = Arc::new(ReflectorStore::<DnsGateway>::new());
        let http_routes = Arc::new(ReflectorStore::<DnsHttpRoute>::new());
        let zones = Arc::new(ReflectorStore::<NozdormuDnsZone>::new());
        let gslb_pools = Arc::new(ReflectorStore::<NozdormuGslbPool>::new());
        let services = Arc::new(ReflectorStore::<KubeService>::new());
        let endpoint_slices = Arc::new(ReflectorStore::<KubeEndpointSlice>::new());
        let nodes = Arc::new(ReflectorStore::<KubeNode>::new());

        let dirty = Arc::new(Notify::new());
        let synced = Arc::new(AtomicBool::new(false));
        let sync_notify = Arc::new(Notify::new());
        let revision = Arc::new(AtomicU64::new(0));

        let mut tasks = Vec::new();
        macro_rules! watch_col {
            ($store:ident, $path:expr, $kind:literal, $opt:expr) => {{
                let n = Arc::clone(&dirty);
                tasks.push(Reflector::spawn(
                    client.clone(),
                    $path.to_owned(),
                    $kind,
                    Arc::clone(&$store),
                    $opt,
                    move |_| n.notify_one(),
                    shutdown.clone(),
                ));
            }};
        }

        let ext_enabled = cfg.enable_external_dns;
        if ext_enabled {
            watch_col!(
                gateways,
                "/apis/gateway.networking.k8s.io/v1/gateways",
                "Gateway",
                true
            );
            watch_col!(
                http_routes,
                "/apis/gateway.networking.k8s.io/v1/httproutes",
                "HTTPRoute",
                true
            );
            watch_col!(
                zones,
                "/apis/dns.nozdormu.io/v1alpha1/nozdormudnszones",
                "NozdormuDnsZone",
                true
            );
            watch_col!(
                gslb_pools,
                "/apis/dns.nozdormu.io/v1alpha1/nozdormugslbpools",
                "NozdormuGslbPool",
                true
            );
        }

        let cluster_cfg = cfg.cluster_dns.clone();
        let watch_nodes = cfg.watch_nodes;
        if cluster_cfg.is_some() {
            watch_col!(services, "/api/v1/services", "Service", false);
            watch_col!(
                endpoint_slices,
                "/apis/discovery.k8s.io/v1/endpointslices",
                "EndpointSlice",
                false
            );
            if watch_nodes {
                watch_col!(nodes, "/api/v1/nodes", "Node", true);
            }
        }

        let synced_bg = Arc::clone(&synced);
        let notify_bg = Arc::clone(&sync_notify);
        let rev_bg = Arc::clone(&revision);
        let debounce = cfg.debounce;
        let trans_cfg = cfg.translator;
        let static_hosts = cfg.static_hosts;

        tasks.push(tokio::spawn(async move {
            tokio::select! {
                () = async {
                    if ext_enabled {
                        gateways.wait_synced().await;
                        http_routes.wait_synced().await;
                        zones.wait_synced().await;
                        gslb_pools.wait_synced().await;
                    }
                    if cluster_cfg.is_some() {
                        services.wait_synced().await;
                        endpoint_slices.wait_synced().await;
                        if watch_nodes {
                            nodes.wait_synced().await;
                        }
                    }
                } => {}
                changed = shutdown.changed() => {
                    if changed.is_err() || *shutdown.borrow() {
                        return;
                    }
                }
            }

            let build_update = |rev: u64| {
                let external = if ext_enabled {
                    let input = DnsClusterInput {
                        gateways: gateways.list(),
                        http_routes: http_routes.list(),
                        zones: zones.list(),
                        gslb_pools: gslb_pools.list(),
                    };
                    DnsK8sTranslator::translate(&input, &trans_cfg, rev)
                } else {
                    DnsK8sTranslator::translate(&DnsClusterInput::default(), &trans_cfg, rev)
                };
                let cluster_dns = cluster_cfg.as_ref().and_then(|cc| {
                    let ci = ClusterDnsInput {
                        services: services.list(),
                        endpoint_slices: endpoint_slices.list(),
                        nodes: if watch_nodes {
                            nodes.list()
                        } else {
                            Vec::new()
                        },
                        static_hosts: static_hosts.clone(),
                    };
                    match ClusterDnsTranslator::translate(&ci, cc) {
                        Ok(snap) => Some(Arc::new(snap)),
                        Err(err) => {
                            warn!(error = %err, "failed to compile ClusterDnsSnapshot");
                            None
                        }
                    }
                });
                KubeDnsUpdate {
                    external,
                    cluster_dns,
                }
            };

            let r1 = rev_bg.fetch_add(1, Ordering::AcqRel) + 1;
            if tx.send(build_update(r1)).await.is_err() {
                return;
            }
            synced_bg.store(true, Ordering::Release);
            notify_bg.notify_waiters();

            loop {
                tokio::select! {
                    () = dirty.notified() => {
                        if !debounce.is_zero() {
                            tokio::time::sleep(debounce).await;
                        }
                        let r = rev_bg.fetch_add(1, Ordering::AcqRel) + 1;
                        if tx.send(build_update(r)).await.is_err() {
                            break;
                        }
                    }
                    changed = shutdown.changed() => {
                        if changed.is_err() || *shutdown.borrow() {
                            break;
                        }
                    }
                }
            }
        }));

        KubeDnsProviderHandle {
            synced,
            sync_notify,
            revision,
            tasks,
        }
    }
}
