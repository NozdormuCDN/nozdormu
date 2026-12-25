//! Kubernetes Watch provider emitting synthesized [`DnsClusterSnapshot`] updates.

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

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

/// Snapshot of a single Kubernetes Reflector collection's sync health.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KubeWatchResourceStats {
    /// Logical Kubernetes resource kind (e.g. `"Service"`, `"EndpointSlice"`).
    pub kind: &'static str,
    /// Whether this reflector is enabled in the current configuration.
    pub enabled: bool,
    /// Whether initial `List` synchronization completed.
    pub synced: bool,
    /// Number of objects held in the local reflector cache at the last reconcile.
    pub items: usize,
    /// Total full `List` / `410 Gone` relist events observed.
    pub relists_total: u64,
    /// Total incremental `Watch` mutation events observed.
    pub watch_events_total: u64,
}

/// Point-in-time snapshot of all Kubernetes Watch health metrics.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct KubeWatchMetricsSnapshot {
    /// Per-resource reflector stats.
    pub resources: Vec<KubeWatchResourceStats>,
    /// Unix epoch timestamp in seconds of the most recent compiled DNS snapshot (`0` if none yet).
    pub last_sync_unix_secs: u64,
}

#[derive(Debug)]
struct WatchKindCounters {
    kind: &'static str,
    enabled: AtomicBool,
    synced: AtomicBool,
    items: AtomicUsize,
    relists_total: AtomicU64,
    watch_events_total: AtomicU64,
}

impl WatchKindCounters {
    const fn new(kind: &'static str) -> Self {
        Self {
            kind,
            enabled: AtomicBool::new(false),
            synced: AtomicBool::new(false),
            items: AtomicUsize::new(0),
            relists_total: AtomicU64::new(0),
            watch_events_total: AtomicU64::new(0),
        }
    }
}

/// Lock-free atomic Watch telemetry maintained by [`KubeDnsProvider`].
#[derive(Debug)]
pub struct KubeWatchTelemetry {
    slots: [WatchKindCounters; 7],
    last_sync_unix_secs: AtomicU64,
}

impl Default for KubeWatchTelemetry {
    fn default() -> Self {
        Self::new()
    }
}

impl KubeWatchTelemetry {
    const IDX_GATEWAY: usize = 0;
    const IDX_HTTPROUTE: usize = 1;
    const IDX_ZONE: usize = 2;
    const IDX_GSLB_POOL: usize = 3;
    const IDX_SERVICE: usize = 4;
    const IDX_ENDPOINT_SLICE: usize = 5;
    const IDX_NODE: usize = 6;

    /// Creates zero-initialized [`KubeWatchTelemetry`].
    #[must_use]
    pub const fn new() -> Self {
        Self {
            slots: [
                WatchKindCounters::new("Gateway"),
                WatchKindCounters::new("HTTPRoute"),
                WatchKindCounters::new("NozdormuDnsZone"),
                WatchKindCounters::new("NozdormuGslbPool"),
                WatchKindCounters::new("Service"),
                WatchKindCounters::new("EndpointSlice"),
                WatchKindCounters::new("Node"),
            ],
            last_sync_unix_secs: AtomicU64::new(0),
        }
    }

    fn set_enabled(&self, idx: usize, enabled: bool) {
        self.slots[idx].enabled.store(enabled, Ordering::Relaxed);
    }

    fn record_event(&self, idx: usize, is_relist: bool) {
        if is_relist {
            self.slots[idx]
                .relists_total
                .fetch_add(1, Ordering::Relaxed);
        } else {
            self.slots[idx]
                .watch_events_total
                .fetch_add(1, Ordering::Relaxed);
        }
    }

    fn update_state(&self, idx: usize, synced: bool, items: usize) {
        self.slots[idx].synced.store(synced, Ordering::Relaxed);
        self.slots[idx].items.store(items, Ordering::Relaxed);
    }

    fn mark_reconciled(&self) {
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |d| d.as_secs());
        self.last_sync_unix_secs.store(now, Ordering::Relaxed);
    }

    /// Reads a point-in-time [`KubeWatchMetricsSnapshot`] without acquiring locks.
    #[must_use]
    pub fn snapshot(&self) -> KubeWatchMetricsSnapshot {
        let resources = self
            .slots
            .iter()
            .filter(|s| s.enabled.load(Ordering::Relaxed))
            .map(|s| KubeWatchResourceStats {
                kind: s.kind,
                enabled: true,
                synced: s.synced.load(Ordering::Relaxed),
                items: s.items.load(Ordering::Relaxed),
                relists_total: s.relists_total.load(Ordering::Relaxed),
                watch_events_total: s.watch_events_total.load(Ordering::Relaxed),
            })
            .collect();
        KubeWatchMetricsSnapshot {
            resources,
            last_sync_unix_secs: self.last_sync_unix_secs.load(Ordering::Relaxed),
        }
    }
}

/// Handle controlling a running [`KubeDnsProvider`].
#[derive(Debug)]
pub struct KubeDnsProviderHandle {
    synced: Arc<AtomicBool>,
    sync_notify: Arc<Notify>,
    revision: Arc<AtomicU64>,
    telemetry: Arc<KubeWatchTelemetry>,
    tasks: Vec<JoinHandle<()>>,
}

impl KubeDnsProviderHandle {
    /// Returns a shared handle to the lock-free [`KubeWatchTelemetry`] counters.
    #[must_use]
    pub fn telemetry(&self) -> Arc<KubeWatchTelemetry> {
        Arc::clone(&self.telemetry)
    }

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
        let telemetry = Arc::new(KubeWatchTelemetry::new());

        let mut tasks = Vec::new();
        macro_rules! watch_col {
            ($store:ident, $path:expr, $kind:literal, $opt:expr, $idx:expr) => {{
                telemetry.set_enabled($idx, true);
                let n = Arc::clone(&dirty);
                let tel = Arc::clone(&telemetry);
                tasks.push(Reflector::spawn(
                    client.clone(),
                    $path.to_owned(),
                    $kind,
                    Arc::clone(&$store),
                    $opt,
                    move |ev| {
                        tel.record_event($idx, ev.event_item.is_none());
                        n.notify_one();
                    },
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
                true,
                KubeWatchTelemetry::IDX_GATEWAY
            );
            watch_col!(
                http_routes,
                "/apis/gateway.networking.k8s.io/v1/httproutes",
                "HTTPRoute",
                true,
                KubeWatchTelemetry::IDX_HTTPROUTE
            );
            watch_col!(
                zones,
                "/apis/dns.nozdormu.io/v1alpha1/nozdormudnszones",
                "NozdormuDnsZone",
                true,
                KubeWatchTelemetry::IDX_ZONE
            );
            watch_col!(
                gslb_pools,
                "/apis/dns.nozdormu.io/v1alpha1/nozdormugslbpools",
                "NozdormuGslbPool",
                true,
                KubeWatchTelemetry::IDX_GSLB_POOL
            );
        }

        let cluster_cfg = cfg.cluster_dns.clone();
        let watch_nodes = cfg.watch_nodes;
        if cluster_cfg.is_some() {
            watch_col!(
                services,
                "/api/v1/services",
                "Service",
                false,
                KubeWatchTelemetry::IDX_SERVICE
            );
            watch_col!(
                endpoint_slices,
                "/apis/discovery.k8s.io/v1/endpointslices",
                "EndpointSlice",
                false,
                KubeWatchTelemetry::IDX_ENDPOINT_SLICE
            );
            if watch_nodes {
                watch_col!(
                    nodes,
                    "/api/v1/nodes",
                    "Node",
                    true,
                    KubeWatchTelemetry::IDX_NODE
                );
            }
        }

        let synced_bg = Arc::clone(&synced);
        let notify_bg = Arc::clone(&sync_notify);
        let rev_bg = Arc::clone(&revision);
        let tel_bg = Arc::clone(&telemetry);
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
                    let gw_list = gateways.list();
                    let hr_list = http_routes.list();
                    let z_list = zones.list();
                    let pools_list = gslb_pools.list();
                    tel_bg.update_state(
                        KubeWatchTelemetry::IDX_GATEWAY,
                        gateways.is_synced(),
                        gw_list.len(),
                    );
                    tel_bg.update_state(
                        KubeWatchTelemetry::IDX_HTTPROUTE,
                        http_routes.is_synced(),
                        hr_list.len(),
                    );
                    tel_bg.update_state(
                        KubeWatchTelemetry::IDX_ZONE,
                        zones.is_synced(),
                        z_list.len(),
                    );
                    tel_bg.update_state(
                        KubeWatchTelemetry::IDX_GSLB_POOL,
                        gslb_pools.is_synced(),
                        pools_list.len(),
                    );
                    let input = DnsClusterInput {
                        gateways: gw_list,
                        http_routes: hr_list,
                        zones: z_list,
                        gslb_pools: pools_list,
                    };
                    DnsK8sTranslator::translate(&input, &trans_cfg, rev)
                } else {
                    DnsK8sTranslator::translate(&DnsClusterInput::default(), &trans_cfg, rev)
                };
                let cluster_dns = cluster_cfg.as_ref().and_then(|cc| {
                    let svc_list = services.list();
                    let es_list = endpoint_slices.list();
                    let node_list = if watch_nodes {
                        nodes.list()
                    } else {
                        Vec::new()
                    };
                    tel_bg.update_state(
                        KubeWatchTelemetry::IDX_SERVICE,
                        services.is_synced(),
                        svc_list.len(),
                    );
                    tel_bg.update_state(
                        KubeWatchTelemetry::IDX_ENDPOINT_SLICE,
                        endpoint_slices.is_synced(),
                        es_list.len(),
                    );
                    if watch_nodes {
                        tel_bg.update_state(
                            KubeWatchTelemetry::IDX_NODE,
                            nodes.is_synced(),
                            node_list.len(),
                        );
                    }
                    let ci = ClusterDnsInput {
                        services: svc_list,
                        endpoint_slices: es_list,
                        nodes: node_list,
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
                tel_bg.mark_reconciled();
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
            telemetry,
            tasks,
        }
    }
}
