//! Kubernetes Watch provider emitting synthesized [`DnsClusterSnapshot`] updates.

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::time::Duration;

use nozdormu_k8s_client::{KubeClient, Reflector, ReflectorStore};
use nozdormu_proto::DnsClusterSnapshot;
use tokio::sync::{Notify, mpsc, watch};
use tokio::task::JoinHandle;

use crate::models::{DnsGateway, DnsHttpRoute, NozdormuDnsZone, NozdormuGslbPool};
use crate::translator::{DnsClusterInput, DnsK8sTranslator, DnsTranslatorConfig};

/// Configuration for [`KubeDnsProvider`].
#[derive(Debug, Clone)]
pub struct KubeDnsProviderConfig {
    /// Translator settings.
    pub translator: DnsTranslatorConfig,
    /// Debounce window coalescing Watch bursts.
    pub debounce: Duration,
}

impl Default for KubeDnsProviderConfig {
    fn default() -> Self {
        Self {
            translator: DnsTranslatorConfig::default(),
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
    #[allow(clippy::too_many_lines)]
    pub fn spawn(
        client: &KubeClient,
        cfg: KubeDnsProviderConfig,
        tx: mpsc::Sender<DnsClusterSnapshot>,
        mut shutdown: watch::Receiver<bool>,
    ) -> KubeDnsProviderHandle {
        let gateways = Arc::new(ReflectorStore::<DnsGateway>::new());
        let http_routes = Arc::new(ReflectorStore::<DnsHttpRoute>::new());
        let zones = Arc::new(ReflectorStore::<NozdormuDnsZone>::new());
        let gslb_pools = Arc::new(ReflectorStore::<NozdormuGslbPool>::new());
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

        watch_col!(
            gateways,
            "/apis/gateway.networking.k8s.io/v1/gateways",
            "Gateway",
            false
        );
        watch_col!(
            http_routes,
            "/apis/gateway.networking.k8s.io/v1/httproutes",
            "HTTPRoute",
            false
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

        let synced_bg = Arc::clone(&synced);
        let notify_bg = Arc::clone(&sync_notify);
        let rev_bg = Arc::clone(&revision);
        let debounce = cfg.debounce;
        let trans_cfg = cfg.translator;

        tasks.push(tokio::spawn(async move {
            tokio::select! {
                () = async {
                    gateways.wait_synced().await;
                    http_routes.wait_synced().await;
                    zones.wait_synced().await;
                    gslb_pools.wait_synced().await;
                } => {}
                changed = shutdown.changed() => {
                    if changed.is_err() || *shutdown.borrow() {
                        return;
                    }
                }
            }

            let build_and_send = |rev: u64| {
                let input = DnsClusterInput {
                    gateways: gateways.list(),
                    http_routes: http_routes.list(),
                    zones: zones.list(),
                    gslb_pools: gslb_pools.list(),
                };
                DnsK8sTranslator::translate(&input, &trans_cfg, rev)
            };

            let r1 = rev_bg.fetch_add(1, Ordering::AcqRel) + 1;
            if tx.send(build_and_send(r1)).await.is_err() {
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
                        if tx.send(build_and_send(r)).await.is_err() {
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
