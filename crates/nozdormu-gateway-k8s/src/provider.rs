//! Embedded Kubernetes Gateway API controller provider (`--mode kubernetes`) wiring 13
//! `Reflector`s, initial-sync readiness barrier, fast `EndpointDelta` routing, and Leader-only
//! deduplicated `Status` updates.

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::time::Duration;

use nozdormu_gateway_ir::{AutoTlsSpec, GlobalFeatureGates, ProviderEvent};
use nozdormu_k8s_client::{
    KubeClient, LeaseConfig, LeaseElector, LeaseHandle, Reflector, ReflectorStore,
    StatusDeduplicator,
};
use tokio::sync::{Notify, mpsc, watch};
use tokio::task::JoinHandle;

use crate::models::{
    BackendTlsPolicy, CONTROLLER_NAME, ConfigMap, EndpointSlice, Gateway, GatewayClass, GrpcRoute,
    HttpRoute, NozdormuCachePolicy, NozdormuShieldPolicy, NozdormuTrafficPolicy, NozdormuWafPolicy,
    ReferenceGrant, Secret, Service, TcpRoute, TlsRoute, UdpRoute,
};
use crate::translator::{ClusterSnapshotInput, GatewayTranslator, TranslatorConfig};

/// Configuration for [`KubeEmbeddedProvider`].
#[derive(Debug, Clone)]
pub struct KubeProviderConfig {
    /// Controller identity matched against `GatewayClass.spec.controllerName`.
    pub controller_name: String,
    /// Optional namespace filter (empty watches cluster-wide).
    pub namespaces: Vec<String>,
    /// Namespace for the `Lease` election object.
    pub lease_namespace: String,
    /// Name of the `Lease` election object.
    pub lease_name: String,
    /// Unique holder identity (Pod name).
    pub holder_identity: String,
    /// Local Pod IP injected into Peer-Ring `self_endpoints`.
    pub pod_ip: Option<String>,
    /// Global 3-tier feature gates.
    pub global_features: GlobalFeatureGates,
    /// Optional embedded `lers-core` Auto-TLS configuration.
    pub auto_tls: Option<AutoTlsSpec>,
    /// Optional Headless Shield `Service` `(namespace, name, port)`.
    pub shield_headless_service: Option<(String, String, u16)>,
    /// Optional external `LoadBalancer` IP addresses reported in `Gateway.status.addresses`.
    pub gateway_addresses: Vec<String>,
    /// Enable `Lease` leader election and Gateway/Route Status writes.
    pub enable_status_updates: bool,
    /// Debounce window coalescing bursty Watch events.
    pub debounce: Duration,
    /// `Lease` duration.
    pub lease_duration: Duration,
    /// `Lease` renewal interval.
    pub lease_renew_interval: Duration,
}

impl Default for KubeProviderConfig {
    fn default() -> Self {
        Self {
            controller_name: CONTROLLER_NAME.to_owned(),
            namespaces: Vec::new(),
            lease_namespace: "gateway-system".to_owned(),
            lease_name: "nozdormu-gateway-leader".to_owned(),
            holder_identity: "nozdormu-edge-0".to_owned(),
            pod_ip: None,
            global_features: GlobalFeatureGates::on_demand(),
            auto_tls: None,
            shield_headless_service: None,
            gateway_addresses: Vec::new(),
            enable_status_updates: true,
            debounce: Duration::from_millis(50),
            lease_duration: Duration::from_secs(15),
            lease_renew_interval: Duration::from_secs(5),
        }
    }
}

/// Handle controlling a running [`KubeEmbeddedProvider`].
#[derive(Debug)]
pub struct KubeProviderHandle {
    synced: Arc<AtomicBool>,
    sync_notify: Arc<Notify>,
    generation: Arc<AtomicU64>,
    leader_rx: watch::Receiver<bool>,
    lease_handle: Option<LeaseHandle>,
    tasks: Vec<JoinHandle<()>>,
}

impl KubeProviderHandle {
    /// Returns `true` once all core reflectors have finished their initial `List`.
    #[must_use]
    pub fn is_synced(&self) -> bool {
        self.synced.load(Ordering::Acquire)
    }

    /// Blocks until the initial-sync barrier completes and the first snapshot is emitted.
    pub async fn wait_initial_sync(&self) {
        while !self.is_synced() {
            let n = self.sync_notify.notified();
            if self.is_synced() {
                return;
            }
            n.await;
        }
    }

    /// Returns whether this replica currently holds leadership.
    #[must_use]
    pub fn is_leader(&self) -> bool {
        *self.leader_rx.borrow()
    }

    /// Returns a cloned watch receiver firing on leadership transitions.
    #[must_use]
    pub fn subscribe_leader(&self) -> watch::Receiver<bool> {
        self.leader_rx.clone()
    }

    /// Returns the latest emitted snapshot generation.
    #[must_use]
    pub fn generation(&self) -> u64 {
        self.generation.load(Ordering::Acquire)
    }

    /// Awaits all reflector, reconciler, and lease election tasks after shutdown.
    pub async fn join(self) {
        for t in self.tasks {
            let _ = t.await;
        }
        if let Some(lh) = self.lease_handle {
            lh.join().await;
        }
    }
}

/// Embedded single-binary Kubernetes Gateway API controller (Traefik-style DX).
#[derive(Debug)]
pub struct KubeEmbeddedProvider;

struct Stores {
    gateway_classes: Arc<ReflectorStore<GatewayClass>>,
    gateways: Arc<ReflectorStore<Gateway>>,
    http_routes: Arc<ReflectorStore<HttpRoute>>,
    grpc_routes: Arc<ReflectorStore<GrpcRoute>>,
    tcp_routes: Arc<ReflectorStore<TcpRoute>>,
    tls_routes: Arc<ReflectorStore<TlsRoute>>,
    udp_routes: Arc<ReflectorStore<UdpRoute>>,
    reference_grants: Arc<ReflectorStore<ReferenceGrant>>,
    backend_tls_policies: Arc<ReflectorStore<BackendTlsPolicy>>,
    services: Arc<ReflectorStore<Service>>,
    endpoint_slices: Arc<ReflectorStore<EndpointSlice>>,
    secrets: Arc<ReflectorStore<Secret>>,
    config_maps: Arc<ReflectorStore<ConfigMap>>,
    waf_policies: Arc<ReflectorStore<NozdormuWafPolicy>>,
    cache_policies: Arc<ReflectorStore<NozdormuCachePolicy>>,
    shield_policies: Arc<ReflectorStore<NozdormuShieldPolicy>>,
    traffic_policies: Arc<ReflectorStore<NozdormuTrafficPolicy>>,
}

impl Stores {
    fn new() -> Self {
        Self {
            gateway_classes: Arc::new(ReflectorStore::new()),
            gateways: Arc::new(ReflectorStore::new()),
            http_routes: Arc::new(ReflectorStore::new()),
            grpc_routes: Arc::new(ReflectorStore::new()),
            tcp_routes: Arc::new(ReflectorStore::new()),
            tls_routes: Arc::new(ReflectorStore::new()),
            udp_routes: Arc::new(ReflectorStore::new()),
            reference_grants: Arc::new(ReflectorStore::new()),
            backend_tls_policies: Arc::new(ReflectorStore::new()),
            services: Arc::new(ReflectorStore::new()),
            endpoint_slices: Arc::new(ReflectorStore::new()),
            secrets: Arc::new(ReflectorStore::new()),
            config_maps: Arc::new(ReflectorStore::new()),
            waf_policies: Arc::new(ReflectorStore::new()),
            cache_policies: Arc::new(ReflectorStore::new()),
            shield_policies: Arc::new(ReflectorStore::new()),
            traffic_policies: Arc::new(ReflectorStore::new()),
        }
    }

    async fn wait_all_synced(&self) {
        self.gateway_classes.wait_synced().await;
        self.gateways.wait_synced().await;
        self.http_routes.wait_synced().await;
        self.grpc_routes.wait_synced().await;
        self.tcp_routes.wait_synced().await;
        self.tls_routes.wait_synced().await;
        self.udp_routes.wait_synced().await;
        self.reference_grants.wait_synced().await;
        self.backend_tls_policies.wait_synced().await;
        self.services.wait_synced().await;
        self.endpoint_slices.wait_synced().await;
        self.secrets.wait_synced().await;
        self.config_maps.wait_synced().await;
        self.waf_policies.wait_synced().await;
        self.cache_policies.wait_synced().await;
        self.shield_policies.wait_synced().await;
        self.traffic_policies.wait_synced().await;
    }

    fn snapshot_input(&self) -> ClusterSnapshotInput {
        ClusterSnapshotInput {
            gateway_classes: self.gateway_classes.list(),
            gateways: self.gateways.list(),
            http_routes: self.http_routes.list(),
            grpc_routes: self.grpc_routes.list(),
            tcp_routes: self.tcp_routes.list(),
            tls_routes: self.tls_routes.list(),
            udp_routes: self.udp_routes.list(),
            reference_grants: self.reference_grants.list(),
            backend_tls_policies: self.backend_tls_policies.list(),
            services: self.services.list(),
            endpoint_slices: self.endpoint_slices.list(),
            secrets: self.secrets.list(),
            config_maps: self.config_maps.list(),
            waf_policies: self.waf_policies.list(),
            cache_policies: self.cache_policies.list(),
            shield_policies: self.shield_policies.list(),
            traffic_policies: self.traffic_policies.list(),
        }
    }
}

impl KubeEmbeddedProvider {
    /// Spawns all Kubernetes reflectors, optional `Lease` leader election, and the reconciler
    /// loop emitting [`ProviderEvent`]s to `tx`.
    #[must_use]
    #[allow(clippy::too_many_lines)]
    pub fn spawn(
        client: KubeClient,
        cfg: KubeProviderConfig,
        tx: mpsc::Sender<ProviderEvent>,
        mut shutdown: watch::Receiver<bool>,
    ) -> KubeProviderHandle {
        let stores = Arc::new(Stores::new());
        let full_dirty = Arc::new(Notify::new());
        let (delta_tx, mut delta_rx) = mpsc::channel::<EndpointSlice>(128);
        let synced = Arc::new(AtomicBool::new(false));
        let sync_notify = Arc::new(Notify::new());
        let generation = Arc::new(AtomicU64::new(0));
        let mut tasks = Vec::new();

        macro_rules! watch_col {
            ($store:ident, $path:expr, $kind:literal, $opt:expr) => {{
                let notify = Arc::clone(&full_dirty);
                tasks.push(Reflector::spawn(
                    client.clone(),
                    $path.to_owned(),
                    $kind,
                    Arc::clone(&stores.$store),
                    $opt,
                    move |_| notify.notify_one(),
                    shutdown.clone(),
                ));
            }};
        }

        watch_col!(
            gateway_classes,
            "/apis/gateway.networking.k8s.io/v1/gatewayclasses",
            "GatewayClass",
            false
        );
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
            grpc_routes,
            "/apis/gateway.networking.k8s.io/v1/grpcroutes",
            "GRPCRoute",
            true
        );
        watch_col!(
            tcp_routes,
            "/apis/gateway.networking.k8s.io/v1alpha2/tcproutes",
            "TCPRoute",
            true
        );
        watch_col!(
            tls_routes,
            "/apis/gateway.networking.k8s.io/v1alpha2/tlsroutes",
            "TLSRoute",
            true
        );
        watch_col!(
            udp_routes,
            "/apis/gateway.networking.k8s.io/v1alpha2/udproutes",
            "UDPRoute",
            true
        );
        watch_col!(
            reference_grants,
            "/apis/gateway.networking.k8s.io/v1beta1/referencegrants",
            "ReferenceGrant",
            true
        );
        watch_col!(
            backend_tls_policies,
            "/apis/gateway.networking.k8s.io/v1alpha3/backendtlspolicies",
            "BackendTLSPolicy",
            true
        );
        watch_col!(services, "/api/v1/services", "Service", false);
        watch_col!(secrets, "/api/v1/secrets", "Secret", false);
        watch_col!(config_maps, "/api/v1/configmaps", "ConfigMap", true);
        watch_col!(
            waf_policies,
            "/apis/gateway.nozdormu.io/v1alpha1/nozdormuwafpolicies",
            "NozdormuWafPolicy",
            true
        );
        watch_col!(
            cache_policies,
            "/apis/gateway.nozdormu.io/v1alpha1/nozdormucachepolicies",
            "NozdormuCachePolicy",
            true
        );
        watch_col!(
            shield_policies,
            "/apis/gateway.nozdormu.io/v1alpha1/nozdormushieldpolicies",
            "NozdormuShieldPolicy",
            true
        );
        watch_col!(
            traffic_policies,
            "/apis/gateway.nozdormu.io/v1alpha1/nozdormutrafficpolicies",
            "NozdormuTrafficPolicy",
            true
        );

        // EndpointSlice uses fast EndpointDelta path on watch updates.
        {
            let notify_es = Arc::clone(&full_dirty);
            let dtx = delta_tx;
            tasks.push(Reflector::spawn(
                client.clone(),
                "/apis/discovery.k8s.io/v1/endpointslices".to_owned(),
                "EndpointSlice",
                Arc::clone(&stores.endpoint_slices),
                false,
                move |chg| {
                    if let Some(item) = chg.event_item {
                        let _ = dtx.try_send(item);
                    } else {
                        notify_es.notify_one();
                    }
                },
                shutdown.clone(),
            ));
        }

        let need_lease =
            cfg.enable_status_updates || cfg.auto_tls.as_ref().is_some_and(|a| a.enabled);
        let (lease_handle, leader_rx) = if need_lease {
            let mut lcfg = LeaseConfig::new(
                cfg.lease_namespace.clone(),
                cfg.lease_name.clone(),
                cfg.holder_identity.clone(),
            );
            lcfg.lease_duration = cfg.lease_duration;
            lcfg.renew_interval = cfg.lease_renew_interval;
            let lh = LeaseElector::spawn(client.clone(), lcfg, shutdown.clone());
            let rx = lh.subscribe();
            (Some(lh), rx)
        } else {
            let (_tx, rx) = watch::channel(false);
            (None, rx)
        };

        let synced_bg = Arc::clone(&synced);
        let sync_notify_bg = Arc::clone(&sync_notify);
        let gen_bg = Arc::clone(&generation);
        let leader_bg = leader_rx.clone();
        let trans_cfg = TranslatorConfig {
            controller_name: cfg.controller_name,
            global_features: cfg.global_features,
            pod_ip: cfg.pod_ip,
            auto_tls: cfg.auto_tls,
            shield_headless_service: cfg.shield_headless_service,
            gateway_addresses: cfg.gateway_addresses,
        };
        let enable_status = cfg.enable_status_updates;
        let debounce = cfg.debounce;

        let reconciler = tokio::spawn(async move {
            tokio::select! {
                () = stores.wait_all_synced() => {}
                changed = shutdown.changed() => {
                    if changed.is_err() || *shutdown.borrow() {
                        return;
                    }
                }
            }

            let mut dedup = StatusDeduplicator::new();
            let emit_full =
                async |gen_num: u64, dedup: &mut StatusDeduplicator, leader: bool| -> bool {
                    let input = stores.snapshot_input();
                    let out = GatewayTranslator::translate(&input, &trans_cfg, gen_num, gen_num);
                    if tx
                        .send(ProviderEvent::FullSnapshot(Box::new(out.snapshot)))
                        .await
                        .is_err()
                    {
                        return false;
                    }
                    if enable_status && leader {
                        for upd in out
                            .gateway_class_statuses
                            .into_iter()
                            .chain(out.gateway_statuses)
                            .chain(out.route_statuses)
                            .chain(out.policy_statuses)
                        {
                            if dedup.should_patch(
                                &upd.resource_path,
                                upd.observed_generation,
                                &upd.status_json,
                            ) && let Err(err) = client
                                .patch_status_merge(&upd.resource_path, &upd.status_json)
                                .await
                            {
                                tracing::warn!(
                                    path = %upd.resource_path,
                                    error = %err,
                                    "failed to patch Gateway API status"
                                );
                            }
                        }
                    }
                    true
                };

            let g1 = gen_bg.fetch_add(1, Ordering::AcqRel) + 1;
            let initial_leader = *leader_bg.borrow();
            if !emit_full(g1, &mut dedup, initial_leader).await {
                return;
            }
            synced_bg.store(true, Ordering::Release);
            sync_notify_bg.notify_waiters();

            let mut leader_watch = leader_bg;
            loop {
                tokio::select! {
                    () = full_dirty.notified() => {
                        if !debounce.is_zero() {
                            tokio::time::sleep(debounce).await;
                        }
                        let g = gen_bg.fetch_add(1, Ordering::AcqRel) + 1;
                        let is_leader = *leader_watch.borrow();
                        if !emit_full(g, &mut dedup, is_leader).await {
                            break;
                        }
                    }
                    Some(es) = delta_rx.recv() => {
                        let input = stores.snapshot_input();
                        let deltas = GatewayTranslator::translate_endpoint_slice_deltas(&input, &es);
                        for d in deltas {
                            if tx.send(ProviderEvent::EndpointDelta(d)).await.is_err() {
                                return;
                            }
                        }
                    }
                    changed = leader_watch.changed() => {
                        if changed.is_ok() && *leader_watch.borrow() {
                            // Newly elected leader: flush status updates.
                            dedup = StatusDeduplicator::new();
                            let g = gen_bg.fetch_add(1, Ordering::AcqRel) + 1;
                            if !emit_full(g, &mut dedup, true).await {
                                break;
                            }
                        }
                    }
                    changed = shutdown.changed() => {
                        if changed.is_err() || *shutdown.borrow() {
                            break;
                        }
                    }
                }
            }
        });
        tasks.push(reconciler);

        KubeProviderHandle {
            synced,
            sync_notify,
            generation,
            leader_rx,
            lease_handle,
            tasks,
        }
    }
}
