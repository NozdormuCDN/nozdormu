//! Embedded Kubernetes Gateway API controller provider (`--mode kubernetes`) wiring 13
//! `Reflector`s, initial-sync readiness barrier, fast `EndpointDelta` routing, and Leader-only
//! deduplicated `Status` updates.

use std::collections::{BTreeMap, HashMap, HashSet};
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::time::Duration;

use nozdormu_gateway_ir::{EndpointDelta, GlobalFeatureGates, ProviderEvent};
use nozdormu_k8s_client::{
    KubeClient, KubeClientConfig, KubeError, LeaseConfig, LeaseElector, LeaseHandle, Reflector,
    ReflectorStore, StatusDeduplicator,
};
use nozdormu_proto::UpstreamPoolId;
use serde::{Deserialize, Serialize};
use serde_json::json;
use tokio::sync::{Notify, mpsc, watch};
use tokio::task::JoinHandle;

use crate::https::{Controller, Desired};
use crate::models::{
    BackendTlsPolicy, CONTROLLER_NAME, ConfigMap, EndpointSlice, Gateway, GatewayClass, GrpcRoute,
    HttpRoute, KubeNamespace, NozdormuCachePolicy, NozdormuMeshPolicy, NozdormuShieldPolicy,
    NozdormuTrafficPolicy, NozdormuWafPolicy, ReferenceGrant, Secret, Service, TcpRoute, TlsRoute,
    UdpRoute,
};
use crate::translator::{
    ClusterSnapshotInput, DesiredGatewayService, GatewayTranslator, MANAGED_BY_LABEL,
    MANAGED_BY_VALUE, MANAGED_GW_NAME_LABEL, MANAGED_GW_NAMESPACE_LABEL, TranslatorConfig,
};

/// Configuration for [`KubeEmbeddedProvider`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct KubeProviderConfig {
    #[doc = "Path to kubeconfig for out-of-cluster operation."]
    pub kubeconfig_path: Option<PathBuf>,
    #[doc = "Explicit local API server for an unauthenticated fixture."]
    pub server_url: Option<String>,
    #[doc = "Kubernetes service address override."]
    pub in_cluster_host: Option<String>,
    #[doc = "Kubernetes service port override."]
    pub in_cluster_port: Option<String>,
    /// Controller identity matched against `GatewayClass.spec.controllerName`.
    pub controller_name: String,
    #[doc = "Namespaces with readable Secret collections. An empty list uses a cluster-wide watch."]
    pub namespaces: Vec<String>,
    /// Namespace for the `Lease` election object.
    pub lease_namespace: String,
    /// Name of the `Lease` election object.
    pub lease_name: String,
    /// Unique holder identity (Pod name).
    pub pod_name: Option<String>,
    /// Local Pod IP injected into Peer-Ring `self_endpoints`.
    pub pod_ip: Option<String>,
    /// Global 3-tier feature gates.
    #[serde(skip)]
    pub global_features: GlobalFeatureGates,
    #[doc = "Automatic HTTPS policy for one authorized Gateway."]
    pub auto_tls: Option<crate::HttpsPolicy>,
    /// Optional Headless Shield `Service` `(namespace, name, port)`.
    pub shield_headless_service: Option<(String, String, u16)>,
    /// Optional external `LoadBalancer` IP addresses reported in `Gateway.status.addresses`.
    pub gateway_addresses: Vec<String>,
    /// Automatically create/reconcile one Kubernetes `Service` per owned `Gateway` so multiple
    /// Gateways obtain distinct IPs and isolated internal listener ports.
    pub auto_provision_service: bool,
    /// Service type used when `auto_provision_service = true` (default `"ClusterIP"`).
    pub service_type: String,
    /// Pod selector labels written into auto-provisioned Gateway `Service`s.
    pub service_selector: BTreeMap<String, String>,
    /// Enable `Lease` leader election and Gateway/Route Status writes.
    pub enable_status_updates: bool,
    /// Debounce window coalescing bursty Watch events.
    #[serde(skip)]
    pub debounce: Duration,
    /// `Lease` duration.
    #[serde(skip)]
    pub lease_duration: Duration,
    /// `Lease` renewal interval.
    #[serde(skip)]
    pub lease_renew_interval: Duration,
}

impl KubeProviderConfig {
    #[doc = "Validate the issuer and visibility of its Kubernetes state offline."]
    #[doc = "# Errors"]
    #[doc = "Rejects conflicting credentials, invalid grants and missing Secret watches."]
    pub fn validate(&self) -> Result<(), KubeError> {
        if self.server_url.is_some() && self.kubeconfig_path.is_some() {
            return Err(KubeError::Config(
                "choose a single Kubernetes API source".into(),
            ));
        }
        if self.global_features.auto_tls.allows_activation()
            && let Some(policy) = &self.auto_tls
        {
            if !self.namespaces.is_empty()
                && [&policy.namespace, &self.lease_namespace]
                    .into_iter()
                    .any(|ns| !self.namespaces.contains(ns))
            {
                return Err(KubeError::Config(
                    "Secret watches must include the Gateway and Lease namespaces".into(),
                ));
            }
            policy
                .validate()
                .map_err(|err| KubeError::Config(err.to_string()))?;
        }
        Ok(())
    }

    #[doc = "Build the configured API client using deployment or local credentials."]
    #[doc = "# Errors"]
    #[doc = "Reports incomplete configuration and Kubernetes client errors."]
    pub fn client(&self) -> Result<KubeClient, KubeError> {
        self.validate()?;
        let config = if let Some(url) = &self.server_url {
            KubeClientConfig::plain(url.clone())
        } else if let Some(path) = &self.kubeconfig_path {
            KubeClientConfig::from_kubeconfig_path(path)?
        } else {
            KubeClientConfig::from_in_cluster(
                self.in_cluster_host.as_deref(),
                self.in_cluster_port.as_deref(),
            )
        };
        KubeClient::new(config)
    }
}

impl Default for KubeProviderConfig {
    fn default() -> Self {
        Self {
            kubeconfig_path: None,
            server_url: None,
            in_cluster_host: None,
            in_cluster_port: None,
            controller_name: CONTROLLER_NAME.to_owned(),
            namespaces: Vec::new(),
            lease_namespace: "gateway-system".to_owned(),
            lease_name: "nozdormu-gateway-leader".to_owned(),
            pod_name: None,
            pod_ip: None,
            global_features: GlobalFeatureGates::on_demand(),
            auto_tls: None,
            shield_headless_service: None,
            gateway_addresses: Vec::new(),
            auto_provision_service: false,
            service_type: "ClusterIP".to_owned(),
            service_selector: BTreeMap::new(),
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
    secrets: BTreeMap<String, Arc<ReflectorStore<Secret>>>,
    config_maps: Arc<ReflectorStore<ConfigMap>>,
    namespaces: Arc<ReflectorStore<KubeNamespace>>,
    waf_policies: Arc<ReflectorStore<NozdormuWafPolicy>>,
    cache_policies: Arc<ReflectorStore<NozdormuCachePolicy>>,
    shield_policies: Arc<ReflectorStore<NozdormuShieldPolicy>>,
    traffic_policies: Arc<ReflectorStore<NozdormuTrafficPolicy>>,
    mesh_policies: Arc<ReflectorStore<NozdormuMeshPolicy>>,
}

impl Stores {
    fn new(namespaces: &[String]) -> Self {
        let mut secrets = BTreeMap::new();
        if namespaces.is_empty() {
            secrets.insert(
                "/api/v1/secrets".to_owned(),
                Arc::new(ReflectorStore::new()),
            );
        } else {
            for ns in namespaces {
                secrets.insert(
                    format!("/api/v1/namespaces/{ns}/secrets"),
                    Arc::new(ReflectorStore::new()),
                );
            }
        }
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
            secrets,
            config_maps: Arc::new(ReflectorStore::new()),
            namespaces: Arc::new(ReflectorStore::new()),
            waf_policies: Arc::new(ReflectorStore::new()),
            cache_policies: Arc::new(ReflectorStore::new()),
            shield_policies: Arc::new(ReflectorStore::new()),
            traffic_policies: Arc::new(ReflectorStore::new()),
            mesh_policies: Arc::new(ReflectorStore::new()),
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
        for store in self.secrets.values() {
            store.wait_synced().await;
        }
        self.config_maps.wait_synced().await;
        self.namespaces.wait_synced().await;
        self.waf_policies.wait_synced().await;
        self.cache_policies.wait_synced().await;
        self.shield_policies.wait_synced().await;
        self.traffic_policies.wait_synced().await;
        self.mesh_policies.wait_synced().await;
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
            secrets: self.secrets.values().flat_map(|s| s.list()).collect(),
            config_maps: self.config_maps.list(),
            namespaces: self.namespaces.list(),
            waf_policies: self.waf_policies.list(),
            cache_policies: self.cache_policies.list(),
            shield_policies: self.shield_policies.list(),
            traffic_policies: self.traffic_policies.list(),
            mesh_policies: self.mesh_policies.list(),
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
        let stores = Arc::new(Stores::new(&cfg.namespaces));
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
            "/apis/gateway.networking.k8s.io/v1/tcproutes",
            "TCPRoute",
            true
        );
        watch_col!(
            tls_routes,
            "/apis/gateway.networking.k8s.io/v1/tlsroutes",
            "TLSRoute",
            true
        );
        watch_col!(
            udp_routes,
            "/apis/gateway.networking.k8s.io/v1/udproutes",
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
            "/apis/gateway.networking.k8s.io/v1/backendtlspolicies",
            "BackendTLSPolicy",
            true
        );
        watch_col!(services, "/api/v1/services", "Service", false);
        for (path, store) in &stores.secrets {
            let notify = Arc::clone(&full_dirty);
            tasks.push(Reflector::spawn(
                client.clone(),
                path.clone(),
                "Secret",
                Arc::clone(store),
                false,
                move |change| {
                    if change
                        .event_item
                        .as_ref()
                        .and_then(|item| item.secret_type.as_deref())
                        != Some(crate::https::WATCH_NODE)
                    {
                        notify.notify_one();
                    }
                },
                shutdown.clone(),
            ));
        }
        watch_col!(config_maps, "/api/v1/configmaps", "ConfigMap", true);
        watch_col!(namespaces, "/api/v1/namespaces", "Namespace", true);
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
        watch_col!(
            mesh_policies,
            "/apis/gateway.nozdormu.io/v1alpha1/nozdormumeshpolicies",
            "NozdormuMeshPolicy",
            true
        );

        // EndpointSlice uses fast EndpointDelta path on watch updates.
        {
            let notify_es = Arc::clone(&full_dirty);
            let service = cfg.auto_tls.as_ref().map(|p| p.service.clone());
            let dtx = delta_tx;
            tasks.push(Reflector::spawn(
                client.clone(),
                "/apis/discovery.k8s.io/v1/endpointslices".to_owned(),
                "EndpointSlice",
                Arc::clone(&stores.endpoint_slices),
                false,
                move |chg| {
                    if let Some(item) = chg.event_item {
                        let replicas_changed = service.is_some()
                            && item.metadata.labels.get("kubernetes.io/service-name")
                                == service.as_ref();
                        if replicas_changed || dtx.try_send(item).is_err() {
                            notify_es.notify_one();
                        }
                    } else {
                        notify_es.notify_one();
                    }
                },
                shutdown.clone(),
            ));
        }

        let policy = cfg
            .auto_tls
            .filter(|_| cfg.global_features.auto_tls.allows_activation());
        let need_lease = cfg.enable_status_updates || policy.is_some();
        let mut https_tx = None;
        let (lease_handle, leader_rx) = if need_lease {
            let mut lcfg = LeaseConfig::new(
                cfg.lease_namespace.clone(),
                cfg.lease_name.clone(),
                cfg.pod_name
                    .filter(|s| !s.trim().is_empty())
                    .unwrap_or_else(|| "nozdormu-edge-0".into()),
            );
            lcfg.lease_duration = cfg.lease_duration;
            lcfg.renew_interval = cfg.lease_renew_interval;
            let lh = LeaseElector::spawn(client.clone(), lcfg.clone(), shutdown.clone());
            let rx = lh.subscribe();
            if let Some(policy) = &policy {
                let (tx, task) = Controller::spawn(
                    client.clone(),
                    lcfg,
                    policy.clone(),
                    rx.clone(),
                    shutdown.clone(),
                );
                tasks.push(task);
                https_tx = Some(tx);
            }
            (Some(lh), rx)
        } else {
            let (_tx, rx) = watch::channel(false);
            (None, rx)
        };

        let synced_bg = Arc::clone(&synced);
        let sync_notify_bg = Arc::clone(&sync_notify);
        let gen_bg = Arc::clone(&generation);
        let leader_bg = leader_rx.clone();
        let auto_provision_service = cfg.auto_provision_service;
        let service_type = if cfg.service_type.trim().is_empty() {
            "ClusterIP".to_owned()
        } else {
            cfg.service_type
        };
        let service_selector = cfg.service_selector;
        let service_namespace = if cfg.lease_namespace.trim().is_empty() {
            None
        } else {
            Some(cfg.lease_namespace.clone())
        };
        let trans_cfg = TranslatorConfig {
            controller_name: cfg.controller_name,
            global_features: cfg.global_features,
            pod_ip: cfg.pod_ip,
            auto_tls: policy,
            shield_headless_service: cfg.shield_headless_service,
            gateway_addresses: cfg.gateway_addresses,
            auto_provision_service,
            service_type: service_type.clone(),
            service_namespace,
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
            let mut published = HashMap::new();
            let emit_full = async |gen_num: u64,
                                   published: &mut HashMap<UpstreamPoolId, bool>,
                                   dedup: &mut StatusDeduplicator,
                                   leader: bool|
                   -> bool {
                let input = stores.snapshot_input();
                let out = GatewayTranslator::translate(&input, &trans_cfg, gen_num, gen_num);
                published.clear();
                published.extend(out.snapshot.upstreams.iter().map(|pool| {
                    (
                        pool.id.clone(),
                        pool.origin_sni.is_some() || pool.protocol.requires_tls(),
                    )
                }));
                if let (Some(https), Some(policy)) = (&https_tx, &trans_cfg.auto_tls) {
                    let desired = Arc::new(Desired::build(
                        policy,
                        &cfg.lease_namespace,
                        out.bindings,
                        &input.secrets,
                    ));
                    https.send_if_modified(|last| {
                        if last.as_ref() == Some(&desired) {
                            return false;
                        }
                        *last = Some(desired);
                        true
                    });
                }
                if auto_provision_service && leader {
                    reconcile_managed_services(
                        &client,
                        &input.services,
                        &out.managed_services,
                        &service_type,
                        &service_selector,
                    )
                    .await;
                }
                if tx
                    .send(ProviderEvent::FullSnapshot(Box::new(out.snapshot)))
                    .await
                    .is_err()
                {
                    return false;
                }
                if enable_status && leader {
                    let uid_map = collect_status_uids(&input);
                    let mut live_keys = HashSet::new();
                    for upd in out
                        .gateway_class_statuses
                        .into_iter()
                        .chain(out.gateway_statuses)
                        .chain(out.route_statuses)
                        .chain(out.policy_statuses)
                    {
                        let uid = uid_map.get(&upd.resource_path).map_or("", String::as_str);
                        let dedup_key = format!("{}#{uid}", upd.resource_path);
                        live_keys.insert(dedup_key.clone());
                        if dedup.should_patch(&dedup_key, upd.observed_generation, &upd.status_json)
                            && let Err(err) = client
                                .patch_status_merge(&upd.resource_path, &upd.status_json)
                                .await
                        {
                            dedup.forget(&dedup_key);
                            tracing::warn!(
                                path = %upd.resource_path,
                                error = %err,
                                "failed to patch Gateway API status"
                            );
                        }
                    }
                    dedup.retain_keys(&live_keys);
                }
                true
            };

            let g1 = gen_bg.fetch_add(1, Ordering::AcqRel) + 1;
            let initial_leader = *leader_bg.borrow();
            if !emit_full(g1, &mut published, &mut dedup, initial_leader).await {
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
                        if !emit_full(g, &mut published, &mut dedup, is_leader).await {
                            break;
                        }
                    }
                    Some(es) = delta_rx.recv() => {
                        let input = stores.snapshot_input();
                        let deltas = GatewayTranslator::translate_endpoint_slice_deltas(&input, &es);
                        for d in deltas {
                            if let EndpointDelta::UpsertPoolEndpoints { pool_id, endpoints } = &d
                                && !published.get(pool_id).is_some_and(|tls| endpoints.iter().all(|ep| ep.tls == *tls))
                            {
                                continue;
                            }
                            if tx.send(ProviderEvent::EndpointDelta(d)).await.is_err() {
                                return;
                            }
                        }
                    }
                    changed = leader_watch.changed(), if need_lease => {
                        if changed.is_err() { break; }
                        if *leader_watch.borrow() {
                            // Newly elected leader: flush status updates.
                            dedup = StatusDeduplicator::new();
                            let g = gen_bg.fetch_add(1, Ordering::AcqRel) + 1;
                            if !emit_full(g, &mut published, &mut dedup, true).await {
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

fn sanitize_label_value(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len().min(63));
    for ch in raw.chars() {
        if out.len() >= 63 {
            break;
        }
        if ch.is_ascii_alphanumeric() || ch == '-' || ch == '_' || ch == '.' {
            out.push(ch);
        } else {
            out.push('-');
        }
    }
    out.trim_matches(|c: char| !c.is_ascii_alphanumeric())
        .to_owned()
}

#[allow(clippy::too_many_lines)]
async fn reconcile_managed_services(
    client: &KubeClient,
    existing_services: &[Service],
    desired: &[DesiredGatewayService],
    service_type: &str,
    service_selector: &BTreeMap<String, String>,
) {
    let mut desired_keys = std::collections::HashSet::with_capacity(desired.len());
    for d in desired {
        desired_keys.insert((d.namespace.as_str(), d.service_name.as_str()));
        let ports_json: Vec<serde_json::Value> = d
            .ports
            .iter()
            .map(|(ext, int, proto)| {
                json!({
                    "name": format!("{}-{}", proto.to_ascii_lowercase(), ext),
                    "port": ext,
                    "targetPort": int,
                    "protocol": proto,
                })
            })
            .collect();
        let existing = existing_services.iter().find(|s| {
            s.metadata.namespace.as_deref().unwrap_or("default") == d.namespace
                && s.metadata.name == d.service_name
        });
        if let Some(svc) = existing {
            let mut cur_ports: Vec<(u16, u16, &str)> = svc
                .spec
                .ports
                .iter()
                .map(|p| {
                    let tp = p
                        .target_port
                        .as_ref()
                        .and_then(serde_json::Value::as_u64)
                        .and_then(|n| u16::try_from(n).ok())
                        .unwrap_or(p.port);
                    let proto = p.protocol.as_deref().unwrap_or("TCP");
                    (p.port, tp, proto)
                })
                .collect();
            cur_ports.sort_unstable();
            let mut want_ports = d.ports.clone();
            want_ports.sort_unstable();
            let want_refs: Vec<(u16, u16, &str)> =
                want_ports.iter().map(|(e, i, p)| (*e, *i, *p)).collect();
            if cur_ports != want_refs || &svc.spec.selector != service_selector {
                let patch = json!({
                    "spec": {
                        "selector": service_selector,
                        "ports": ports_json,
                    }
                });
                let svc_path = format!(
                    "/api/v1/namespaces/{}/services/{}",
                    d.namespace, d.service_name
                );
                if let Err(err) = client
                    .patch_merge::<_, serde_json::Value>(&svc_path, &patch)
                    .await
                {
                    tracing::warn!(path = %svc_path, error = %err, "failed to patch managed Gateway Service");
                }
            }
        } else {
            let mut owner_refs = Vec::new();
            // Kubernetes rejects cross-namespace ownerReferences; orphan Services are deleted
            // below when their owning Gateway disappears.
            if d.namespace == d.gateway_namespace
                && let Some(uid) = &d.owner_uid
            {
                owner_refs.push(json!({
                    "apiVersion": "gateway.networking.k8s.io/v1",
                    "kind": "Gateway",
                    "name": d.gateway_name,
                    "uid": uid,
                    "controller": true,
                }));
            }
            let body = json!({
                "apiVersion": "v1",
                "kind": "Service",
                "metadata": {
                    "name": d.service_name,
                    "namespace": d.namespace,
                    "labels": {
                        MANAGED_BY_LABEL: MANAGED_BY_VALUE,
                        MANAGED_GW_NAMESPACE_LABEL: d.gateway_namespace,
                        MANAGED_GW_NAME_LABEL: sanitize_label_value(&d.gateway_name),
                    },
                    "annotations": {
                        MANAGED_GW_NAME_LABEL: d.gateway_name,
                    },
                    "ownerReferences": owner_refs,
                },
                "spec": {
                    "type": service_type,
                    "selector": service_selector,
                    "ports": ports_json,
                }
            });
            let path = format!("/api/v1/namespaces/{}/services", d.namespace);
            if let Err(err) = client
                .create_json::<_, serde_json::Value>(&path, &body)
                .await
            {
                tracing::warn!(path = %path, svc = %d.service_name, error = %err, "failed to create managed Gateway Service");
            }
        }
    }

    // Delete orphaned Services managed by us.
    for svc in existing_services {
        if svc
            .metadata
            .labels
            .get(MANAGED_BY_LABEL)
            .map(String::as_str)
            != Some(MANAGED_BY_VALUE)
        {
            continue;
        }
        let ns = svc.metadata.namespace.as_deref().unwrap_or("default");
        if !desired_keys.contains(&(ns, svc.metadata.name.as_str())) {
            let path = format!("/api/v1/namespaces/{ns}/services/{}", svc.metadata.name);
            if let Err(err) = client.delete(&path).await
                && !err.to_string().contains("404")
            {
                tracing::warn!(path = %path, error = %err, "failed to delete orphaned managed Gateway Service");
            }
        }
    }
}

fn collect_status_uids(input: &ClusterSnapshotInput) -> HashMap<String, String> {
    let mut map = HashMap::new();
    for gc in &input.gateway_classes {
        let path = format!(
            "/apis/gateway.networking.k8s.io/v1/gatewayclasses/{}",
            gc.metadata.name
        );
        map.insert(path, gc.metadata.uid.clone().unwrap_or_default());
    }
    let mut insert_ns = |prefix: &str, plural: &str, meta: &nozdormu_k8s_client::ObjectMeta| {
        let ns = meta.namespace.as_deref().unwrap_or("default");
        let path = format!("{prefix}/namespaces/{ns}/{plural}/{}", meta.name);
        map.insert(path, meta.uid.clone().unwrap_or_default());
    };
    let gw_prefix = "/apis/gateway.networking.k8s.io/v1";
    for r in &input.gateways {
        insert_ns(gw_prefix, "gateways", &r.metadata);
    }
    for r in &input.http_routes {
        insert_ns(gw_prefix, "httproutes", &r.metadata);
    }
    for r in &input.grpc_routes {
        insert_ns(gw_prefix, "grpcroutes", &r.metadata);
    }
    for r in &input.tcp_routes {
        insert_ns(gw_prefix, "tcproutes", &r.metadata);
    }
    for r in &input.tls_routes {
        insert_ns(gw_prefix, "tlsroutes", &r.metadata);
    }
    for r in &input.udp_routes {
        insert_ns(gw_prefix, "udproutes", &r.metadata);
    }
    for r in &input.backend_tls_policies {
        insert_ns(gw_prefix, "backendtlspolicies", &r.metadata);
    }
    let pol_prefix = "/apis/gateway.nozdormu.io/v1alpha1";
    for r in &input.waf_policies {
        insert_ns(pol_prefix, "nozdormuwafpolicies", &r.metadata);
    }
    for r in &input.cache_policies {
        insert_ns(pol_prefix, "nozdormucachepolicies", &r.metadata);
    }
    for r in &input.shield_policies {
        insert_ns(pol_prefix, "nozdormushieldpolicies", &r.metadata);
    }
    for r in &input.traffic_policies {
        insert_ns(pol_prefix, "nozdormutrafficpolicies", &r.metadata);
    }
    map
}
