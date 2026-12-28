//! Gateway API v1.7+ resource translator converting K8s objects into immutable
//! [`GatewaySnapshot`] + fast [`EndpointDelta`]s, managed per-Gateway `Service` specs, and
//! deduplicated Status updates preserving foreign conditions and `lastTransitionTime`.

use std::collections::{BTreeMap, HashMap, HashSet};
use std::time::Duration;

use crate::https::{AutomaticGateway, Binding, decode_and_validate_tls_secret};
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as BASE64_STANDARD;
use nozdormu_gateway_ir::{
    ClientMtlsSpec, CorsPolicy, EndpointDelta, EndpointStatus, GatewayEndpointSpec,
    GatewayFeatureDefaults, GatewayHealthCheckSpec, GatewayId, GatewaySnapshot, GlobalFeatureGates,
    HeaderMatch, HeaderOp, INVALID_BACKEND_POOL_ID, L4RouteKind, L4RouteSpec, L7RouteSpec,
    ListenerId, ListenerProtocol, ListenerSpec, PathMatch, PathRewrite, QueryParamMatch,
    RetryPolicy, RouteFeatureFlags, RouteFeaturePolicy, RouteFilter, RouteId, RouteMatch,
    SessionAffinityPolicy, ShieldMode, ShieldRingSpec, TimeoutPolicy, TlsMode, UpstreamPoolSpec,
    UpstreamProtocol, WeightedBackendRef,
};
use nozdormu_k8s_client::Condition;
use nozdormu_proto::{EdgeCertificateBundle, IpAclConfig, SecretText, SiteId, UpstreamPoolId};
use serde_json::{Value, json};
use time::OffsetDateTime;
use time::format_description::well_known::Rfc3339;

use crate::models::{
    BackendObjectReference, BackendTlsPolicy, ConfigMap, EndpointSlice, Gateway, GatewayClass,
    GrpcRoute, HttpRoute, HttpRouteFilter, KubeHeaderFilter, KubeListener, KubeNamespace,
    KubePathModifier, LabelSelector, MeshPolicySpec, NozdormuCachePolicy, NozdormuMeshPolicy,
    NozdormuShieldPolicy, NozdormuTrafficPolicy, NozdormuWafPolicy, ParentReference,
    ReferenceGrant, Secret, Service, TcpRoute, TlsRoute, UdpRoute,
};
use crate::policies::{apply_policy_crds, shield_lb_policy};
use crate::reference_grant::ReferenceGrantIndex;
use nozdormu_gateway_ir::hostname_precedence_rank;

/// Label key marking Kubernetes `Service`s managed by `nozdormu-edge`.
pub const MANAGED_BY_LABEL: &str = "gateway.nozdormu.io/managed-by";
/// Label value marking Kubernetes `Service`s managed by `nozdormu-edge`.
pub const MANAGED_BY_VALUE: &str = "nozdormu-edge";
/// Label key storing the owning `Gateway` name on managed `Service`s.
pub const MANAGED_GW_NAME_LABEL: &str = "gateway.nozdormu.io/gateway-name";
/// Label key storing the owning `Gateway` namespace on managed `Service`s.
pub const MANAGED_GW_NAMESPACE_LABEL: &str = "gateway.nozdormu.io/gateway-namespace";

const GATEWAY_OWNED_CONDS: &[&str] = &["Accepted", "Programmed", "ResolvedRefs", "Conflicted"];
const GATEWAY_CLASS_OWNED_CONDS: &[&str] = &["Accepted"];
const ROUTE_OWNED_CONDS: &[&str] = &["Accepted", "ResolvedRefs"];
const SUPPORTED_FEATURES: &[&str] = &[
    // Core
    "Gateway",
    "HTTPRoute",
    "GRPCRoute",
    "TLSRoute",
    "TCPRoute",
    "UDPRoute",
    "ReferenceGrant",
    // Gateway Extended
    "GatewayPort8080",
    "GatewayHTTPListenerIsolation",
    "GatewayHTTPSListenerDetectMisdirectedRequests",
    "GatewayRouteHostnameIntersectionPrecedence",
    // HTTPRoute Extended
    "HTTPRouteQueryParamMatching",
    "HTTPRouteMethodMatching",
    "HTTPRouteResponseHeaderModification",
    "HTTPRoutePortRedirect",
    "HTTPRouteSchemeRedirect",
    "HTTPRoutePathRedirect",
    "HTTPRouteHostRewrite",
    "HTTPRoutePathRewrite",
    "HTTPRoute303RedirectStatusCode",
    "HTTPRoute307RedirectStatusCode",
    "HTTPRoute308RedirectStatusCode",
    "HTTPRouteRequestMirror",
    "HTTPRouteRequestMultipleMirrors",
    "HTTPRouteRequestPercentageMirror",
    "HTTPRouteRequestTimeout",
    "HTTPRouteBackendTimeout",
    "HTTPRouteParentRefPort",
    "HTTPRouteDestinationPortMatching",
    "HTTPRouteBackendRequestHeaderModification",
    "HTTPRouteBackendProtocolH2C",
    "HTTPRouteBackendProtocolWebSocket",
    "HTTPRouteBackendURLRewrite",
    "HTTPRouteNamedRouteRule",
    "HTTPRouteCORS",
    "HTTPRouteRetryCodes",
    "HTTPRouteRetryConnectionError",
    // GRPCRoute Extended
    "GRPCRouteNamedRouteRule",
    "GRPCRouteRequestHeaderModifier",
];
const INTERNAL_PORT_BASE: u16 = 20_000;
const INTERNAL_PORT_SPAN: u16 = 12_000;

/// Snapshot of all watched Kubernetes resources passed into [`GatewayTranslator::translate`].
#[derive(Debug, Default, Clone)]
pub struct ClusterSnapshotInput {
    /// `GatewayClass` objects.
    pub gateway_classes: Vec<GatewayClass>,
    /// `Gateway` objects.
    pub gateways: Vec<Gateway>,
    /// `HTTPRoute` objects.
    pub http_routes: Vec<HttpRoute>,
    /// `GRPCRoute` objects.
    pub grpc_routes: Vec<GrpcRoute>,
    /// `TCPRoute` objects.
    pub tcp_routes: Vec<TcpRoute>,
    /// `TLSRoute` objects.
    pub tls_routes: Vec<TlsRoute>,
    /// `UDPRoute` objects.
    pub udp_routes: Vec<UdpRoute>,
    /// `ReferenceGrant` objects.
    pub reference_grants: Vec<ReferenceGrant>,
    /// `BackendTLSPolicy` objects.
    pub backend_tls_policies: Vec<BackendTlsPolicy>,
    /// Core `Service` objects.
    pub services: Vec<Service>,
    /// `EndpointSlice` objects.
    pub endpoint_slices: Vec<EndpointSlice>,
    /// Core `Secret` objects.
    pub secrets: Vec<Secret>,
    /// Core `ConfigMap` objects.
    pub config_maps: Vec<ConfigMap>,
    /// Core `Namespace` objects (for `allowedRoutes.namespaces.selector`).
    pub namespaces: Vec<KubeNamespace>,
    /// `NozdormuWafPolicy` CRDs.
    pub waf_policies: Vec<NozdormuWafPolicy>,
    /// `NozdormuCachePolicy` CRDs.
    pub cache_policies: Vec<NozdormuCachePolicy>,
    /// `NozdormuShieldPolicy` CRDs.
    pub shield_policies: Vec<NozdormuShieldPolicy>,
    /// `NozdormuTrafficPolicy` CRDs.
    pub traffic_policies: Vec<NozdormuTrafficPolicy>,
    /// `NozdormuMeshPolicy` CRDs.
    pub mesh_policies: Vec<NozdormuMeshPolicy>,
}

/// Configuration controlling translation behavior.
#[derive(Debug, Clone)]
pub struct TranslatorConfig {
    /// Controller name matched against `GatewayClass.spec.controllerName`.
    pub controller_name: String,
    /// Global 3-tier feature gates (defaults to `OnDemand`).
    pub global_features: GlobalFeatureGates,
    /// Local Pod IP injected into Peer-Ring `self_endpoints`.
    pub pod_ip: Option<String>,
    #[doc = "Automatic HTTPS policy for the managed Gateway."]
    pub auto_tls: Option<crate::HttpsPolicy>,
    /// Optional Headless Shield `Service` `(namespace, name, port)`.
    pub shield_headless_service: Option<(String, String, u16)>,
    /// Optional external `LoadBalancer` IP addresses reported in `Gateway.status.addresses`.
    pub gateway_addresses: Vec<String>,
    /// Automatically provision one `Service` per owned `Gateway` with isolated internal ports.
    pub auto_provision_service: bool,
    /// Service type used when `auto_provision_service = true` (default `"ClusterIP"`).
    pub service_type: String,
    /// Namespace in which auto-provisioned `Service`s are created so their `spec.selector`
    /// matches the `nozdormu-edge` Pods. Falls back to each `Gateway`'s namespace when `None`.
    pub service_namespace: Option<String>,
}

/// Desired Kubernetes `Service` synthesized for an owned `Gateway`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DesiredGatewayService {
    /// Target namespace where the `Service` is created.
    pub namespace: String,
    /// Deterministic managed Service name.
    pub service_name: String,
    /// Owning `Gateway` namespace.
    pub gateway_namespace: String,
    /// Owning `Gateway` name.
    pub gateway_name: String,
    /// Owning `Gateway` UID (for `ownerReferences`).
    pub owner_uid: Option<String>,
    /// Port mappings `(external_port, internal_bind_port, "TCP" | "UDP")`.
    pub ports: Vec<(u16, u16, &'static str)>,
}

/// Deduplicated Kubernetes `/status` patch produced by translation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResourceStatusUpdate {
    /// API resource path without trailing `/status`.
    pub resource_path: String,
    /// `metadata.generation` reflected in conditions.
    pub observed_generation: i64,
    /// JSON merge-patch body (`{ "status": { ... } }`).
    pub status_json: Value,
}

/// Complete output of [`GatewayTranslator::translate`].
#[derive(Debug, Clone)]
pub struct TranslationOutput {
    pub(crate) bindings: BTreeMap<String, Binding>,
    /// Compiled immutable data-plane snapshot.
    pub snapshot: GatewaySnapshot,
    /// Desired `GatewayClass` status patches.
    pub gateway_class_statuses: Vec<ResourceStatusUpdate>,
    /// Desired `Gateway` status patches.
    pub gateway_statuses: Vec<ResourceStatusUpdate>,
    /// Desired Route status patches.
    pub route_statuses: Vec<ResourceStatusUpdate>,
    /// Desired `gateway.nozdormu.io/v1alpha1` Policy status patches.
    pub policy_statuses: Vec<ResourceStatusUpdate>,
    /// Latest accepted `NozdormuMeshPolicy` spec, if present.
    pub mesh_policy: Option<MeshPolicySpec>,
    /// Desired managed per-Gateway `Service` definitions (empty when `auto_provision_service` is
    /// `false`).
    pub managed_services: Vec<DesiredGatewayService>,
}

impl EvaluatedListener<'_> {
    fn authorizes_https(&self) -> bool {
        self.protocol == Some(ListenerProtocol::Http)
            && self.accepted_ok
            && self.resolved_refs_ok
            && !self.conflicted
    }
}

struct EvaluatedListener<'a> {
    certificates: Vec<EdgeCertificateBundle>,
    listener: &'a KubeListener,
    protocol: Option<ListenerProtocol>,
    tls_mode: TlsMode,
    internal_port: u16,
    accepted_ok: bool,
    accepted_reason: &'static str,
    accepted_msg: String,
    resolved_refs_ok: bool,
    resolved_reason: &'static str,
    resolved_msg: String,
    conflicted: bool,
    conflict_reason: &'static str,
    conflict_msg: String,
    supported_kinds: Vec<(&'static str, &'static str)>,
}

enum BackendResolveError {
    InvalidKind(String),
    RefNotPermitted(String),
    BackendNotFound(String),
}

impl BackendResolveError {
    const fn reason(&self) -> &'static str {
        match self {
            Self::InvalidKind(_) => "InvalidKind",
            Self::RefNotPermitted(_) => "RefNotPermitted",
            Self::BackendNotFound(_) => "BackendNotFound",
        }
    }

    fn message(&self) -> &str {
        match self {
            Self::InvalidKind(m) | Self::RefNotPermitted(m) | Self::BackendNotFound(m) => m,
        }
    }
}

struct ParentMatchResult<'a> {
    gw_ns: &'a str,
    gw_name: &'a str,
    accepted_ok: bool,
    accepted_reason: &'static str,
    accepted_msg: String,
    matched_listeners: Vec<(&'a EvaluatedListener<'a>, Vec<String>)>,
}

/// Stateless Gateway API v1.7+ translator.
#[derive(Debug, Default)]
pub struct GatewayTranslator;

impl GatewayTranslator {
    /// Translates a full [`ClusterSnapshotInput`] into a validated [`GatewaySnapshot`] plus
    /// desired Gateway, Route, and managed Service updates.
    #[must_use]
    #[allow(clippy::too_many_lines)]
    pub fn translate(
        input: &ClusterSnapshotInput,
        cfg: &TranslatorConfig,
        generation: u64,
        revision: u64,
    ) -> TranslationOutput {
        let now_sec = OffsetDateTime::now_utc();
        let now_rfc3339 = now_sec
            .replace_nanosecond(0)
            .unwrap_or(now_sec)
            .format(&Rfc3339)
            .unwrap_or_else(|_| "1970-01-01T00:00:00Z".to_owned());

        let owned_class_objs: Vec<&GatewayClass> = input
            .gateway_classes
            .iter()
            .filter(|gc| gc.spec.controller_name == cfg.controller_name)
            .collect();
        let owned_classes: HashSet<&str> = owned_class_objs
            .iter()
            .map(|gc| gc.metadata.name.as_str())
            .collect();
        let gateway_class_statuses: Vec<ResourceStatusUpdate> = owned_class_objs
            .iter()
            .map(|gc| {
                let gc_name = gc.metadata.name.as_str();
                let gc_gen = gc.metadata.generation.unwrap_or(0);
                let existing = extract_conditions(gc.status.as_ref());
                let merged = merge_conditions(
                    &existing,
                    GATEWAY_CLASS_OWNED_CONDS,
                    vec![mk_cond(
                        "Accepted",
                        "True",
                        gc_gen,
                        &now_rfc3339,
                        "Accepted",
                        "GatewayClass accepted by nozdormu-edge",
                    )],
                );
                let supported_features: Vec<Value> = SUPPORTED_FEATURES
                    .iter()
                    .map(|name| json!({ "name": name }))
                    .collect();
                ResourceStatusUpdate {
                    resource_path: format!(
                        "/apis/gateway.networking.k8s.io/v1/gatewayclasses/{gc_name}"
                    ),
                    observed_generation: gc_gen,
                    status_json: json!({
                        "status": {
                            "conditions": merged,
                            "supportedFeatures": supported_features,
                        }
                    }),
                }
            })
            .collect();

        let grants = ReferenceGrantIndex::from_grants(&input.reference_grants);
        let svc_map: HashMap<(&str, &str), &Service> = input
            .services
            .iter()
            .map(|s| (ns_key(s.metadata.namespace.as_deref(), &s.metadata.name), s))
            .collect();
        let secret_map: HashMap<(&str, &str), &Secret> = input
            .secrets
            .iter()
            .map(|s| (ns_key(s.metadata.namespace.as_deref(), &s.metadata.name), s))
            .collect();
        let cm_map: HashMap<(&str, &str), &ConfigMap> = input
            .config_maps
            .iter()
            .map(|c| (ns_key(c.metadata.namespace.as_deref(), &c.metadata.name), c))
            .collect();
        let ns_map: HashMap<&str, &KubeNamespace> = input
            .namespaces
            .iter()
            .map(|ns| (ns.metadata.name.as_str(), ns))
            .collect();
        let btp_map: HashMap<(&str, &str), &BackendTlsPolicy> = index_backend_tls_policies(input);
        let slices_by_svc = index_endpoint_slices(&input.endpoint_slices);

        let mut owned_gateways: Vec<&Gateway> = input
            .gateways
            .iter()
            .filter(|g| owned_classes.contains(g.spec.gateway_class_name.as_str()))
            .collect();
        owned_gateways.sort_by(|a, b| {
            ns_key(a.metadata.namespace.as_deref(), &a.metadata.name)
                .cmp(&ns_key(b.metadata.namespace.as_deref(), &b.metadata.name))
        });

        let gw_index: HashMap<(&str, &str), &Gateway> = owned_gateways
            .iter()
            .map(|g| {
                (
                    ns_key(g.metadata.namespace.as_deref(), &g.metadata.name),
                    *g,
                )
            })
            .collect();

        // Allocate deterministic internal bind ports when auto-provisioning per-Gateway Services.
        let automatic = AutomaticGateway::select(&owned_gateways, cfg);
        let port_alloc = allocate_internal_ports(
            &owned_gateways,
            cfg.auto_provision_service,
            automatic.as_ref().map(AutomaticGateway::key),
        );
        let mut eligible = HashSet::new();

        let mut listeners = Vec::new();
        let mut certificates = Vec::new();
        let mut eval_by_gw: HashMap<(&str, &str), Vec<EvaluatedListener<'_>>> = HashMap::new();
        let mut gw_addresses_map: HashMap<(&str, &str), Vec<String>> = HashMap::new();
        let mut managed_services = Vec::new();

        for gw in &owned_gateways {
            let gw_ns = gw.metadata.namespace.as_deref().unwrap_or("default");
            let gw_name = gw.metadata.name.as_str();
            let key = (gw_ns, gw_name);

            let gw_addrs = if cfg.auto_provision_service {
                let svc_ns = cfg
                    .service_namespace
                    .as_deref()
                    .filter(|s| !s.trim().is_empty())
                    .unwrap_or(gw_ns);
                let svc_name = managed_service_name(gw_ns, gw_name);
                let addrs = svc_map
                    .get(&(svc_ns, svc_name.as_str()))
                    .map(|s| extract_service_addresses(s, &cfg.service_type))
                    .unwrap_or_default();
                let mut svc_ports: BTreeMap<(u16, &'static str), u16> = BTreeMap::new();
                for l in &gw.spec.listeners {
                    let p_proto = if l.protocol.eq_ignore_ascii_case("UDP") {
                        "UDP"
                    } else {
                        "TCP"
                    };
                    let internal = port_alloc
                        .get(&(gw_ns, gw_name, l.port))
                        .copied()
                        .unwrap_or(l.port);
                    svc_ports.insert((l.port, p_proto), internal);
                }
                if !svc_ports.is_empty() {
                    managed_services.push(DesiredGatewayService {
                        namespace: svc_ns.to_owned(),
                        service_name: svc_name,
                        gateway_namespace: gw_ns.to_owned(),
                        gateway_name: gw_name.to_owned(),
                        owner_uid: gw.metadata.uid.clone(),
                        ports: svc_ports
                            .into_iter()
                            .map(|((ext, proto), int)| (ext, int, proto))
                            .collect(),
                    });
                }
                addrs
            } else if cfg.gateway_addresses.is_empty()
                && let Some(policy) = &cfg.auto_tls
                && (policy.namespace.as_str(), policy.gateway.as_str()) == key
                && let Some(service) = svc_map.get(&(
                    cfg.service_namespace.as_deref().unwrap_or(gw_ns),
                    policy.service.as_str(),
                ))
            {
                extract_service_addresses(
                    service,
                    service.spec.service_type.as_deref().unwrap_or("ClusterIP"),
                )
            } else {
                cfg.gateway_addresses.clone()
            };
            gw_addresses_map.insert(key, gw_addrs);

            let mut evaluated =
                evaluate_gateway_listeners(gw, gw_ns, gw_name, &grants, &secret_map, &port_alloc);

            for ev in &mut evaluated {
                if ev.accepted_ok
                    && !ev.conflicted
                    && let Some(protocol) = ev.protocol
                {
                    if ev.resolved_refs_ok {
                        certificates.append(&mut ev.certificates);
                    }
                    let hostnames = ev.listener.hostname.iter().cloned().collect();
                    listeners.push(ListenerSpec {
                        id: ListenerId::new(format!("{gw_ns}/{gw_name}/{}", ev.listener.name)),
                        bind_addr: "0.0.0.0".to_owned(),
                        port: ev.internal_port,
                        protocol,
                        hostnames,
                        tls_mode: ev.tls_mode,
                        pqc_strict: false,
                        client_mtls: ClientMtlsSpec::default(),
                        proxy_protocol: false,
                        trusted_proxy_cidrs: Vec::new(),
                        feature_defaults: GatewayFeatureDefaults::default(),
                    });
                }
            }
            // Keep stable ordering matching spec.listeners.
            eval_by_gw.insert(key, evaluated);
        }

        let mut needed_pools: BTreeMap<UpstreamPoolId, (String, String, Option<u16>)> =
            BTreeMap::new();
        let mut grpc_pools: HashSet<UpstreamPoolId> = HashSet::new();
        let mut http_routes = Vec::new();
        let mut l4_routes = Vec::new();
        let mut route_statuses = Vec::new();
        let mut attached_dedup: HashSet<(&'static str, String, String, String, String, String)> =
            HashSet::new();
        let mut attached_counts: HashMap<(String, String, String), usize> = HashMap::new();

        let mut bump_attached = |kind: &'static str,
                                 r_ns: &str,
                                 r_name: &str,
                                 gw_ns: &str,
                                 gw_name: &str,
                                 listener_name: &str| {
            if attached_dedup.insert((
                kind,
                r_ns.to_owned(),
                r_name.to_owned(),
                gw_ns.to_owned(),
                gw_name.to_owned(),
                listener_name.to_owned(),
            )) {
                *attached_counts
                    .entry((
                        gw_ns.to_owned(),
                        gw_name.to_owned(),
                        listener_name.to_owned(),
                    ))
                    .or_insert(0) += 1;
            }
        };

        // 1. HTTPRoutes
        for hr in &input.http_routes {
            let r_ns = hr.metadata.namespace.as_deref().unwrap_or("default");
            let r_name = hr.metadata.name.as_str();
            let r_gen = hr.metadata.generation.unwrap_or(0);
            let ts = hr.metadata.creation_timestamp_unix();

            let mut refs_err: Option<(&'static str, String)> = None;
            let mut compiled_rules = Vec::with_capacity(hr.spec.rules.len());
            for rule in &hr.spec.rules {
                let filters = translate_http_filters(
                    "HTTPRoute",
                    &rule.filters,
                    r_ns,
                    &grants,
                    &svc_map,
                    &mut needed_pools,
                    &mut refs_err,
                );
                let mut backends = Vec::new();
                for bref in &rule.backend_refs {
                    match resolve_backend_ref(
                        "HTTPRoute",
                        r_ns,
                        bref,
                        &grants,
                        &svc_map,
                        &mut needed_pools,
                    ) {
                        Ok(pool_id) => {
                            let b_filters = translate_http_filters(
                                "HTTPRoute",
                                &bref.filters,
                                r_ns,
                                &grants,
                                &svc_map,
                                &mut needed_pools,
                                &mut refs_err,
                            );
                            backends.push(WeightedBackendRef {
                                pool_id,
                                weight: bref.weight.unwrap_or(1),
                                filters: b_filters,
                            });
                        }
                        Err(err) => {
                            if refs_err.is_none() {
                                refs_err = Some((err.reason(), err.message().to_owned()));
                            }
                            backends.push(WeightedBackendRef {
                                pool_id: UpstreamPoolId::new(INVALID_BACKEND_POOL_ID),
                                weight: bref.weight.unwrap_or(1),
                                filters: Vec::new(),
                            });
                        }
                    }
                }
                let timeouts = rule.timeouts.as_ref().map(|t| TimeoutPolicy {
                    request_ms: t.request.as_deref().and_then(parse_k8s_duration_ms),
                    backend_request_ms: t
                        .backend_request
                        .as_deref()
                        .and_then(parse_k8s_duration_ms),
                    idle_ms: None,
                });
                let retry = rule.retry.as_ref().map(|r| RetryPolicy {
                    max_attempts: r.attempts.unwrap_or(2),
                    retry_on_statuses: r.codes.clone(),
                    retry_on_connect_error: true,
                    retry_non_idempotent: true,
                    backoff_base_ms: r
                        .backoff
                        .as_deref()
                        .and_then(parse_k8s_duration_ms)
                        .unwrap_or(0),
                });
                compiled_rules.push((rule, filters, backends, timeouts, retry));
            }

            let existing_parents = extract_route_parents(hr.status.as_ref());
            let mut our_parents = Vec::new();
            for (pref_idx, pref) in hr.spec.parent_refs.iter().enumerate() {
                let pm = evaluate_parent_ref(
                    "HTTPRoute",
                    r_ns,
                    pref,
                    &hr.spec.hostnames,
                    &gw_index,
                    &eval_by_gw,
                    &ns_map,
                    true,
                );
                let Some(pm) = pm else {
                    continue;
                };
                if pm.accepted_ok {
                    for (ev, eff_hosts) in &pm.matched_listeners {
                        bump_attached(
                            "HTTPRoute",
                            r_ns,
                            r_name,
                            pm.gw_ns,
                            pm.gw_name,
                            &ev.listener.name,
                        );
                        let ranked = intersect_hostnames_ranked(
                            ev.listener.hostname.as_deref(),
                            &hr.spec.hostnames,
                        );
                        let host_ranks: Vec<u32> = ranked.iter().map(|(_, r)| *r).collect();
                        for (rule_idx, (rule, filters, backends, timeouts, retry)) in
                            compiled_rules.iter().enumerate()
                        {
                            let mut matches = Vec::new();
                            if rule.matches.is_empty() {
                                matches.push(RouteMatch {
                                    hostnames: eff_hosts.clone(),
                                    host_precedence_ranks: host_ranks.clone(),
                                    path: Some(PathMatch::PathPrefix("/".to_owned())),
                                    ..Default::default()
                                });
                            } else {
                                for m in &rule.matches {
                                    let path = m.path.as_ref().map(|p| {
                                        let val = p.value.clone().unwrap_or_else(|| "/".to_owned());
                                        match p.match_type.as_deref().unwrap_or("PathPrefix") {
                                            "Exact" => PathMatch::Exact(val),
                                            "RegularExpression" => {
                                                PathMatch::RegularExpression(val)
                                            }
                                            _ => PathMatch::PathPrefix(val),
                                        }
                                    });
                                    let headers = m
                                        .headers
                                        .iter()
                                        .map(|h| HeaderMatch {
                                            name: h.name.to_ascii_lowercase(),
                                            value: h.value.clone(),
                                            is_regex: h.match_type.as_deref().is_some_and(|t| {
                                                t.eq_ignore_ascii_case("RegularExpression")
                                            }),
                                        })
                                        .collect();
                                    let query_params = m
                                        .query_params
                                        .iter()
                                        .map(|q| QueryParamMatch {
                                            name: q.name.clone(),
                                            value: q.value.clone(),
                                            is_regex: q.match_type.as_deref().is_some_and(|t| {
                                                t.eq_ignore_ascii_case("RegularExpression")
                                            }),
                                        })
                                        .collect();
                                    matches.push(RouteMatch {
                                        hostnames: eff_hosts.clone(),
                                        host_precedence_ranks: host_ranks.clone(),
                                        path,
                                        method: m.method.clone(),
                                        headers,
                                        query_params,
                                    });
                                }
                            }
                            let rid = format!(
                                "http:{r_ns}/{r_name}:{pref_idx}:{}:{rule_idx}",
                                ev.listener.name
                            );
                            let gid = GatewayId::new(format!(
                                "{}/{}/{}",
                                pm.gw_ns, pm.gw_name, ev.listener.name
                            ));
                            if automatic.is_some() && ev.authorizes_https() && refs_err.is_none() {
                                eligible.insert(RouteId::new(rid.clone()));
                            }
                            http_routes.push(L7RouteSpec {
                                id: RouteId::new(rid.clone()),
                                site_id: SiteId::new(rid),
                                gateway_id: Some(gid),
                                listener_port: (cfg.auto_provision_service || automatic.is_some())
                                    .then_some(ev.internal_port),
                                namespace: r_ns.to_owned(),
                                name: r_name.to_owned(),
                                creation_timestamp_unix: ts,
                                is_grpc: false,
                                matches,
                                filters: filters.clone(),
                                backends: backends.clone(),
                                timeouts: timeouts.clone(),
                                retry: retry.clone(),
                                policy: RouteFeaturePolicy::default(),
                                flags: RouteFeatureFlags::empty(),
                            });
                        }
                    }
                }
                our_parents.push(build_parent_status_json(
                    pref,
                    pm.gw_ns,
                    pm.gw_name,
                    &cfg.controller_name,
                    r_gen,
                    &now_rfc3339,
                    pm.accepted_ok,
                    pm.accepted_reason,
                    &pm.accepted_msg,
                    refs_err.as_ref(),
                    &existing_parents,
                ));
            }
            if !our_parents.is_empty() {
                let merged_parents =
                    merge_route_parents(&existing_parents, &cfg.controller_name, our_parents);
                route_statuses.push(ResourceStatusUpdate {
                    resource_path: format!(
                        "/apis/gateway.networking.k8s.io/v1/namespaces/{r_ns}/httproutes/{r_name}"
                    ),
                    observed_generation: r_gen,
                    status_json: json!({ "status": { "parents": merged_parents } }),
                });
            }
        }

        // 2. GRPCRoutes
        for gr in &input.grpc_routes {
            let r_ns = gr.metadata.namespace.as_deref().unwrap_or("default");
            let r_name = gr.metadata.name.as_str();
            let r_gen = gr.metadata.generation.unwrap_or(0);
            let ts = gr.metadata.creation_timestamp_unix();

            let mut refs_err: Option<(&'static str, String)> = None;
            let mut compiled_rules = Vec::with_capacity(gr.spec.rules.len());
            for rule in &gr.spec.rules {
                let filters = translate_http_filters(
                    "GRPCRoute",
                    &rule.filters,
                    r_ns,
                    &grants,
                    &svc_map,
                    &mut needed_pools,
                    &mut refs_err,
                );
                let mut backends = Vec::new();
                for bref in &rule.backend_refs {
                    match resolve_backend_ref(
                        "GRPCRoute",
                        r_ns,
                        bref,
                        &grants,
                        &svc_map,
                        &mut needed_pools,
                    ) {
                        Ok(pool_id) => {
                            grpc_pools.insert(pool_id.clone());
                            backends.push(WeightedBackendRef {
                                pool_id,
                                weight: bref.weight.unwrap_or(1),
                                filters: Vec::new(),
                            });
                        }
                        Err(err) => {
                            if refs_err.is_none() {
                                refs_err = Some((err.reason(), err.message().to_owned()));
                            }
                            backends.push(WeightedBackendRef {
                                pool_id: UpstreamPoolId::new(INVALID_BACKEND_POOL_ID),
                                weight: bref.weight.unwrap_or(1),
                                filters: Vec::new(),
                            });
                        }
                    }
                }
                compiled_rules.push((rule, filters, backends));
            }

            let existing_parents = extract_route_parents(gr.status.as_ref());
            let mut our_parents = Vec::new();
            for (pref_idx, pref) in gr.spec.parent_refs.iter().enumerate() {
                let Some(pm) = evaluate_parent_ref(
                    "GRPCRoute",
                    r_ns,
                    pref,
                    &gr.spec.hostnames,
                    &gw_index,
                    &eval_by_gw,
                    &ns_map,
                    true,
                ) else {
                    continue;
                };
                if pm.accepted_ok {
                    for (ev, eff_hosts) in &pm.matched_listeners {
                        bump_attached(
                            "GRPCRoute",
                            r_ns,
                            r_name,
                            pm.gw_ns,
                            pm.gw_name,
                            &ev.listener.name,
                        );
                        let ranked = intersect_hostnames_ranked(
                            ev.listener.hostname.as_deref(),
                            &gr.spec.hostnames,
                        );
                        let host_ranks: Vec<u32> = ranked.iter().map(|(_, r)| *r).collect();
                        for (rule_idx, (rule, filters, backends)) in
                            compiled_rules.iter().enumerate()
                        {
                            let mut matches = Vec::new();
                            if rule.matches.is_empty() {
                                matches.push(RouteMatch {
                                    hostnames: eff_hosts.clone(),
                                    host_precedence_ranks: host_ranks.clone(),
                                    path: Some(PathMatch::PathPrefix("/".to_owned())),
                                    ..Default::default()
                                });
                            } else {
                                for m in &rule.matches {
                                    let path = m.method.as_ref().map(|mm| {
                                        let is_rx = mm.match_type.as_deref().is_some_and(|t| {
                                            t.eq_ignore_ascii_case("RegularExpression")
                                        });
                                        match (mm.service.as_deref(), mm.method.as_deref(), is_rx) {
                                            (Some(svc), Some(meth), false) => {
                                                PathMatch::Exact(format!("/{svc}/{meth}"))
                                            }
                                            (Some(svc), Some(meth), true) => {
                                                PathMatch::RegularExpression(format!(
                                                    "^/{svc}/{meth}$"
                                                ))
                                            }
                                            (Some(svc), None, _) => {
                                                PathMatch::RegularExpression(format!("^/{svc}/"))
                                            }
                                            (None, Some(meth), _) => {
                                                PathMatch::RegularExpression(format!("/{meth}$"))
                                            }
                                            (None, None, _) => {
                                                PathMatch::PathPrefix("/".to_owned())
                                            }
                                        }
                                    });
                                    let headers = m
                                        .headers
                                        .iter()
                                        .map(|h| HeaderMatch {
                                            name: h.name.to_ascii_lowercase(),
                                            value: h.value.clone(),
                                            is_regex: h.match_type.as_deref().is_some_and(|t| {
                                                t.eq_ignore_ascii_case("RegularExpression")
                                            }),
                                        })
                                        .collect();
                                    matches.push(RouteMatch {
                                        hostnames: eff_hosts.clone(),
                                        host_precedence_ranks: host_ranks.clone(),
                                        path,
                                        method: None,
                                        headers,
                                        query_params: Vec::new(),
                                    });
                                }
                            }
                            let rid = format!(
                                "grpc:{r_ns}/{r_name}:{pref_idx}:{}:{rule_idx}",
                                ev.listener.name
                            );
                            let gid = GatewayId::new(format!(
                                "{}/{}/{}",
                                pm.gw_ns, pm.gw_name, ev.listener.name
                            ));
                            if automatic.is_some() && ev.authorizes_https() && refs_err.is_none() {
                                eligible.insert(RouteId::new(rid.clone()));
                            }
                            http_routes.push(L7RouteSpec {
                                id: RouteId::new(rid.clone()),
                                site_id: SiteId::new(rid),
                                gateway_id: Some(gid),
                                listener_port: (cfg.auto_provision_service || automatic.is_some())
                                    .then_some(ev.internal_port),
                                namespace: r_ns.to_owned(),
                                name: r_name.to_owned(),
                                creation_timestamp_unix: ts,
                                is_grpc: true,
                                matches,
                                filters: filters.clone(),
                                backends: backends.clone(),
                                timeouts: None,
                                retry: None,
                                policy: RouteFeaturePolicy::default(),
                                flags: RouteFeatureFlags::empty(),
                            });
                        }
                    }
                }
                our_parents.push(build_parent_status_json(
                    pref,
                    pm.gw_ns,
                    pm.gw_name,
                    &cfg.controller_name,
                    r_gen,
                    &now_rfc3339,
                    pm.accepted_ok,
                    pm.accepted_reason,
                    &pm.accepted_msg,
                    refs_err.as_ref(),
                    &existing_parents,
                ));
            }
            if !our_parents.is_empty() {
                let merged_parents =
                    merge_route_parents(&existing_parents, &cfg.controller_name, our_parents);
                route_statuses.push(ResourceStatusUpdate {
                    resource_path: format!(
                        "/apis/gateway.networking.k8s.io/v1/namespaces/{r_ns}/grpcroutes/{r_name}"
                    ),
                    observed_generation: r_gen,
                    status_json: json!({ "status": { "parents": merged_parents } }),
                });
            }
        }

        // 3. L4 Routes (TCPRoute, TLSRoute, UDPRoute) with full per-parentRef Status emission.
        translate_l4_routes(
            input,
            cfg,
            &now_rfc3339,
            &gw_index,
            &eval_by_gw,
            &ns_map,
            &grants,
            &svc_map,
            &mut needed_pools,
            &mut l4_routes,
            &mut route_statuses,
            &mut bump_attached,
        );

        // 4. Emit Gateway statuses AFTER attachedRoutes counts are finalized.
        let mut gateway_statuses = Vec::with_capacity(owned_gateways.len());
        for gw in &owned_gateways {
            let gw_ns = gw.metadata.namespace.as_deref().unwrap_or("default");
            let gw_name = gw.metadata.name.as_str();
            let gw_gen = gw.metadata.generation.unwrap_or(0);
            let gw_addrs = gw_addresses_map
                .get(&(gw_ns, gw_name))
                .map_or(&[][..], Vec::as_slice);
            let has_addr = !gw_addrs.is_empty();
            let evaluated = eval_by_gw
                .get(&(gw_ns, gw_name))
                .map_or(&[][..], Vec::as_slice);

            let mut listener_statuses = Vec::with_capacity(evaluated.len());
            let mut any_listener_programmed = false;
            let mut any_listener_accepted = false;
            let mut all_listeners_accepted = true;
            for ev in evaluated {
                if ev.accepted_ok {
                    any_listener_accepted = true;
                } else {
                    all_listeners_accepted = false;
                }
                let programmed_ok =
                    ev.accepted_ok && ev.resolved_refs_ok && !ev.conflicted && has_addr;
                if programmed_ok {
                    any_listener_programmed = true;
                }
                let programmed_reason = if !ev.accepted_ok {
                    ev.accepted_reason
                } else if ev.conflicted {
                    ev.conflict_reason
                } else if !ev.resolved_refs_ok {
                    ev.resolved_reason
                } else if !has_addr {
                    "Pending"
                } else {
                    "Programmed"
                };
                let programmed_msg = if !ev.accepted_ok {
                    ev.accepted_msg.clone()
                } else if ev.conflicted {
                    ev.conflict_msg.clone()
                } else if !ev.resolved_refs_ok {
                    ev.resolved_msg.clone()
                } else if !has_addr {
                    "Waiting for Gateway Service address".to_owned()
                } else {
                    "Listener programmed".to_owned()
                };

                let supported_kinds_json: Vec<Value> = ev
                    .supported_kinds
                    .iter()
                    .map(|(g, k)| json!({ "group": g, "kind": k }))
                    .collect();
                let attached = attached_counts
                    .get(&(
                        gw_ns.to_owned(),
                        gw_name.to_owned(),
                        ev.listener.name.clone(),
                    ))
                    .copied()
                    .unwrap_or(0);
                let existing_l_conds =
                    extract_listener_conditions(gw.status.as_ref(), &ev.listener.name);
                let merged_l_conds = merge_conditions(
                    &existing_l_conds,
                    GATEWAY_OWNED_CONDS,
                    vec![
                        mk_cond(
                            "Accepted",
                            if ev.accepted_ok { "True" } else { "False" },
                            gw_gen,
                            &now_rfc3339,
                            ev.accepted_reason,
                            &ev.accepted_msg,
                        ),
                        mk_cond(
                            "Programmed",
                            if programmed_ok { "True" } else { "False" },
                            gw_gen,
                            &now_rfc3339,
                            programmed_reason,
                            &programmed_msg,
                        ),
                        mk_cond(
                            "ResolvedRefs",
                            if ev.resolved_refs_ok { "True" } else { "False" },
                            gw_gen,
                            &now_rfc3339,
                            ev.resolved_reason,
                            &ev.resolved_msg,
                        ),
                        mk_cond(
                            "Conflicted",
                            if ev.conflicted { "True" } else { "False" },
                            gw_gen,
                            &now_rfc3339,
                            ev.conflict_reason,
                            &ev.conflict_msg,
                        ),
                    ],
                );
                listener_statuses.push(json!({
                    "name": ev.listener.name,
                    "supportedKinds": supported_kinds_json,
                    "attachedRoutes": attached,
                    "conditions": merged_l_conds,
                }));
            }

            let gw_programmed = any_listener_programmed && has_addr;
            let gw_accepted = any_listener_accepted;
            let gw_accepted_reason = if gw_accepted && all_listeners_accepted {
                "Accepted"
            } else {
                "ListenersNotValid"
            };
            let gw_accepted_msg = if gw_accepted && all_listeners_accepted {
                "Gateway accepted".to_owned()
            } else if gw_accepted {
                "One or more listeners are invalid".to_owned()
            } else {
                "No valid listeners accepted".to_owned()
            };
            let gw_prog_reason = if gw_programmed {
                "Programmed"
            } else if !has_addr {
                "AddressNotAssigned"
            } else {
                "ListenersNotValid"
            };
            let gw_prog_msg = if gw_programmed {
                "Gateway programmed".to_owned()
            } else if !has_addr {
                "Waiting for Gateway Service address".to_owned()
            } else {
                "No valid listener programmed".to_owned()
            };
            let existing_gw_conds = extract_conditions(gw.status.as_ref());
            let merged_gw_conds = merge_conditions(
                &existing_gw_conds,
                GATEWAY_OWNED_CONDS,
                vec![
                    mk_cond(
                        "Accepted",
                        if gw_accepted { "True" } else { "False" },
                        gw_gen,
                        &now_rfc3339,
                        gw_accepted_reason,
                        &gw_accepted_msg,
                    ),
                    mk_cond(
                        "Programmed",
                        if gw_programmed { "True" } else { "False" },
                        gw_gen,
                        &now_rfc3339,
                        gw_prog_reason,
                        &gw_prog_msg,
                    ),
                ],
            );

            let mut gw_status_body = json!({
                "conditions": merged_gw_conds,
                "listeners": listener_statuses,
            });
            if !gw_addrs.is_empty() {
                let addrs: Vec<Value> = gw_addrs
                    .iter()
                    .map(|v| {
                        let kind = if v.parse::<std::net::IpAddr>().is_ok() {
                            "IPAddress"
                        } else {
                            "Hostname"
                        };
                        json!({ "type": kind, "value": v })
                    })
                    .collect();
                gw_status_body["addresses"] = Value::Array(addrs);
            }
            gateway_statuses.push(ResourceStatusUpdate {
                resource_path: format!(
                    "/apis/gateway.networking.k8s.io/v1/namespaces/{gw_ns}/gateways/{gw_name}"
                ),
                observed_generation: gw_gen,
                status_json: json!({ "status": gw_status_body }),
            });
        }

        // 5. Peer-Ring Origin Shield (optional headless Service).
        let base_shield_ring = cfg
            .shield_headless_service
            .as_ref()
            .map(|(ns, name, port)| {
                let pid = service_pool_id(ns, name, Some(*port));
                needed_pools.insert(pid.clone(), (ns.clone(), name.clone(), Some(*port)));
                ShieldRingSpec {
                    mode: ShieldMode::PeerRing,
                    pool_id: pid,
                    max_hops: 4,
                    self_endpoints: cfg.pod_ip.iter().cloned().collect(),
                }
            });

        // 6. Apply 4 Policy Attachment CRDs (Gateway tier -> Route tier precedence).
        let applied_policies = apply_policy_crds(
            input,
            &cfg.controller_name,
            &now_rfc3339,
            cfg.pod_ip.as_deref(),
            &cm_map,
            &secret_map,
            &mut listeners,
            &mut http_routes,
            &mut needed_pools,
            base_shield_ring,
        );
        let shield_ring = applied_policies.shield_ring;

        // 7. Build UpstreamPoolSpecs from referenced Services + EndpointSlices + BackendTLSPolicy.
        let mut upstreams = Vec::with_capacity(needed_pools.len());
        for (pool_id, (svc_ns, svc_name, port_opt)) in needed_pools {
            let svc = svc_map.get(&(svc_ns.as_str(), svc_name.as_str())).copied();
            let slices = slices_by_svc
                .get(&(svc_ns.as_str(), svc_name.as_str()))
                .map_or(&[][..], Vec::as_slice);
            let endpoints = collect_endpoints_for_service(slices, svc, port_opt);
            let mut protocol = derive_upstream_protocol(svc, port_opt);
            let btp = btp_map.get(&(svc_ns.as_str(), svc_name.as_str())).copied();
            let (origin_sni, origin_mtls, ep_tls) = match btp {
                Some(policy) => {
                    let sni = policy
                        .spec
                        .validation
                        .as_ref()
                        .map(|v| v.hostname.clone())
                        .filter(|s| !s.is_empty());
                    let ca_pem = resolve_btp_ca_pem(policy, &svc_ns, &cm_map, &secret_map);
                    let mtls = ca_pem.map(|ca| nozdormu_proto::EdgeOriginMtls {
                        client_cert_pem: String::new(),
                        client_key_pem: SecretText::new(String::new()),
                        ca_pem: Some(ca),
                    });
                    (sni, mtls, true)
                }
                None => (None, None, false),
            };
            if protocol == UpstreamProtocol::Auto && grpc_pools.contains(&pool_id) {
                protocol = if ep_tls {
                    UpstreamProtocol::H2Tls
                } else {
                    UpstreamProtocol::H2c
                };
            }
            let eps = endpoints
                .into_iter()
                .map(|mut ep| {
                    if ep_tls {
                        ep.tls = true;
                    }
                    ep
                })
                .collect();
            upstreams.push(UpstreamPoolSpec {
                id: pool_id.clone(),
                endpoints: eps,
                protocol,
                lb_policy: shield_lb_policy(&applied_policies.ketama_pools, &pool_id),
                health_check: GatewayHealthCheckSpec::default(),
                origin_sni,
                origin_mtls,
                pqc_strict: false,
                outlier_detection: None,
                session_affinity: SessionAffinityPolicy::None,
                proxy_protocol_v2_outbound: false,
            });
        }

        let mut snapshot = GatewaySnapshot {
            generation,
            revision,
            features: cfg.global_features.clone(),
            listeners,
            http_routes,
            l4_routes,
            upstreams,
            certificates,
            waf_profiles: applied_policies.waf_profiles,
            shield_ring,
            https: nozdormu_gateway_ir::HttpsProjection::default(),
            auto_tls: None,
            purge_watermarks: Vec::new(),
        };
        let bindings = automatic.map_or_else(BTreeMap::new, |auto| {
            let (namespace, name, port) = auto.key();
            let internal = port_alloc[&auto.key()];
            let service_ns = cfg.service_namespace.as_deref().unwrap_or(namespace);
            let slices = slices_by_svc
                .get(&(service_ns, auto.policy.service.as_str()))
                .map_or(&[][..], Vec::as_slice);
            let bindings = auto.compile(&mut snapshot, &eligible, slices, internal);
            for (id, binding) in &bindings {
                binding.project(id, auto.policy, service_ns, &secret_map, &mut snapshot);
            }
            if !bindings.is_empty()
                && let Some(service) = managed_services
                    .iter_mut()
                    .find(|svc| svc.gateway_namespace == namespace && svc.gateway_name == name)
            {
                service.ports.push((port, internal, "TCP"));
            }
            bindings
        });
        snapshot.recompute_all_route_flags();

        TranslationOutput {
            bindings,
            snapshot,
            gateway_class_statuses,
            gateway_statuses,
            route_statuses,
            policy_statuses: applied_policies.policy_statuses,
            mesh_policy: applied_policies.mesh_policy,
            managed_services,
        }
    }

    /// Computes fast [`EndpointDelta`]s for a single updated `EndpointSlice` without rebuilding
    /// L7 routes, WAF profiles, or TLS certificates.
    #[must_use]
    pub fn translate_endpoint_slice_deltas(
        input: &ClusterSnapshotInput,
        changed_slice: &EndpointSlice,
    ) -> Vec<EndpointDelta> {
        let svc_ns = changed_slice
            .metadata
            .namespace
            .as_deref()
            .unwrap_or("default");
        let Some(svc_name) = changed_slice
            .metadata
            .labels
            .get("kubernetes.io/service-name")
            .map(String::as_str)
        else {
            return Vec::new();
        };
        let svc = input.services.iter().find(|s| {
            s.metadata.namespace.as_deref().unwrap_or("default") == svc_ns
                && s.metadata.name == svc_name
        });
        let slices: Vec<&EndpointSlice> = input
            .endpoint_slices
            .iter()
            .filter(|es| {
                es.metadata.namespace.as_deref().unwrap_or("default") == svc_ns
                    && es
                        .metadata
                        .labels
                        .get("kubernetes.io/service-name")
                        .map(String::as_str)
                        == Some(svc_name)
            })
            .collect();

        let mut deltas = Vec::new();
        let ports: Vec<Option<u16>> = svc.map_or_else(
            || vec![None],
            |s| {
                if s.spec.ports.is_empty() {
                    vec![None]
                } else {
                    s.spec.ports.iter().map(|p| Some(p.port)).collect()
                }
            },
        );
        for port_opt in ports {
            let endpoints = collect_endpoints_for_service(&slices, svc, port_opt);
            deltas.push(EndpointDelta::UpsertPoolEndpoints {
                pool_id: service_pool_id(svc_ns, svc_name, port_opt),
                endpoints,
            });
        }
        deltas
    }
}

#[allow(clippy::too_many_lines)]
fn evaluate_gateway_listeners<'a>(
    gw: &'a Gateway,
    gw_ns: &str,
    gw_name: &str,
    grants: &ReferenceGrantIndex,
    secret_map: &HashMap<(&str, &str), &Secret>,
    port_alloc: &HashMap<(&str, &str, u16), u16>,
) -> Vec<EvaluatedListener<'a>> {
    let mut out = Vec::with_capacity(gw.spec.listeners.len());
    for l in &gw.spec.listeners {
        let mut certificates = Vec::new();
        let mut accepted_ok = true;
        let mut accepted_reason = "Accepted";
        let mut accepted_msg = "Listener accepted".to_owned();
        let (protocol, tls_mode) = match l.protocol.to_ascii_uppercase().as_str() {
            "HTTP" => (Some(ListenerProtocol::Http), TlsMode::Terminate),
            "HTTPS" => (Some(ListenerProtocol::Https), TlsMode::Terminate),
            "TLS" => {
                let raw_mode = l.tls.as_ref().and_then(|t| t.mode.as_deref());
                match raw_mode {
                    None => (Some(ListenerProtocol::Tls), TlsMode::Passthrough),
                    Some(m) if m.eq_ignore_ascii_case("Passthrough") => {
                        (Some(ListenerProtocol::Tls), TlsMode::Passthrough)
                    }
                    Some(other) => {
                        accepted_ok = false;
                        accepted_reason = "UnsupportedValue";
                        accepted_msg = format!(
                            "TLS listener mode {other} is not supported; only Passthrough is supported"
                        );
                        (None, TlsMode::Passthrough)
                    }
                }
            }
            "TCP" => (Some(ListenerProtocol::Tcp), TlsMode::Terminate),
            "UDP" => (Some(ListenerProtocol::Udp), TlsMode::Terminate),
            other => {
                accepted_ok = false;
                accepted_reason = "UnsupportedProtocol";
                accepted_msg = format!("Unsupported listener protocol {other}");
                (None, TlsMode::Terminate)
            }
        };

        let mut resolved_refs_ok = true;
        let mut resolved_reason = "ResolvedRefs";
        let mut resolved_msg = "Resolved all references".to_owned();

        // Validate allowedRoutes.kinds against protocol defaults.
        let mut supported_kinds = protocol
            .map(default_kinds_for)
            .map_or_else(Vec::new, <[(&'static str, &'static str)]>::to_vec);
        if let Some(ar) = &l.allowed_routes
            && !ar.kinds.is_empty()
        {
            let mut valid = Vec::new();
            let mut any_invalid = false;
            for rk in &ar.kinds {
                let g = rk
                    .group
                    .as_deref()
                    .filter(|s| !s.is_empty())
                    .unwrap_or("gateway.networking.k8s.io");
                if let Some(&(dg, dk)) = supported_kinds
                    .iter()
                    .find(|&&(dg, dk)| dg == g && dk == rk.kind)
                {
                    if !valid.contains(&(dg, dk)) {
                        valid.push((dg, dk));
                    }
                } else {
                    any_invalid = true;
                }
            }
            supported_kinds = valid;
            if any_invalid {
                resolved_refs_ok = false;
                resolved_reason = "InvalidRouteKinds";
                "One or more allowedRoutes.kinds are invalid for this listener"
                    .clone_into(&mut resolved_msg);
            }
        }

        // Validate TLS certificateRefs for terminating HTTPS/TLS listeners.
        let needs_tls_cert = matches!(
            protocol,
            Some(ListenerProtocol::Https | ListenerProtocol::Tls)
                if tls_mode == TlsMode::Terminate
        );
        if needs_tls_cert {
            let refs = l
                .tls
                .as_ref()
                .map_or(&[][..], |t| t.certificate_refs.as_slice());
            if refs.is_empty() {
                if resolved_refs_ok {
                    resolved_refs_ok = false;
                    resolved_reason = "InvalidCertificateRef";
                    "TLS listener requires at least one certificateRef"
                        .clone_into(&mut resolved_msg);
                }
            } else {
                for sref in refs {
                    let ref_ns = sref.namespace.as_deref().unwrap_or(gw_ns);
                    let ref_group = sref.group.as_deref().unwrap_or("");
                    let ref_kind = sref.kind.as_deref().unwrap_or("Secret");
                    if (!ref_group.is_empty() && ref_group != "core") || ref_kind != "Secret" {
                        if resolved_refs_ok {
                            resolved_refs_ok = false;
                            resolved_reason = "InvalidCertificateRef";
                            resolved_msg = format!(
                                "Unsupported certificateRef group/kind {ref_group}/{ref_kind}"
                            );
                        }
                        continue;
                    }
                    if !grants.is_allowed(
                        "gateway.networking.k8s.io",
                        "Gateway",
                        gw_ns,
                        ref_group,
                        ref_kind,
                        ref_ns,
                        &sref.name,
                    ) {
                        if resolved_refs_ok {
                            resolved_refs_ok = false;
                            resolved_reason = "RefNotPermitted";
                            resolved_msg =
                                format!("ReferenceGrant missing for Secret {ref_ns}/{}", sref.name);
                        }
                        continue;
                    }
                    let Some(secret) = secret_map.get(&(ref_ns, sref.name.as_str())) else {
                        if resolved_refs_ok {
                            resolved_refs_ok = false;
                            resolved_reason = "InvalidCertificateRef";
                            resolved_msg = format!("Secret {ref_ns}/{} not found", sref.name);
                        }
                        continue;
                    };
                    let cert_key = format!("{gw_ns}/{gw_name}/{}/{}", l.name, sref.name);
                    if let Some(bundle) =
                        decode_and_validate_tls_secret(secret, l.hostname.as_deref(), &cert_key)
                    {
                        certificates.push(bundle);
                    } else if resolved_refs_ok {
                        resolved_refs_ok = false;
                        resolved_reason = "InvalidCertificateRef";
                        resolved_msg = format!(
                            "Secret {ref_ns}/{} has invalid tls.crt or tls.key",
                            sref.name
                        );
                    }
                }
            }
        }

        let internal_port = port_alloc
            .get(&(gw_ns, gw_name, l.port))
            .copied()
            .unwrap_or(l.port);
        out.push(EvaluatedListener {
            certificates,
            listener: l,
            protocol,
            tls_mode,
            internal_port,
            accepted_ok,
            accepted_reason,
            accepted_msg,
            resolved_refs_ok,
            resolved_reason,
            resolved_msg,
            conflicted: false,
            conflict_reason: "NoConflicts",
            conflict_msg: "No listener conflicts".to_owned(),
            supported_kinds,
        });
    }

    // Detect protocol / hostname conflicts among listeners sharing the same port on this Gateway.
    let len = out.len();
    for i in 0..len {
        for j in (i + 1)..len {
            if out[i].listener.port != out[j].listener.port {
                continue;
            }
            let proto_i = out[i].protocol;
            let proto_j = out[j].protocol;
            if proto_i != proto_j {
                let compat_tls = matches!(
                    (proto_i, proto_j),
                    (Some(ListenerProtocol::Https), Some(ListenerProtocol::Tls))
                        | (Some(ListenerProtocol::Tls), Some(ListenerProtocol::Https))
                );
                if !compat_tls {
                    for idx in [i, j] {
                        out[idx].conflicted = true;
                        out[idx].conflict_reason = "ProtocolConflict";
                        "Conflicting protocols on the same port"
                            .clone_into(&mut out[idx].conflict_msg);
                    }
                    continue;
                }
            }
            let hi = normalize_hostname_opt(out[i].listener.hostname.as_deref());
            let hj = normalize_hostname_opt(out[j].listener.hostname.as_deref());
            if hi == hj {
                for idx in [i, j] {
                    out[idx].conflicted = true;
                    out[idx].conflict_reason = "HostnameConflict";
                    "Duplicate hostname on listeners sharing the same port"
                        .clone_into(&mut out[idx].conflict_msg);
                }
            }
        }
    }
    out
}

#[allow(clippy::too_many_arguments)]
fn evaluate_parent_ref<'a>(
    route_kind: &str,
    route_ns: &str,
    pref: &ParentReference,
    route_hostnames: &[String],
    gw_index: &HashMap<(&'a str, &'a str), &'a Gateway>,
    eval_by_gw: &'a HashMap<(&'a str, &'a str), Vec<EvaluatedListener<'a>>>,
    ns_map: &HashMap<&str, &KubeNamespace>,
    check_hostnames: bool,
) -> Option<ParentMatchResult<'a>> {
    let p_group = pref
        .group
        .as_deref()
        .filter(|s| !s.is_empty())
        .unwrap_or("gateway.networking.k8s.io");
    let p_kind = pref
        .kind
        .as_deref()
        .filter(|s| !s.is_empty())
        .unwrap_or("Gateway");
    if p_group != "gateway.networking.k8s.io" || p_kind != "Gateway" {
        return None;
    }
    let gw_ns = pref.namespace.as_deref().unwrap_or(route_ns);
    let gw = gw_index.get(&(gw_ns, pref.name.as_str()))?;
    let gw_key = ns_key(gw.metadata.namespace.as_deref(), &gw.metadata.name);
    let listeners = eval_by_gw.get(&gw_key).map_or(&[][..], Vec::as_slice);

    // 1. Filter by sectionName and port.
    let by_ref: Vec<&EvaluatedListener<'a>> = listeners
        .iter()
        .filter(|ev| {
            pref.section_name
                .as_deref()
                .is_none_or(|sec| ev.listener.name == sec)
                && pref.port.is_none_or(|p| ev.listener.port == p)
        })
        .collect();
    if by_ref.is_empty() {
        return Some(ParentMatchResult {
            gw_ns: gw_key.0,
            gw_name: gw_key.1,
            accepted_ok: false,
            accepted_reason: "NoMatchingParent",
            accepted_msg: "No listener matches parentRef sectionName/port".to_owned(),
            matched_listeners: Vec::new(),
        });
    }

    // 2. Filter by allowedRoutes.namespaces and allowedRoutes.kinds.
    let by_allowed: Vec<&EvaluatedListener<'a>> = by_ref
        .into_iter()
        .filter(|ev| {
            let ns_ok = namespace_allowed(gw_key.0, route_ns, ev.listener, ns_map);
            let kind_ok = ev
                .supported_kinds
                .iter()
                .any(|&(g, k)| g == "gateway.networking.k8s.io" && k == route_kind);
            ns_ok && kind_ok
        })
        .collect();
    if by_allowed.is_empty() {
        return Some(ParentMatchResult {
            gw_ns: gw_key.0,
            gw_name: gw_key.1,
            accepted_ok: false,
            accepted_reason: "NotAllowedByListeners",
            accepted_msg: "Route not allowed by any matching listener".to_owned(),
            matched_listeners: Vec::new(),
        });
    }

    // 3. Hostname intersection (HTTPRoute, GRPCRoute, TLSRoute).
    let mut matched = Vec::new();
    for ev in by_allowed {
        if check_hostnames {
            let hosts = intersect_hostnames(ev.listener.hostname.as_deref(), route_hostnames);
            if !hosts.is_empty() {
                matched.push((ev, hosts));
            }
        } else {
            matched.push((ev, Vec::new()));
        }
    }
    if matched.is_empty() {
        return Some(ParentMatchResult {
            gw_ns: gw_key.0,
            gw_name: gw_key.1,
            accepted_ok: false,
            accepted_reason: "NoMatchingListenerHostname",
            accepted_msg: "No listener hostname intersects with route hostnames".to_owned(),
            matched_listeners: Vec::new(),
        });
    }

    Some(ParentMatchResult {
        gw_ns: gw_key.0,
        gw_name: gw_key.1,
        accepted_ok: true,
        accepted_reason: "Accepted",
        accepted_msg: "Route accepted".to_owned(),
        matched_listeners: matched,
    })
}

type TlsSortKey = (
    u32,
    std::cmp::Reverse<i64>,
    std::cmp::Reverse<String>,
    std::cmp::Reverse<String>,
);

#[allow(clippy::too_many_arguments, clippy::too_many_lines)]
fn translate_l4_routes(
    input: &ClusterSnapshotInput,
    cfg: &TranslatorConfig,
    now_rfc3339: &str,
    gw_index: &HashMap<(&str, &str), &Gateway>,
    eval_by_gw: &HashMap<(&str, &str), Vec<EvaluatedListener<'_>>>,
    ns_map: &HashMap<&str, &KubeNamespace>,
    grants: &ReferenceGrantIndex,
    svc_map: &HashMap<(&str, &str), &Service>,
    needed_pools: &mut BTreeMap<UpstreamPoolId, (String, String, Option<u16>)>,
    out: &mut Vec<L4RouteSpec>,
    route_statuses: &mut Vec<ResourceStatusUpdate>,
    bump_attached: &mut impl FnMut(&'static str, &str, &str, &str, &str, &str),
) {
    // TCPRoute
    let mut tcp_entries: Vec<((i64, String, String), L4RouteSpec)> = Vec::new();
    for tr in &input.tcp_routes {
        let r_ns = tr.metadata.namespace.as_deref().unwrap_or("default");
        let r_name = tr.metadata.name.as_str();
        let r_gen = tr.metadata.generation.unwrap_or(0);
        let ts = tr.metadata.creation_timestamp_unix();
        let mut refs_err = None;
        let mut backends = Vec::new();
        for rule in &tr.spec.rules {
            for bref in &rule.backend_refs {
                match resolve_backend_ref("TCPRoute", r_ns, bref, grants, svc_map, needed_pools) {
                    Ok(pid) => backends.push(WeightedBackendRef {
                        pool_id: pid,
                        weight: bref.weight.unwrap_or(1),
                        filters: Vec::new(),
                    }),
                    Err(err) => {
                        if refs_err.is_none() {
                            refs_err = Some((err.reason(), err.message().to_owned()));
                        }
                    }
                }
            }
        }
        let existing_parents = extract_route_parents(tr.status.as_ref());
        let mut our_parents = Vec::new();
        for pref in &tr.spec.parent_refs {
            let Some(pm) = evaluate_parent_ref(
                "TCPRoute",
                r_ns,
                pref,
                &[],
                gw_index,
                eval_by_gw,
                ns_map,
                false,
            ) else {
                continue;
            };
            if pm.accepted_ok {
                for (ev, _) in &pm.matched_listeners {
                    bump_attached(
                        "TCPRoute",
                        r_ns,
                        r_name,
                        pm.gw_ns,
                        pm.gw_name,
                        &ev.listener.name,
                    );
                    tcp_entries.push((
                        (ts, r_ns.to_owned(), r_name.to_owned()),
                        L4RouteSpec {
                            id: RouteId::new(format!("tcp:{r_ns}/{r_name}:{}", ev.listener.name)),
                            listener_port: ev.internal_port,
                            kind: L4RouteKind::Tcp,
                            backends: backends.clone(),
                            acl: IpAclConfig::default(),
                            max_connections_per_ip: 0,
                            idle_timeout_secs: 0,
                        },
                    ));
                }
            }
            our_parents.push(build_parent_status_json(
                pref,
                pm.gw_ns,
                pm.gw_name,
                &cfg.controller_name,
                r_gen,
                now_rfc3339,
                pm.accepted_ok,
                pm.accepted_reason,
                &pm.accepted_msg,
                refs_err.as_ref(),
                &existing_parents,
            ));
        }
        if !our_parents.is_empty() {
            let merged = merge_route_parents(&existing_parents, &cfg.controller_name, our_parents);
            route_statuses.push(ResourceStatusUpdate {
                resource_path: format!(
                    "/apis/gateway.networking.k8s.io/v1/namespaces/{r_ns}/tcproutes/{r_name}"
                ),
                observed_generation: r_gen,
                status_json: json!({ "status": { "parents": merged } }),
            });
        }
    }
    // Emit newest first so oldest (highest precedence) overwrites in L4RouteTable::compile.
    tcp_entries.sort_by(|a, b| b.0.cmp(&a.0));
    out.extend(tcp_entries.into_iter().map(|(_, s)| s));

    // TLSRoute
    let mut tls_entries: Vec<(TlsSortKey, L4RouteSpec)> = Vec::new();
    for tr in &input.tls_routes {
        let r_ns = tr.metadata.namespace.as_deref().unwrap_or("default");
        let r_name = tr.metadata.name.as_str();
        let r_gen = tr.metadata.generation.unwrap_or(0);
        let ts = tr.metadata.creation_timestamp_unix();
        let mut refs_err = None;
        let mut backends = Vec::new();
        for rule in &tr.spec.rules {
            for bref in &rule.backend_refs {
                match resolve_backend_ref("TLSRoute", r_ns, bref, grants, svc_map, needed_pools) {
                    Ok(pid) => backends.push(WeightedBackendRef {
                        pool_id: pid,
                        weight: bref.weight.unwrap_or(1),
                        filters: Vec::new(),
                    }),
                    Err(err) => {
                        if refs_err.is_none() {
                            refs_err = Some((err.reason(), err.message().to_owned()));
                        }
                    }
                }
            }
        }
        let existing_parents = extract_route_parents(tr.status.as_ref());
        let mut our_parents = Vec::new();
        for pref in &tr.spec.parent_refs {
            let Some(pm) = evaluate_parent_ref(
                "TLSRoute",
                r_ns,
                pref,
                &tr.spec.hostnames,
                gw_index,
                eval_by_gw,
                ns_map,
                true,
            ) else {
                continue;
            };
            if pm.accepted_ok {
                for (ev, _) in &pm.matched_listeners {
                    bump_attached(
                        "TLSRoute",
                        r_ns,
                        r_name,
                        pm.gw_ns,
                        pm.gw_name,
                        &ev.listener.name,
                    );
                    let ranked = intersect_hostnames_ranked(
                        ev.listener.hostname.as_deref(),
                        &tr.spec.hostnames,
                    );
                    for (host, rank) in ranked {
                        tls_entries.push((
                            (
                                rank,
                                std::cmp::Reverse(ts),
                                std::cmp::Reverse(r_ns.to_owned()),
                                std::cmp::Reverse(r_name.to_owned()),
                            ),
                            L4RouteSpec {
                                id: RouteId::new(format!(
                                    "tls:{r_ns}/{r_name}:{}:{host}",
                                    ev.listener.name
                                )),
                                listener_port: ev.internal_port,
                                kind: L4RouteKind::TlsPassthrough {
                                    sni_hostnames: vec![host],
                                },
                                backends: backends.clone(),
                                acl: IpAclConfig::default(),
                                max_connections_per_ip: 0,
                                idle_timeout_secs: 0,
                            },
                        ));
                    }
                }
            }
            our_parents.push(build_parent_status_json(
                pref,
                pm.gw_ns,
                pm.gw_name,
                &cfg.controller_name,
                r_gen,
                now_rfc3339,
                pm.accepted_ok,
                pm.accepted_reason,
                &pm.accepted_msg,
                refs_err.as_ref(),
                &existing_parents,
            ));
        }
        if !our_parents.is_empty() {
            let merged = merge_route_parents(&existing_parents, &cfg.controller_name, our_parents);
            route_statuses.push(ResourceStatusUpdate {
                resource_path: format!(
                    "/apis/gateway.networking.k8s.io/v1/namespaces/{r_ns}/tlsroutes/{r_name}"
                ),
                observed_generation: r_gen,
                status_json: json!({ "status": { "parents": merged } }),
            });
        }
    }
    // Emit lowest precedence first so highest (most-specific original hostname, oldest timestamp,
    // smallest ns/name) wins in L4RouteTable::compile.
    tls_entries.sort_by(|a, b| a.0.cmp(&b.0));
    out.extend(tls_entries.into_iter().map(|(_, s)| s));

    // UDPRoute
    let mut udp_entries: Vec<((i64, String, String), L4RouteSpec)> = Vec::new();
    for ur in &input.udp_routes {
        let r_ns = ur.metadata.namespace.as_deref().unwrap_or("default");
        let r_name = ur.metadata.name.as_str();
        let r_gen = ur.metadata.generation.unwrap_or(0);
        let ts = ur.metadata.creation_timestamp_unix();
        let mut refs_err = None;
        let mut backends = Vec::new();
        for rule in &ur.spec.rules {
            for bref in &rule.backend_refs {
                match resolve_backend_ref("UDPRoute", r_ns, bref, grants, svc_map, needed_pools) {
                    Ok(pid) => backends.push(WeightedBackendRef {
                        pool_id: pid,
                        weight: bref.weight.unwrap_or(1),
                        filters: Vec::new(),
                    }),
                    Err(err) => {
                        if refs_err.is_none() {
                            refs_err = Some((err.reason(), err.message().to_owned()));
                        }
                    }
                }
            }
        }
        let existing_parents = extract_route_parents(ur.status.as_ref());
        let mut our_parents = Vec::new();
        for pref in &ur.spec.parent_refs {
            let Some(pm) = evaluate_parent_ref(
                "UDPRoute",
                r_ns,
                pref,
                &[],
                gw_index,
                eval_by_gw,
                ns_map,
                false,
            ) else {
                continue;
            };
            if pm.accepted_ok {
                for (ev, _) in &pm.matched_listeners {
                    bump_attached(
                        "UDPRoute",
                        r_ns,
                        r_name,
                        pm.gw_ns,
                        pm.gw_name,
                        &ev.listener.name,
                    );
                    udp_entries.push((
                        (ts, r_ns.to_owned(), r_name.to_owned()),
                        L4RouteSpec {
                            id: RouteId::new(format!("udp:{r_ns}/{r_name}:{}", ev.listener.name)),
                            listener_port: ev.internal_port,
                            kind: L4RouteKind::Udp,
                            backends: backends.clone(),
                            acl: IpAclConfig::default(),
                            max_connections_per_ip: 0,
                            idle_timeout_secs: 0,
                        },
                    ));
                }
            }
            our_parents.push(build_parent_status_json(
                pref,
                pm.gw_ns,
                pm.gw_name,
                &cfg.controller_name,
                r_gen,
                now_rfc3339,
                pm.accepted_ok,
                pm.accepted_reason,
                &pm.accepted_msg,
                refs_err.as_ref(),
                &existing_parents,
            ));
        }
        if !our_parents.is_empty() {
            let merged = merge_route_parents(&existing_parents, &cfg.controller_name, our_parents);
            route_statuses.push(ResourceStatusUpdate {
                resource_path: format!(
                    "/apis/gateway.networking.k8s.io/v1/namespaces/{r_ns}/udproutes/{r_name}"
                ),
                observed_generation: r_gen,
                status_json: json!({ "status": { "parents": merged } }),
            });
        }
    }
    udp_entries.sort_by(|a, b| b.0.cmp(&a.0));
    out.extend(udp_entries.into_iter().map(|(_, s)| s));
}

fn allocate_internal_ports<'a>(
    owned_gateways: &[&'a Gateway],
    auto_provision: bool,
    automatic: Option<(&'a str, &'a str, u16)>,
) -> HashMap<(&'a str, &'a str, u16), u16> {
    let mut alloc = HashMap::new();
    let mut used: HashSet<u16> = HashSet::new();
    let mut keys: Vec<(&'a str, &'a str, u16)> = Vec::new();
    for gw in owned_gateways {
        let gw_ns = gw.metadata.namespace.as_deref().unwrap_or("default");
        let gw_name = gw.metadata.name.as_str();
        for l in &gw.spec.listeners {
            keys.push((gw_ns, gw_name, l.port));
        }
    }
    keys.extend(automatic);
    keys.sort_unstable();
    keys.dedup();
    for (gw_ns, gw_name, ext_port) in keys {
        if !auto_provision {
            alloc.insert((gw_ns, gw_name, ext_port), ext_port);
            continue;
        }
        let mut h: u64 = 0xcbf2_9ce4_8422_2325;
        for b in format!("{gw_ns}/{gw_name}:{ext_port}").bytes() {
            h ^= u64::from(b);
            h = h.wrapping_mul(0x0100_0000_01b3);
        }
        let start_off = u16::try_from(h % u64::from(INTERNAL_PORT_SPAN)).unwrap_or(0);
        let mut chosen = INTERNAL_PORT_BASE + start_off;
        for step in 0..INTERNAL_PORT_SPAN {
            let cand = INTERNAL_PORT_BASE + ((start_off + step) % INTERNAL_PORT_SPAN);
            if used.insert(cand) {
                chosen = cand;
                break;
            }
        }
        alloc.insert((gw_ns, gw_name, ext_port), chosen);
    }
    alloc
}

fn managed_service_name(gw_ns: &str, gw_name: &str) -> String {
    let mut h: u64 = 0xcbf2_9ce4_8422_2325;
    for b in format!("{gw_ns}/{gw_name}").bytes() {
        h ^= u64::from(b);
        h = h.wrapping_mul(0x0100_0000_01b3);
    }
    let hash8 = format!("{:08x}", h & 0xffff_ffff);
    let mut out = format!("nozdormu-gw-{hash8}-");
    for ch in gw_name.chars() {
        if out.len() >= 63 {
            break;
        }
        if ch.is_ascii_alphanumeric() || ch == '-' {
            out.push(ch.to_ascii_lowercase());
        } else {
            out.push('-');
        }
    }
    while out.ends_with('-') {
        out.pop();
    }
    out
}

fn extract_service_addresses(svc: &Service, service_type: &str) -> Vec<String> {
    if service_type.eq_ignore_ascii_case("LoadBalancer") {
        let mut out = Vec::new();
        if let Some(ingress) = svc
            .status
            .as_ref()
            .and_then(|st| st.get("loadBalancer"))
            .and_then(|lb| lb.get("ingress"))
            .and_then(Value::as_array)
        {
            for item in ingress {
                if let Some(ip) = item
                    .get("ip")
                    .or_else(|| item.get("hostname"))
                    .and_then(Value::as_str)
                    && !ip.is_empty()
                {
                    out.push(ip.to_owned());
                }
            }
        }
        if !out.is_empty() {
            return out;
        }
    }
    svc.spec
        .cluster_ip
        .as_deref()
        .filter(|ip| !ip.is_empty() && !ip.eq_ignore_ascii_case("None"))
        .map(|ip| vec![ip.to_owned()])
        .unwrap_or_default()
}

fn namespace_allowed(
    gw_ns: &str,
    route_ns: &str,
    listener: &KubeListener,
    ns_map: &HashMap<&str, &KubeNamespace>,
) -> bool {
    let Some(ns_cfg) = listener
        .allowed_routes
        .as_ref()
        .and_then(|a| a.namespaces.as_ref())
    else {
        return gw_ns == route_ns;
    };
    match ns_cfg.from.as_deref().unwrap_or("Same") {
        "All" => true,
        "Selector" => {
            let Some(selector) = ns_cfg.selector.as_ref() else {
                return true;
            };
            let mut synthesized;
            let labels = if let Some(ns_obj) = ns_map.get(route_ns) {
                &ns_obj.metadata.labels
            } else {
                synthesized = BTreeMap::new();
                synthesized.insert(
                    "kubernetes.io/metadata.name".to_owned(),
                    route_ns.to_owned(),
                );
                &synthesized
            };
            label_selector_matches(selector, labels)
        }
        _ => gw_ns == route_ns,
    }
}

fn label_selector_matches(selector: &LabelSelector, labels: &BTreeMap<String, String>) -> bool {
    for (k, v) in &selector.match_labels {
        if labels.get(k) != Some(v) {
            return false;
        }
    }
    for req in &selector.match_expressions {
        let actual = labels.get(&req.key);
        let ok = match req.operator.as_str() {
            "In" => actual.is_some_and(|val| req.values.contains(val)),
            "NotIn" => actual.is_none_or(|val| !req.values.contains(val)),
            "Exists" => actual.is_some(),
            "DoesNotExist" => actual.is_none(),
            _ => false,
        };
        if !ok {
            return false;
        }
    }
    true
}

fn normalize_hostname_opt(raw: Option<&str>) -> Option<String> {
    let trimmed = raw?.trim();
    if trimmed.is_empty() || trimmed == "*" {
        return None;
    }
    Some(
        trimmed
            .strip_suffix('.')
            .unwrap_or(trimmed)
            .to_ascii_lowercase(),
    )
}

/// Computes Gateway API hostname intersection between an optional listener hostname and a route's
/// `spec.hostnames`. Returns `["*"]` when both are empty/wildcard.
#[must_use]
pub(crate) fn intersect_hostnames(
    listener_hostname: Option<&str>,
    route_hostnames: &[String],
) -> Vec<String> {
    intersect_hostnames_ranked(listener_hostname, route_hostnames)
        .into_iter()
        .map(|(h, _)| h)
        .collect()
}

/// Computes Gateway API hostname intersections paired with the maximum original route hostname
/// specificity rank contributing to each intersection.
pub(crate) fn intersect_hostnames_ranked(
    listener_hostname: Option<&str>,
    route_hostnames: &[String],
) -> Vec<(String, u32)> {
    let l_norm = normalize_hostname_opt(listener_hostname);
    let r_norms: Vec<String> = route_hostnames
        .iter()
        .filter_map(|h| normalize_hostname_opt(Some(h.as_str())))
        .collect();
    match (l_norm, r_norms.is_empty()) {
        (None, true) => vec![("*".to_owned(), 0)],
        (None, false) => {
            let mut out = Vec::new();
            for rh in r_norms {
                let rank = hostname_precedence_rank(&rh);
                push_ranked_unique(&mut out, rh, rank);
            }
            out
        }
        (Some(lh), true) => vec![(lh, 0)],
        (Some(lh), false) => {
            let mut out = Vec::new();
            for rh in &r_norms {
                if let Some(hit) = intersect_hostname_pair(&lh, rh) {
                    let rank = hostname_precedence_rank(rh);
                    push_ranked_unique(&mut out, hit, rank);
                }
            }
            out
        }
    }
}

fn push_ranked_unique(out: &mut Vec<(String, u32)>, host: String, rank: u32) {
    if let Some((_, existing_rank)) = out.iter_mut().find(|(h, _)| h == &host) {
        if rank > *existing_rank {
            *existing_rank = rank;
        }
    } else {
        out.push((host, rank));
    }
}

fn intersect_hostname_pair(a: &str, b: &str) -> Option<String> {
    match (a.strip_prefix("*."), b.strip_prefix("*.")) {
        (None, None) => (a == b).then(|| a.to_owned()),
        (Some(suf), None) => wildcard_matches(suf, b).then(|| b.to_owned()),
        (None, Some(suf)) => wildcard_matches(suf, a).then(|| a.to_owned()),
        (Some(sa), Some(sb)) => {
            if sa == sb || wildcard_matches(sb, sa) {
                Some(format!("*.{sa}"))
            } else if wildcard_matches(sa, sb) {
                Some(format!("*.{sb}"))
            } else {
                None
            }
        }
    }
}

fn wildcard_matches(suffix: &str, candidate: &str) -> bool {
    candidate.len() > suffix.len() + 1
        && candidate.ends_with(suffix)
        && candidate.as_bytes()[candidate.len() - suffix.len() - 1] == b'.'
}

fn extract_conditions(status: Option<&Value>) -> Vec<Condition> {
    status
        .and_then(|s| s.get("conditions"))
        .and_then(|c| serde_json::from_value::<Vec<Condition>>(c.clone()).ok())
        .unwrap_or_default()
}

fn extract_listener_conditions(status: Option<&Value>, listener_name: &str) -> Vec<Condition> {
    let Some(listeners) = status
        .and_then(|s| s.get("listeners"))
        .and_then(Value::as_array)
    else {
        return Vec::new();
    };
    for item in listeners {
        if item.get("name").and_then(Value::as_str) == Some(listener_name) {
            return item
                .get("conditions")
                .and_then(|c| serde_json::from_value::<Vec<Condition>>(c.clone()).ok())
                .unwrap_or_default();
        }
    }
    Vec::new()
}

fn merge_conditions(
    existing: &[Condition],
    owned_types: &[&str],
    mut desired: Vec<Condition>,
) -> Vec<Condition> {
    for d in &mut desired {
        if let Some(prev) = existing
            .iter()
            .find(|e| e.condition_type == d.condition_type)
            && prev.status == d.status
            && !prev.last_transition_time.is_empty()
        {
            d.last_transition_time
                .clone_from(&prev.last_transition_time);
        }
    }
    for prev in existing {
        if !owned_types.contains(&prev.condition_type.as_str()) {
            desired.push(prev.clone());
        }
    }
    desired
}

fn extract_route_parents(status: Option<&Value>) -> Vec<Value> {
    status
        .and_then(|s| s.get("parents"))
        .and_then(Value::as_array)
        .cloned()
        .unwrap_or_default()
}

fn parent_ref_matches_json(
    pref_json: &Value,
    gw_ns: &str,
    gw_name: &str,
    pref: &ParentReference,
) -> bool {
    let j_ns = pref_json
        .get("namespace")
        .and_then(Value::as_str)
        .unwrap_or("");
    let j_name = pref_json.get("name").and_then(Value::as_str).unwrap_or("");
    let j_sec = pref_json.get("sectionName").and_then(Value::as_str);
    let j_port = pref_json
        .get("port")
        .and_then(Value::as_u64)
        .and_then(|n| u16::try_from(n).ok());
    j_ns == gw_ns
        && j_name == gw_name
        && j_sec == pref.section_name.as_deref()
        && j_port == pref.port
}

#[allow(clippy::too_many_arguments)]
fn build_parent_status_json(
    pref: &ParentReference,
    gw_ns: &str,
    gw_name: &str,
    controller_name: &str,
    observed_generation: i64,
    now_rfc3339: &str,
    accepted_ok: bool,
    accepted_reason: &'static str,
    accepted_msg: &str,
    refs_err: Option<&(&'static str, String)>,
    existing_parents: &[Value],
) -> Value {
    let existing_conds: Vec<Condition> = existing_parents
        .iter()
        .find(|p| {
            p.get("controllerName").and_then(Value::as_str) == Some(controller_name)
                && p.get("parentRef")
                    .is_some_and(|pr| parent_ref_matches_json(pr, gw_ns, gw_name, pref))
        })
        .and_then(|p| p.get("conditions"))
        .and_then(|c| serde_json::from_value::<Vec<Condition>>(c.clone()).ok())
        .unwrap_or_default();

    let (rr_status, rr_reason, rr_msg) = match refs_err {
        None => ("True", "ResolvedRefs", "All backend references resolved"),
        Some((reason, msg)) => ("False", *reason, msg.as_str()),
    };
    let merged_conds = merge_conditions(
        &existing_conds,
        ROUTE_OWNED_CONDS,
        vec![
            mk_cond(
                "Accepted",
                if accepted_ok { "True" } else { "False" },
                observed_generation,
                now_rfc3339,
                accepted_reason,
                accepted_msg,
            ),
            mk_cond(
                "ResolvedRefs",
                rr_status,
                observed_generation,
                now_rfc3339,
                rr_reason,
                rr_msg,
            ),
        ],
    );
    let mut pr_json = json!({
        "group": "gateway.networking.k8s.io",
        "kind": "Gateway",
        "namespace": gw_ns,
        "name": gw_name,
    });
    if let Some(sec) = &pref.section_name {
        pr_json["sectionName"] = Value::String(sec.clone());
    }
    if let Some(port) = pref.port {
        pr_json["port"] = Value::from(port);
    }
    json!({
        "parentRef": pr_json,
        "controllerName": controller_name,
        "conditions": merged_conds,
    })
}

fn merge_route_parents(
    existing_parents: &[Value],
    controller_name: &str,
    mut our_parents: Vec<Value>,
) -> Vec<Value> {
    for prev in existing_parents {
        if prev.get("controllerName").and_then(Value::as_str) != Some(controller_name) {
            our_parents.push(prev.clone());
        }
    }
    our_parents
}

fn ns_key<'a>(ns: Option<&'a str>, name: &'a str) -> (&'a str, &'a str) {
    (ns.unwrap_or("default"), name)
}

pub(crate) fn service_pool_id(ns: &str, name: &str, port: Option<u16>) -> UpstreamPoolId {
    match port {
        Some(p) => UpstreamPoolId::new(format!("svc:{ns}/{name}:{p}")),
        None => UpstreamPoolId::new(format!("svc:{ns}/{name}")),
    }
}

fn resolve_backend_ref(
    from_kind: &str,
    from_ns: &str,
    bref: &BackendObjectReference,
    grants: &ReferenceGrantIndex,
    svc_map: &HashMap<(&str, &str), &Service>,
    needed_pools: &mut BTreeMap<UpstreamPoolId, (String, String, Option<u16>)>,
) -> Result<UpstreamPoolId, BackendResolveError> {
    let to_group = bref.group.as_deref().unwrap_or("");
    let to_kind = bref.kind.as_deref().unwrap_or("Service");
    if (!to_group.is_empty() && to_group != "core") || to_kind != "Service" {
        return Err(BackendResolveError::InvalidKind(format!(
            "Unsupported backendRef group/kind {to_group}/{to_kind}"
        )));
    }
    let to_ns = bref.namespace.as_deref().unwrap_or(from_ns);
    if !grants.is_allowed(
        "gateway.networking.k8s.io",
        from_kind,
        from_ns,
        to_group,
        to_kind,
        to_ns,
        &bref.name,
    ) {
        return Err(BackendResolveError::RefNotPermitted(format!(
            "ReferenceGrant missing for backend Service {to_ns}/{}",
            bref.name
        )));
    }
    let Some(svc) = svc_map.get(&(to_ns, bref.name.as_str())) else {
        return Err(BackendResolveError::BackendNotFound(format!(
            "Service {to_ns}/{} not found",
            bref.name
        )));
    };
    if let Some(p) = bref.port
        && !svc.spec.ports.is_empty()
        && !svc.spec.ports.iter().any(|sp| sp.port == p)
    {
        return Err(BackendResolveError::BackendNotFound(format!(
            "Port {p} not found on Service {to_ns}/{}",
            bref.name
        )));
    }
    let pool_id = service_pool_id(to_ns, &bref.name, bref.port);
    needed_pools.insert(
        pool_id.clone(),
        (to_ns.to_owned(), bref.name.clone(), bref.port),
    );
    Ok(pool_id)
}

fn translate_http_filters(
    from_kind: &str,
    filters: &[HttpRouteFilter],
    from_ns: &str,
    grants: &ReferenceGrantIndex,
    svc_map: &HashMap<(&str, &str), &Service>,
    needed_pools: &mut BTreeMap<UpstreamPoolId, (String, String, Option<u16>)>,
    refs_err: &mut Option<(&'static str, String)>,
) -> Vec<RouteFilter> {
    let mut out = Vec::new();
    for f in filters {
        match f.filter_type.as_str() {
            "RequestHeaderModifier" => {
                if let Some(m) = &f.request_header_modifier {
                    out.push(RouteFilter::RequestHeaderModifier(to_header_op(m)));
                }
            }
            "ResponseHeaderModifier" => {
                if let Some(m) = &f.response_header_modifier {
                    out.push(RouteFilter::ResponseHeaderModifier(to_header_op(m)));
                }
            }
            "URLRewrite" => {
                if let Some(rw) = &f.url_rewrite {
                    out.push(RouteFilter::UrlRewrite {
                        hostname: rw.hostname.clone(),
                        path: rw.path.as_ref().and_then(to_path_rewrite),
                    });
                }
            }
            "RequestRedirect" => {
                if let Some(rd) = &f.request_redirect {
                    out.push(RouteFilter::RequestRedirect {
                        scheme: rd.scheme.clone(),
                        hostname: rd.hostname.clone(),
                        path: rd.path.as_ref().and_then(to_path_rewrite),
                        port: rd.port,
                        status_code: rd.status_code.unwrap_or(302),
                    });
                }
            }
            "RequestMirror" => {
                if let Some(mr) = &f.request_mirror {
                    match resolve_backend_ref(
                        from_kind,
                        from_ns,
                        &mr.backend_ref,
                        grants,
                        svc_map,
                        needed_pools,
                    ) {
                        Ok(pid) => {
                            let frac = if let Some(fr) = &mr.fraction {
                                let denom = u64::from(fr.denominator.unwrap_or(100).max(1));
                                let pm = (u64::from(fr.numerator) * 1000) / denom;
                                u32::try_from(pm.min(1000)).unwrap_or(1000)
                            } else {
                                mr.percent.unwrap_or(100).min(100) * 10
                            };
                            out.push(RouteFilter::RequestMirror {
                                backend_pool: pid,
                                fraction_per_mille: frac,
                            });
                        }
                        Err(err) => {
                            if refs_err.is_none() {
                                *refs_err = Some((err.reason(), err.message().to_owned()));
                            }
                        }
                    }
                }
            }
            "CORS" => {
                if let Some(c) = &f.cors {
                    out.push(RouteFilter::Cors(CorsPolicy {
                        allow_origins: c.allow_origins.clone(),
                        allow_methods: c.allow_methods.clone(),
                        allow_headers: c.allow_headers.clone(),
                        expose_headers: c.expose_headers.clone(),
                        allow_credentials: c.allow_credentials.unwrap_or(false),
                        max_age_secs: c.max_age,
                    }));
                }
            }
            _ => {}
        }
    }
    out
}

fn to_header_op(h: &KubeHeaderFilter) -> HeaderOp {
    HeaderOp {
        set: h
            .set
            .iter()
            .map(|p| (p.name.clone(), p.value.clone()))
            .collect(),
        add: h
            .add
            .iter()
            .map(|p| (p.name.clone(), p.value.clone()))
            .collect(),
        remove: h.remove.clone(),
    }
}

fn to_path_rewrite(m: &KubePathModifier) -> Option<PathRewrite> {
    match m.modifier_type.as_str() {
        "ReplaceFullPath" => m
            .replace_full_path
            .clone()
            .map(PathRewrite::ReplaceFullPath),
        "ReplacePrefixMatch" => m
            .replace_prefix_match
            .clone()
            .map(PathRewrite::ReplacePrefixMatch),
        _ => None,
    }
}

fn index_backend_tls_policies(
    input: &ClusterSnapshotInput,
) -> HashMap<(&str, &str), &BackendTlsPolicy> {
    let mut map = HashMap::new();
    for p in &input.backend_tls_policies {
        let ns = p.metadata.namespace.as_deref().unwrap_or("default");
        for tref in &p.spec.target_refs {
            if tref.kind == "Service" {
                map.insert((ns, tref.name.as_str()), p);
            }
        }
    }
    map
}

fn index_endpoint_slices(slices: &[EndpointSlice]) -> HashMap<(&str, &str), Vec<&EndpointSlice>> {
    let mut map: HashMap<(&str, &str), Vec<&EndpointSlice>> = HashMap::new();
    for es in slices {
        if let Some(svc_name) = es.metadata.labels.get("kubernetes.io/service-name") {
            let ns = es.metadata.namespace.as_deref().unwrap_or("default");
            map.entry((ns, svc_name.as_str())).or_default().push(es);
        }
    }
    map
}

fn collect_endpoints_for_service(
    slices: &[&EndpointSlice],
    svc: Option<&Service>,
    requested_port: Option<u16>,
) -> Vec<GatewayEndpointSpec> {
    let mut out = Vec::new();
    let svc_port = svc.and_then(|s| match requested_port {
        Some(p) => s.spec.ports.iter().find(|sp| sp.port == p),
        None => s.spec.ports.first(),
    });
    let target_port_hint = svc_port.and_then(|sp| {
        sp.target_port
            .as_ref()
            .and_then(Value::as_u64)
            .and_then(|n| u16::try_from(n).ok())
    });
    let port_name_hint = svc_port.and_then(|sp| sp.name.as_deref());

    for es in slices {
        let resolved_port = es
            .ports
            .iter()
            .find(|ep| {
                port_name_hint.is_some_and(|n| ep.name.as_deref() == Some(n))
                    || ep.port == target_port_hint
            })
            .or_else(|| es.ports.first())
            .and_then(|ep| ep.port)
            .or(target_port_hint)
            .or(requested_port)
            .unwrap_or(80);

        for ep in &es.endpoints {
            let status =
                if ep.conditions.terminating == Some(true) && ep.conditions.serving == Some(true) {
                    EndpointStatus::Draining
                } else if ep.conditions.ready.unwrap_or(true) {
                    EndpointStatus::Ready
                } else {
                    continue;
                };
            for ip in &ep.addresses {
                let addr = if ip.contains(':') && !ip.starts_with('[') {
                    format!("[{ip}]:{resolved_port}")
                } else {
                    format!("{ip}:{resolved_port}")
                };
                out.push(GatewayEndpointSpec {
                    addr,
                    weight: 1,
                    tls: false,
                    status,
                });
            }
        }
    }
    out
}

fn derive_upstream_protocol(
    svc: Option<&Service>,
    requested_port: Option<u16>,
) -> UpstreamProtocol {
    let Some(s) = svc else {
        return UpstreamProtocol::Auto;
    };
    let port = match requested_port {
        Some(p) => s.spec.ports.iter().find(|sp| sp.port == p),
        None => s.spec.ports.first(),
    };
    let Some(app_proto) = port.and_then(|p| p.app_protocol.as_deref()) else {
        return UpstreamProtocol::Auto;
    };
    match app_proto.to_ascii_lowercase().as_str() {
        "kubernetes.io/h2c" | "h2c" | "grpc" => UpstreamProtocol::H2c,
        "kubernetes.io/wss" | "https" | "h2" => UpstreamProtocol::H2Tls,
        "h3" | "http3" => UpstreamProtocol::H3,
        "auto-h3" | "autoh3" => UpstreamProtocol::AutoH3,
        "http" => UpstreamProtocol::Http1,
        _ => UpstreamProtocol::Auto,
    }
}

fn resolve_btp_ca_pem(
    policy: &BackendTlsPolicy,
    ns: &str,
    cm_map: &HashMap<(&str, &str), &ConfigMap>,
    secret_map: &HashMap<(&str, &str), &Secret>,
) -> Option<String> {
    let validation = policy.spec.validation.as_ref()?;
    let sref = validation.ca_certificate_refs.first()?;
    let ref_ns = sref.namespace.as_deref().unwrap_or(ns);
    let kind = sref.kind.as_deref().unwrap_or("ConfigMap");
    if kind == "Secret" {
        let s = secret_map.get(&(ref_ns, sref.name.as_str()))?;
        let b64 = s.data.get("ca.crt")?;
        String::from_utf8(BASE64_STANDARD.decode(b64.trim()).ok()?).ok()
    } else {
        let cm = cm_map.get(&(ref_ns, sref.name.as_str()))?;
        cm.data.get("ca.crt").cloned()
    }
}

const fn default_kinds_for(proto: ListenerProtocol) -> &'static [(&'static str, &'static str)] {
    match proto {
        ListenerProtocol::Http | ListenerProtocol::Https => &[
            ("gateway.networking.k8s.io", "HTTPRoute"),
            ("gateway.networking.k8s.io", "GRPCRoute"),
        ],
        ListenerProtocol::Tls => &[("gateway.networking.k8s.io", "TLSRoute")],
        ListenerProtocol::Tcp => &[("gateway.networking.k8s.io", "TCPRoute")],
        ListenerProtocol::Udp | ListenerProtocol::H3 => {
            &[("gateway.networking.k8s.io", "UDPRoute")]
        }
    }
}

fn mk_cond(
    cond_type: &str,
    status: &str,
    observed_generation: i64,
    last_transition_time: &str,
    reason: &str,
    message: &str,
) -> Condition {
    Condition {
        condition_type: cond_type.to_owned(),
        status: status.to_owned(),
        observed_generation: Some(observed_generation),
        last_transition_time: last_transition_time.to_owned(),
        reason: reason.to_owned(),
        message: message.to_owned(),
    }
}

/// Parses Gateway API (GEP-2257) duration strings supporting compound `h`, `m`, `s`, and `ms`
/// units (e.g. `"1h30m"`, `"500ms"`, `"2s"`, `"0s"`). Returns `None` for zero durations (`"0s"`
/// disables timeouts per Gateway API semantics) or malformed input.
#[must_use]
pub fn parse_k8s_duration_ms(raw: &str) -> Option<u64> {
    let s = raw.trim();
    if s.is_empty() {
        return None;
    }
    let bytes = s.as_bytes();
    let mut i = 0usize;
    let mut total_ms: u64 = 0;
    let mut saw_part = false;
    while i < bytes.len() {
        let num_start = i;
        while i < bytes.len() && (bytes[i].is_ascii_digit() || bytes[i] == b'.') {
            i += 1;
        }
        if i == num_start {
            return None;
        }
        let num_str = std::str::from_utf8(&bytes[num_start..i]).ok()?;
        let val: f64 = num_str.parse().ok()?;
        if !val.is_finite() || val < 0.0 {
            return None;
        }
        let unit_start = i;
        while i < bytes.len() && bytes[i].is_ascii_alphabetic() {
            i += 1;
        }
        let unit = std::str::from_utf8(&bytes[unit_start..i]).ok()?;
        let mult_ms: f64 = match unit {
            "h" => 3_600_000.0,
            "m" => 60_000.0,
            "s" => 1_000.0,
            "ms" => 1.0,
            "" if !saw_part && i == bytes.len() => 1_000.0,
            _ => return None,
        };
        let part_ms = Duration::from_secs_f64((val * mult_ms) / 1_000.0);
        let part_ms_u64 = u64::try_from(part_ms.as_millis()).ok()?;
        total_ms = total_ms.saturating_add(part_ms_u64);
        saw_part = true;
    }
    (saw_part && total_ms > 0).then_some(total_ms)
}

#[cfg(test)]
#[allow(clippy::expect_used)]
mod tests {
    use nozdormu_k8s_client::ObjectMeta;

    use super::*;
    use crate::models::{
        AllowedRoutes, GatewayClassSpec, GatewaySpec, HttpRouteRule, HttpRouteSpec,
        LabelSelectorRequirement, RouteGroupKind, RouteNamespaces, ServicePort, ServiceSpec,
    };

    #[test]
    fn hostname_intersection_rules() {
        assert_eq!(intersect_hostnames(None, &[]), vec!["*"]);
        assert_eq!(
            intersect_hostnames(Some("very.specific.com"), &[]),
            vec!["very.specific.com"]
        );
        assert_eq!(
            intersect_hostnames(
                Some("*.wildcard.io"),
                &[
                    "non.matching.com".to_owned(),
                    "a.wildcard.io".to_owned(),
                    "deep.sub.wildcard.io".to_owned(),
                ]
            ),
            vec!["a.wildcard.io", "deep.sub.wildcard.io"]
        );
        assert_eq!(
            intersect_hostnames(Some("*.com"), &["*.example.com".to_owned()]),
            vec!["*.example.com"]
        );
        assert_eq!(
            intersect_hostnames(Some("*.example.com"), &["*.com".to_owned()]),
            vec!["*.example.com"]
        );
        assert_eq!(
            intersect_hostnames(Some("foo.com"), &["bar.com".to_owned()]),
            Vec::<String>::new()
        );
    }

    #[test]
    fn merge_conditions_preserves_foreign_and_transition_time() {
        let existing = vec![
            mk_cond(
                "Accepted",
                "True",
                1,
                "2026-01-01T00:00:00Z",
                "Accepted",
                "old",
            ),
            mk_cond(
                "conformance.gateway.networking.k8s.io/StaleCondition",
                "True",
                1,
                "2026-01-02T00:00:00Z",
                "Stale",
                "foreign",
            ),
        ];
        let merged = merge_conditions(
            &existing,
            GATEWAY_OWNED_CONDS,
            vec![
                mk_cond(
                    "Accepted",
                    "True",
                    2,
                    "2026-12-25T00:00:00Z",
                    "Accepted",
                    "new",
                ),
                mk_cond(
                    "Programmed",
                    "True",
                    2,
                    "2026-12-25T00:00:00Z",
                    "Programmed",
                    "ok",
                ),
            ],
        );
        assert_eq!(merged.len(), 3);
        assert_eq!(merged[0].last_transition_time, "2026-01-01T00:00:00Z");
        assert_eq!(merged[1].condition_type, "Programmed");
        assert_eq!(
            merged[2].condition_type,
            "conformance.gateway.networking.k8s.io/StaleCondition"
        );
    }

    #[test]
    fn namespace_selector_labels_and_expressions() {
        let mut labels = BTreeMap::new();
        labels.insert(
            "kubernetes.io/metadata.name".to_owned(),
            "team-a".to_owned(),
        );
        labels.insert("env".to_owned(), "prod".to_owned());
        let mut ns_map = HashMap::new();
        let ns_obj = KubeNamespace {
            metadata: ObjectMeta {
                name: "team-a".to_owned(),
                labels,
                ..Default::default()
            },
        };
        ns_map.insert("team-a", &ns_obj);
        let listener = KubeListener {
            name: "http".to_owned(),
            port: 80,
            protocol: "HTTP".to_owned(),
            allowed_routes: Some(AllowedRoutes {
                namespaces: Some(RouteNamespaces {
                    from: Some("Selector".to_owned()),
                    selector: Some(LabelSelector {
                        match_labels: BTreeMap::from([(
                            "kubernetes.io/metadata.name".to_owned(),
                            "team-a".to_owned(),
                        )]),
                        match_expressions: vec![LabelSelectorRequirement {
                            key: "env".to_owned(),
                            operator: "In".to_owned(),
                            values: vec!["prod".to_owned(), "staging".to_owned()],
                        }],
                    }),
                }),
                kinds: vec![RouteGroupKind {
                    group: None,
                    kind: "HTTPRoute".to_owned(),
                }],
            }),
            ..Default::default()
        };
        assert!(namespace_allowed("infra", "team-a", &listener, &ns_map));
        assert!(!namespace_allowed("infra", "team-b", &listener, &ns_map));
    }

    #[test]
    #[allow(clippy::too_many_lines)]
    fn translator_emits_exact_reasons_and_invalid_backend_500_sentinel() {
        let cfg = TranslatorConfig {
            controller_name: "gw.test/ctrl".to_owned(),
            global_features: GlobalFeatureGates::on_demand(),
            pod_ip: None,
            auto_tls: None,
            shield_headless_service: None,
            gateway_addresses: vec!["10.0.0.1".to_owned()],
            auto_provision_service: true,
            service_type: "ClusterIP".to_owned(),
            service_namespace: Some("gateway-system".to_owned()),
        };
        let input = ClusterSnapshotInput {
            gateway_classes: vec![GatewayClass {
                metadata: ObjectMeta {
                    name: "cls".to_owned(),
                    generation: Some(1),
                    ..Default::default()
                },
                spec: GatewayClassSpec {
                    controller_name: "gw.test/ctrl".to_owned(),
                },
                status: None,
            }],
            gateways: vec![Gateway {
                metadata: ObjectMeta {
                    name: "gw".to_owned(),
                    namespace: Some("infra".to_owned()),
                    generation: Some(1),
                    ..Default::default()
                },
                spec: GatewaySpec {
                    gateway_class_name: "cls".to_owned(),
                    listeners: vec![KubeListener {
                        name: "http".to_owned(),
                        port: 80,
                        protocol: "HTTP".to_owned(),
                        hostname: Some("*.example.com".to_owned()),
                        ..Default::default()
                    }],
                },
                status: None,
            }],
            http_routes: vec![
                HttpRoute {
                    metadata: ObjectMeta {
                        name: "bad-kind".to_owned(),
                        namespace: Some("infra".to_owned()),
                        generation: Some(1),
                        ..Default::default()
                    },
                    spec: HttpRouteSpec {
                        parent_refs: vec![ParentReference {
                            name: "gw".to_owned(),
                            section_name: Some("http".to_owned()),
                            ..Default::default()
                        }],
                        hostnames: vec!["app.example.com".to_owned()],
                        rules: vec![HttpRouteRule {
                            backend_refs: vec![BackendObjectReference {
                                kind: Some("ConfigMap".to_owned()),
                                name: "cm".to_owned(),
                                ..Default::default()
                            }],
                            ..Default::default()
                        }],
                    },
                    status: None,
                },
                HttpRoute {
                    metadata: ObjectMeta {
                        name: "missing-svc".to_owned(),
                        namespace: Some("infra".to_owned()),
                        generation: Some(1),
                        ..Default::default()
                    },
                    spec: HttpRouteSpec {
                        parent_refs: vec![ParentReference {
                            name: "gw".to_owned(),
                            section_name: Some("missing".to_owned()),
                            ..Default::default()
                        }],
                        hostnames: Vec::new(),
                        rules: vec![HttpRouteRule {
                            backend_refs: vec![BackendObjectReference {
                                name: "does-not-exist".to_owned(),
                                port: Some(8080),
                                ..Default::default()
                            }],
                            ..Default::default()
                        }],
                    },
                    status: None,
                },
            ],
            services: vec![Service {
                metadata: ObjectMeta {
                    name: managed_service_name("infra", "gw"),
                    namespace: Some("gateway-system".to_owned()),
                    ..Default::default()
                },
                spec: ServiceSpec {
                    cluster_ip: Some("10.43.0.99".to_owned()),
                    ports: vec![ServicePort {
                        port: 80,
                        ..Default::default()
                    }],
                    ..Default::default()
                },
                status: None,
            }],
            ..Default::default()
        };

        let out = GatewayTranslator::translate(&input, &cfg, 1, 1);
        assert_eq!(out.managed_services.len(), 1);
        assert_eq!(out.managed_services[0].namespace, "gateway-system");
        assert_eq!(out.managed_services[0].gateway_namespace, "infra");
        assert_eq!(out.snapshot.http_routes.len(), 1);
        assert_eq!(
            out.snapshot.http_routes[0].backends[0].pool_id.as_str(),
            INVALID_BACKEND_POOL_ID
        );
        assert!(
            !out.snapshot.http_routes[0]
                .flags
                .contains(RouteFeatureFlags::DIRECT_H1_ELIGIBLE)
        );

        let bad_kind = out
            .route_statuses
            .iter()
            .find(|u| u.resource_path.ends_with("/bad-kind"))
            .expect("bad-kind status");
        assert_eq!(
            bad_kind.status_json["status"]["parents"][0]["conditions"][1]["reason"],
            "InvalidKind"
        );
        assert_eq!(
            bad_kind.status_json["status"]["parents"][0]["parentRef"]["sectionName"],
            "http"
        );

        let missing = out
            .route_statuses
            .iter()
            .find(|u| u.resource_path.ends_with("/missing-svc"))
            .expect("missing-svc status");
        assert_eq!(
            missing.status_json["status"]["parents"][0]["conditions"][0]["reason"],
            "NoMatchingParent"
        );
        assert_eq!(
            missing.status_json["status"]["parents"][0]["conditions"][1]["reason"],
            "BackendNotFound"
        );

        // Only Accepted route (bad-kind) is counted in AttachedRoutes.
        assert_eq!(
            out.gateway_statuses[0].status_json["status"]["listeners"][0]["attachedRoutes"],
            1
        );
        assert_eq!(
            out.gateway_statuses[0].status_json["status"]["addresses"][0]["value"],
            "10.43.0.99"
        );
    }

    #[test]
    #[allow(clippy::too_many_lines)]
    fn gateway_accepted_condition_tracks_valid_listeners() {
        let cfg = TranslatorConfig {
            controller_name: "gw.test/ctrl".to_owned(),
            global_features: GlobalFeatureGates::on_demand(),
            pod_ip: None,
            auto_tls: None,
            shield_headless_service: None,
            gateway_addresses: vec!["10.0.0.1".to_owned()],
            auto_provision_service: false,
            service_type: "ClusterIP".to_owned(),
            service_namespace: None,
        };
        let input = ClusterSnapshotInput {
            gateway_classes: vec![GatewayClass {
                metadata: ObjectMeta {
                    name: "cls".to_owned(),
                    generation: Some(1),
                    ..Default::default()
                },
                spec: GatewayClassSpec {
                    controller_name: "gw.test/ctrl".to_owned(),
                },
                status: None,
            }],
            gateways: vec![
                Gateway {
                    metadata: ObjectMeta {
                        name: "mixed".to_owned(),
                        namespace: Some("infra".to_owned()),
                        generation: Some(1),
                        ..Default::default()
                    },
                    spec: GatewaySpec {
                        gateway_class_name: "cls".to_owned(),
                        listeners: vec![
                            KubeListener {
                                name: "bad".to_owned(),
                                port: 80,
                                protocol: "FOO".to_owned(),
                                ..Default::default()
                            },
                            KubeListener {
                                name: "ok".to_owned(),
                                port: 8080,
                                protocol: "HTTP".to_owned(),
                                ..Default::default()
                            },
                        ],
                    },
                    status: None,
                },
                Gateway {
                    metadata: ObjectMeta {
                        name: "all-bad".to_owned(),
                        namespace: Some("infra".to_owned()),
                        generation: Some(1),
                        ..Default::default()
                    },
                    spec: GatewaySpec {
                        gateway_class_name: "cls".to_owned(),
                        listeners: vec![KubeListener {
                            name: "bad".to_owned(),
                            port: 80,
                            protocol: "BAR".to_owned(),
                            ..Default::default()
                        }],
                    },
                    status: None,
                },
            ],
            ..Default::default()
        };

        let out = GatewayTranslator::translate(&input, &cfg, 1, 1);
        let mixed = out
            .gateway_statuses
            .iter()
            .find(|u| u.resource_path.ends_with("/mixed"))
            .expect("mixed status");
        assert_eq!(
            mixed.status_json["status"]["conditions"][0]["status"],
            "True"
        );
        assert_eq!(
            mixed.status_json["status"]["conditions"][0]["reason"],
            "ListenersNotValid"
        );

        let all_bad = out
            .gateway_statuses
            .iter()
            .find(|u| u.resource_path.ends_with("/all-bad"))
            .expect("all-bad status");
        assert_eq!(
            all_bad.status_json["status"]["conditions"][0]["status"],
            "False"
        );
        assert_eq!(
            all_bad.status_json["status"]["conditions"][0]["reason"],
            "ListenersNotValid"
        );
        assert_eq!(
            all_bad.status_json["status"]["listeners"][0]["conditions"][0]["status"],
            "False"
        );
        assert_eq!(
            all_bad.status_json["status"]["listeners"][0]["conditions"][0]["reason"],
            "UnsupportedProtocol"
        );
    }

    #[test]
    fn tls_listener_terminate_mode_rejected_with_unsupported_value() {
        let cfg = TranslatorConfig {
            controller_name: "gw.test/ctrl".to_owned(),
            global_features: GlobalFeatureGates::on_demand(),
            pod_ip: None,
            auto_tls: None,
            shield_headless_service: None,
            gateway_addresses: vec!["10.0.0.1".to_owned()],
            auto_provision_service: false,
            service_type: "ClusterIP".to_owned(),
            service_namespace: None,
        };
        let input = ClusterSnapshotInput {
            gateway_classes: vec![GatewayClass {
                metadata: ObjectMeta {
                    name: "cls".to_owned(),
                    generation: Some(1),
                    ..Default::default()
                },
                spec: GatewayClassSpec {
                    controller_name: "gw.test/ctrl".to_owned(),
                },
                status: None,
            }],
            gateways: vec![Gateway {
                metadata: ObjectMeta {
                    name: "tls-term".to_owned(),
                    namespace: Some("infra".to_owned()),
                    generation: Some(1),
                    ..Default::default()
                },
                spec: GatewaySpec {
                    gateway_class_name: "cls".to_owned(),
                    listeners: vec![KubeListener {
                        name: "tls".to_owned(),
                        port: 443,
                        protocol: "TLS".to_owned(),
                        tls: Some(crate::models::GatewayTlsConfig {
                            mode: Some("Terminate".to_owned()),
                            certificate_refs: Vec::new(),
                        }),
                        ..Default::default()
                    }],
                },
                status: None,
            }],
            ..Default::default()
        };

        let out = GatewayTranslator::translate(&input, &cfg, 1, 1);
        assert_eq!(out.snapshot.listeners.len(), 0);
        let st = &out.gateway_statuses[0].status_json["status"];
        assert_eq!(st["conditions"][0]["status"], "False");
        assert_eq!(st["conditions"][0]["reason"], "ListenersNotValid");
        assert_eq!(st["listeners"][0]["conditions"][0]["status"], "False");
        assert_eq!(
            st["listeners"][0]["conditions"][0]["reason"],
            "UnsupportedValue"
        );
        assert_eq!(st["listeners"][0]["supportedKinds"], json!([]));
    }

    #[test]
    fn duration_parser_and_ranked_hostname_intersection() {
        assert_eq!(parse_k8s_duration_ms("0s"), None);
        assert_eq!(parse_k8s_duration_ms("0ms"), None);
        assert_eq!(parse_k8s_duration_ms("500ms"), Some(500));
        assert_eq!(parse_k8s_duration_ms("1m30s"), Some(90_000));
        assert_eq!(parse_k8s_duration_ms("1h2m3s4ms"), Some(3_723_004));
        assert_eq!(parse_k8s_duration_ms("bad"), None);

        let exact =
            intersect_hostnames_ranked(Some("abc.example.com"), &["abc.example.com".to_owned()]);
        let wc = intersect_hostnames_ranked(Some("abc.example.com"), &["*.example.com".to_owned()]);
        assert_eq!(exact[0].0, "abc.example.com");
        assert_eq!(wc[0].0, "abc.example.com");
        assert!(exact[0].1 > wc[0].1);
    }

    #[test]
    fn nozdormu_mesh_policy_emits_accepted_status_and_output() {
        use crate::models::{MeshPeerCrdSpec, MeshPolicySpec, NozdormuMeshPolicy, PolicyTargetRef};

        let cfg = TranslatorConfig {
            controller_name: "gw.test/ctrl".to_owned(),
            global_features: GlobalFeatureGates::on_demand(),
            pod_ip: None,
            auto_tls: None,
            shield_headless_service: None,
            gateway_addresses: Vec::new(),
            auto_provision_service: false,
            service_type: "ClusterIP".to_owned(),
            service_namespace: None,
        };
        let input = ClusterSnapshotInput {
            gateway_classes: vec![GatewayClass {
                metadata: ObjectMeta {
                    name: "cls".to_owned(),
                    generation: Some(1),
                    ..Default::default()
                },
                spec: GatewayClassSpec {
                    controller_name: "gw.test/ctrl".to_owned(),
                },
                status: None,
            }],
            gateways: vec![Gateway {
                metadata: ObjectMeta {
                    name: "gw".to_owned(),
                    namespace: Some("infra".to_owned()),
                    generation: Some(1),
                    ..Default::default()
                },
                spec: GatewaySpec {
                    gateway_class_name: "cls".to_owned(),
                    listeners: vec![KubeListener {
                        name: "http".to_owned(),
                        port: 80,
                        protocol: "HTTP".to_owned(),
                        hostname: Some("cdn.example.com".to_owned()),
                        tls: None,
                        allowed_routes: None,
                    }],
                },
                status: None,
            }],
            mesh_policies: vec![NozdormuMeshPolicy {
                metadata: ObjectMeta {
                    name: "mesh-global".to_owned(),
                    namespace: Some("infra".to_owned()),
                    generation: Some(2),
                    ..Default::default()
                },
                spec: MeshPolicySpec {
                    target_ref: PolicyTargetRef {
                        group: Some("gateway.networking.k8s.io".to_owned()),
                        kind: "Gateway".to_owned(),
                        name: "gw".to_owned(),
                        section_name: None,
                    },
                    enabled: Some(true),
                    mode: Some("enforce".to_owned()),
                    max_relay_hops: Some(2),
                    peers: vec![MeshPeerCrdSpec {
                        node_id: "pop-sjc".to_owned(),
                        probe_addr: "198.51.100.2:9450".to_owned(),
                        relay_addr: "198.51.100.2:9451".to_owned(),
                        region: Some("us-west".to_owned()),
                        can_relay: Some(true),
                    }],
                },
            }],
            ..Default::default()
        };
        let out = GatewayTranslator::translate(&input, &cfg, 1, 1);
        let mesh = out.mesh_policy.expect("mesh policy output");
        assert_eq!(mesh.mode.as_deref(), Some("enforce"));
        assert_eq!(mesh.peers.len(), 1);
        let st = out
            .policy_statuses
            .iter()
            .find(|p| p.resource_path.contains("nozdormumeshpolicies/mesh-global"))
            .expect("mesh policy status patch");
        assert_eq!(
            st.status_json["status"]["ancestors"][0]["conditions"][0]["status"],
            "True"
        );
    }
}
