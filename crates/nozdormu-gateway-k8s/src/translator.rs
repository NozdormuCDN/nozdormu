//! Gateway API v1.2+ resource translator converting K8s objects into immutable
//! [`GatewaySnapshot`] + fast [`EndpointDelta`]s and generating deduplicated Status updates.

use std::collections::{BTreeMap, HashMap, HashSet};
use std::time::Duration;

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as BASE64_STANDARD;
use nozdormu_gateway_ir::{
    AutoTlsSpec, ClientMtlsSpec, CorsPolicy, EndpointDelta, EndpointStatus, GatewayEndpointSpec,
    GatewayFeatureDefaults, GatewayHealthCheckSpec, GatewayId, GatewaySnapshot, GlobalFeatureGates,
    HeaderMatch, HeaderOp, L4RouteKind, L4RouteSpec, L7RouteSpec, ListenerId, ListenerProtocol,
    ListenerSpec, PathMatch, PathRewrite, QueryParamMatch, RouteFeatureFlags, RouteFeaturePolicy,
    RouteFilter, RouteId, RouteMatch, SessionAffinityPolicy, ShieldMode, ShieldRingSpec,
    TimeoutPolicy, TlsMode, UpstreamPoolSpec, UpstreamProtocol, WeightedBackendRef,
};
use nozdormu_k8s_client::Condition;
use nozdormu_proto::{
    CertId, CertSource, EdgeCertificateBundle, IpAclConfig, SecretText, SiteId, TenantId,
    UpstreamPoolId,
};
use serde_json::json;
use time::OffsetDateTime;
use time::format_description::well_known::Rfc3339;

use crate::models::{
    BackendObjectReference, BackendTlsPolicy, ConfigMap, EndpointSlice, Gateway, GatewayClass,
    GrpcRoute, HttpRoute, HttpRouteFilter, KubeHeaderFilter, KubePathModifier, NozdormuCachePolicy,
    NozdormuShieldPolicy, NozdormuTrafficPolicy, NozdormuWafPolicy, ReferenceGrant, Secret,
    Service, TcpRoute, TlsRoute, UdpRoute,
};
use crate::policies::{apply_policy_crds, shield_lb_policy};
use crate::reference_grant::ReferenceGrantIndex;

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
    /// `NozdormuWafPolicy` CRDs.
    pub waf_policies: Vec<NozdormuWafPolicy>,
    /// `NozdormuCachePolicy` CRDs.
    pub cache_policies: Vec<NozdormuCachePolicy>,
    /// `NozdormuShieldPolicy` CRDs.
    pub shield_policies: Vec<NozdormuShieldPolicy>,
    /// `NozdormuTrafficPolicy` CRDs.
    pub traffic_policies: Vec<NozdormuTrafficPolicy>,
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
    /// Optional embedded `lers-core` Auto-TLS configuration (default `None`).
    pub auto_tls: Option<AutoTlsSpec>,
    /// Optional Headless Shield `Service` `(namespace, name, port)`.
    pub shield_headless_service: Option<(String, String, u16)>,
    /// Optional external `LoadBalancer` IP addresses reported in `Gateway.status.addresses`.
    pub gateway_addresses: Vec<String>,
}

/// Deduplicated Kubernetes `/status` patch produced by translation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResourceStatusUpdate {
    /// API resource path without trailing `/status`.
    pub resource_path: String,
    /// `metadata.generation` reflected in conditions.
    pub observed_generation: i64,
    /// JSON merge-patch body (`{ "status": { ... } }`).
    pub status_json: serde_json::Value,
}

/// Complete output of [`GatewayTranslator::translate`].
#[derive(Debug, Clone)]
pub struct TranslationOutput {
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
}

/// Stateless Gateway API v1.2+ translator.
#[derive(Debug, Default)]
pub struct GatewayTranslator;

impl GatewayTranslator {
    /// Translates a full [`ClusterSnapshotInput`] into a validated [`GatewaySnapshot`] plus
    /// desired Gateway and Route status updates.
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
                ResourceStatusUpdate {
                    resource_path: format!(
                        "/apis/gateway.networking.k8s.io/v1/gatewayclasses/{gc_name}"
                    ),
                    observed_generation: gc_gen,
                    status_json: json!({
                        "status": {
                            "conditions": [
                                mk_cond(
                                    "Accepted",
                                    "True",
                                    gc_gen,
                                    &now_rfc3339,
                                    "Accepted",
                                    "GatewayClass accepted by nozdormu-edge"
                                ),
                            ]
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
        let btp_map: HashMap<(&str, &str), &BackendTlsPolicy> = index_backend_tls_policies(input);
        let slices_by_svc = index_endpoint_slices(&input.endpoint_slices);

        let owned_gateways: Vec<&Gateway> = input
            .gateways
            .iter()
            .filter(|g| owned_classes.contains(g.spec.gateway_class_name.as_str()))
            .collect();
        let gw_index: HashMap<(&str, &str), &Gateway> = owned_gateways
            .iter()
            .map(|g| {
                (
                    ns_key(g.metadata.namespace.as_deref(), &g.metadata.name),
                    *g,
                )
            })
            .collect();

        let mut attached_counts: HashMap<(String, String, String), usize> = HashMap::new();
        {
            let mut bump = |route_ns: &str, parent_refs: &[crate::models::ParentReference]| {
                let mut counted = HashSet::new();
                for pref in parent_refs {
                    let gw_ns = pref.namespace.as_deref().unwrap_or(route_ns);
                    let Some(&gw) = gw_index.get(&(gw_ns, pref.name.as_str())) else {
                        continue;
                    };
                    for l in &gw.spec.listeners {
                        if let Some(sec) = pref.section_name.as_deref()
                            && l.name != sec
                        {
                            continue;
                        }
                        let from_policy = l
                            .allowed_routes
                            .as_ref()
                            .and_then(|ar| ar.namespaces.as_ref())
                            .and_then(|ns| ns.from.as_deref())
                            .unwrap_or("Same");
                        let allowed = match from_policy {
                            "All" => true,
                            _ => gw_ns == route_ns,
                        };
                        if allowed {
                            let key = (gw_ns.to_owned(), gw.metadata.name.clone(), l.name.clone());
                            if counted.insert(key.clone()) {
                                *attached_counts.entry(key).or_insert(0) += 1;
                            }
                        }
                    }
                }
            };
            for r in &input.http_routes {
                bump(
                    r.metadata.namespace.as_deref().unwrap_or("default"),
                    &r.spec.parent_refs,
                );
            }
            for r in &input.grpc_routes {
                bump(
                    r.metadata.namespace.as_deref().unwrap_or("default"),
                    &r.spec.parent_refs,
                );
            }
            for r in &input.tcp_routes {
                bump(
                    r.metadata.namespace.as_deref().unwrap_or("default"),
                    &r.spec.parent_refs,
                );
            }
            for r in &input.tls_routes {
                bump(
                    r.metadata.namespace.as_deref().unwrap_or("default"),
                    &r.spec.parent_refs,
                );
            }
            for r in &input.udp_routes {
                bump(
                    r.metadata.namespace.as_deref().unwrap_or("default"),
                    &r.spec.parent_refs,
                );
            }
        }

        let mut listeners = Vec::new();
        let mut certificates = Vec::new();
        let mut seen_cert_ids = HashSet::new();
        let mut gateway_statuses = Vec::new();

        for gw in &owned_gateways {
            let gw_ns = gw.metadata.namespace.as_deref().unwrap_or("default");
            let gw_name = gw.metadata.name.as_str();
            let gw_gen = gw.metadata.generation.unwrap_or(0);
            let mut listener_statuses = Vec::new();

            for l in &gw.spec.listeners {
                let (protocol, tls_mode) = match l.protocol.to_ascii_uppercase().as_str() {
                    "HTTP" => (ListenerProtocol::Http, TlsMode::Terminate),
                    "HTTPS" => (ListenerProtocol::Https, TlsMode::Terminate),
                    "TLS" => {
                        let mode = l.tls.as_ref().and_then(|t| t.mode.as_deref()).map_or(
                            TlsMode::Passthrough,
                            |m| {
                                if m.eq_ignore_ascii_case("Terminate") {
                                    TlsMode::Terminate
                                } else {
                                    TlsMode::Passthrough
                                }
                            },
                        );
                        (ListenerProtocol::Tls, mode)
                    }
                    "TCP" => (ListenerProtocol::Tcp, TlsMode::Terminate),
                    "UDP" => (ListenerProtocol::Udp, TlsMode::Terminate),
                    _ => continue,
                };

                let mut resolved_refs_ok = true;
                let mut resolved_msg = "Resolved all certificate references".to_owned();
                if let Some(tls) = &l.tls
                    && tls_mode == TlsMode::Terminate
                {
                    for sref in &tls.certificate_refs {
                        let ref_ns = sref.namespace.as_deref().unwrap_or(gw_ns);
                        let ref_group = sref.group.as_deref().unwrap_or("");
                        let ref_kind = sref.kind.as_deref().unwrap_or("Secret");
                        if !grants.is_allowed(
                            "gateway.networking.k8s.io",
                            "Gateway",
                            gw_ns,
                            ref_group,
                            ref_kind,
                            ref_ns,
                            &sref.name,
                        ) {
                            resolved_refs_ok = false;
                            resolved_msg =
                                format!("ReferenceGrant missing for Secret {ref_ns}/{}", sref.name);
                            continue;
                        }
                        let Some(secret) = secret_map.get(&(ref_ns, sref.name.as_str())) else {
                            resolved_refs_ok = false;
                            resolved_msg = format!("Secret {ref_ns}/{} not found", sref.name);
                            continue;
                        };
                        let cert_key = format!("{ref_ns}/{}", sref.name);
                        if seen_cert_ids.insert(cert_key.clone())
                            && let Some(bundle) =
                                decode_tls_secret(secret, l.hostname.as_deref(), &cert_key)
                        {
                            certificates.push(bundle);
                        }
                    }
                }

                let hostnames = l.hostname.iter().cloned().collect();
                listeners.push(ListenerSpec {
                    id: ListenerId::new(format!("{gw_ns}/{gw_name}/{}", l.name)),
                    bind_addr: "0.0.0.0".to_owned(),
                    port: l.port,
                    protocol,
                    hostnames,
                    tls_mode,
                    pqc_strict: false,
                    client_mtls: ClientMtlsSpec::default(),
                    proxy_protocol: false,
                    trusted_proxy_cidrs: Vec::new(),
                    feature_defaults: GatewayFeatureDefaults::default(),
                });

                let attached = attached_counts
                    .get(&(gw_ns.to_owned(), gw_name.to_owned(), l.name.clone()))
                    .copied()
                    .unwrap_or(0);
                listener_statuses.push(json!({
                    "name": l.name,
                    "supportedKinds": supported_kinds_for(protocol),
                    "attachedRoutes": attached,
                    "conditions": [
                        mk_cond("Accepted", "True", gw_gen, &now_rfc3339, "Accepted", "Listener accepted"),
                        mk_cond("Programmed", "True", gw_gen, &now_rfc3339, "Programmed", "Listener programmed"),
                        mk_cond(
                            "ResolvedRefs",
                            if resolved_refs_ok { "True" } else { "False" },
                            gw_gen,
                            &now_rfc3339,
                            if resolved_refs_ok { "ResolvedRefs" } else { "RefNotPermitted" },
                            &resolved_msg
                        ),
                    ]
                }));
            }

            let mut gw_status_body = json!({
                "conditions": [
                    mk_cond("Accepted", "True", gw_gen, &now_rfc3339, "Accepted", "Gateway accepted"),
                    mk_cond("Programmed", "True", gw_gen, &now_rfc3339, "Programmed", "Gateway programmed"),
                ],
                "listeners": listener_statuses,
            });
            if !cfg.gateway_addresses.is_empty() {
                let addrs: Vec<serde_json::Value> = cfg
                    .gateway_addresses
                    .iter()
                    .map(|v| json!({ "type": "IPAddress", "value": v }))
                    .collect();
                gw_status_body["addresses"] = serde_json::Value::Array(addrs);
            }
            gateway_statuses.push(ResourceStatusUpdate {
                resource_path: format!(
                    "/apis/gateway.networking.k8s.io/v1/namespaces/{gw_ns}/gateways/{gw_name}"
                ),
                observed_generation: gw_gen,
                status_json: json!({ "status": gw_status_body }),
            });
        }

        let mut needed_pools: BTreeMap<UpstreamPoolId, (String, String, Option<u16>)> =
            BTreeMap::new();
        let mut http_routes = Vec::new();
        let mut l4_routes = Vec::new();
        let mut route_statuses = Vec::new();

        // HTTPRoutes
        for hr in &input.http_routes {
            let r_ns = hr.metadata.namespace.as_deref().unwrap_or("default");
            let r_name = hr.metadata.name.as_str();
            let r_gen = hr.metadata.generation.unwrap_or(0);
            let ts = hr.metadata.creation_timestamp_unix();
            let Some((gw_ns, gw_name, gw)) =
                find_allowed_parent(r_ns, &hr.spec.parent_refs, &gw_index)
            else {
                continue;
            };
            let mut refs_ok = true;
            let mut refs_msg = "All backend references resolved".to_owned();
            let mut parents_json = Vec::new();

            for (rule_idx, rule) in hr.spec.rules.iter().enumerate() {
                let mut matches = Vec::new();
                if rule.matches.is_empty() {
                    matches.push(RouteMatch {
                        hostnames: hr.spec.hostnames.clone(),
                        path: Some(PathMatch::PathPrefix("/".to_owned())),
                        ..Default::default()
                    });
                } else {
                    for m in &rule.matches {
                        let path = m.path.as_ref().map(|p| {
                            let val = p.value.clone().unwrap_or_else(|| "/".to_owned());
                            match p.match_type.as_deref().unwrap_or("PathPrefix") {
                                "Exact" => PathMatch::Exact(val),
                                "RegularExpression" => PathMatch::RegularExpression(val),
                                _ => PathMatch::PathPrefix(val),
                            }
                        });
                        let headers =
                            m.headers
                                .iter()
                                .map(|h| HeaderMatch {
                                    name: h.name.to_ascii_lowercase(),
                                    value: h.value.clone(),
                                    is_regex: h.match_type.as_deref().is_some_and(|t| {
                                        t.eq_ignore_ascii_case("RegularExpression")
                                    }),
                                })
                                .collect();
                        let query_params =
                            m.query_params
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
                            hostnames: hr.spec.hostnames.clone(),
                            path,
                            method: m.method.clone(),
                            headers,
                            query_params,
                        });
                    }
                }

                let filters =
                    translate_http_filters(&rule.filters, r_ns, &grants, &mut needed_pools);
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
                                &bref.filters,
                                r_ns,
                                &grants,
                                &mut needed_pools,
                            );
                            backends.push(WeightedBackendRef {
                                pool_id,
                                weight: bref.weight.unwrap_or(1),
                                filters: b_filters,
                            });
                        }
                        Err(msg) => {
                            refs_ok = false;
                            refs_msg = msg;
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

                let rid = format!("http:{r_ns}/{r_name}:{rule_idx}");
                let listener_id = gw
                    .spec
                    .listeners
                    .first()
                    .map(|l| GatewayId::new(format!("{gw_ns}/{gw_name}/{}", l.name)));
                http_routes.push(L7RouteSpec {
                    id: RouteId::new(rid.clone()),
                    site_id: SiteId::new(rid),
                    gateway_id: listener_id,
                    namespace: r_ns.to_owned(),
                    name: r_name.to_owned(),
                    creation_timestamp_unix: ts,
                    is_grpc: false,
                    matches,
                    filters,
                    backends,
                    timeouts,
                    retry: None,
                    policy: RouteFeaturePolicy::default(),
                    flags: RouteFeatureFlags::empty(),
                });
            }

            parents_json.push(json!({
                "parentRef": {
                    "group": "gateway.networking.k8s.io",
                    "kind": "Gateway",
                    "namespace": gw_ns,
                    "name": gw_name,
                },
                "controllerName": cfg.controller_name,
                "conditions": [
                    mk_cond("Accepted", "True", r_gen, &now_rfc3339, "Accepted", "Route accepted"),
                    mk_cond(
                        "ResolvedRefs",
                        if refs_ok { "True" } else { "False" },
                        r_gen,
                        &now_rfc3339,
                        if refs_ok { "ResolvedRefs" } else { "RefNotPermitted" },
                        &refs_msg
                    ),
                ]
            }));
            route_statuses.push(ResourceStatusUpdate {
                resource_path: format!(
                    "/apis/gateway.networking.k8s.io/v1/namespaces/{r_ns}/httproutes/{r_name}"
                ),
                observed_generation: r_gen,
                status_json: json!({ "status": { "parents": parents_json } }),
            });
        }

        // GRPCRoutes
        for gr in &input.grpc_routes {
            let r_ns = gr.metadata.namespace.as_deref().unwrap_or("default");
            let r_name = gr.metadata.name.as_str();
            let r_gen = gr.metadata.generation.unwrap_or(0);
            let ts = gr.metadata.creation_timestamp_unix();
            let Some((gw_ns, gw_name, _)) =
                find_allowed_parent(r_ns, &gr.spec.parent_refs, &gw_index)
            else {
                continue;
            };
            let mut refs_ok = true;
            let mut refs_msg = "All backend references resolved".to_owned();

            for (rule_idx, rule) in gr.spec.rules.iter().enumerate() {
                let mut matches = Vec::new();
                if rule.matches.is_empty() {
                    matches.push(RouteMatch {
                        hostnames: gr.spec.hostnames.clone(),
                        path: Some(PathMatch::PathPrefix("/".to_owned())),
                        ..Default::default()
                    });
                } else {
                    for m in &rule.matches {
                        let path = m.method.as_ref().map(|mm| {
                            let is_rx = mm
                                .match_type
                                .as_deref()
                                .is_some_and(|t| t.eq_ignore_ascii_case("RegularExpression"));
                            match (mm.service.as_deref(), mm.method.as_deref(), is_rx) {
                                (Some(svc), Some(meth), false) => {
                                    PathMatch::Exact(format!("/{svc}/{meth}"))
                                }
                                (Some(svc), Some(meth), true) => {
                                    PathMatch::RegularExpression(format!("^/{svc}/{meth}$"))
                                }
                                (Some(svc), None, _) => {
                                    PathMatch::RegularExpression(format!("^/{svc}/"))
                                }
                                (None, Some(meth), _) => {
                                    PathMatch::RegularExpression(format!("/{meth}$"))
                                }
                                (None, None, _) => PathMatch::PathPrefix("/".to_owned()),
                            }
                        });
                        let headers =
                            m.headers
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
                            hostnames: gr.spec.hostnames.clone(),
                            path,
                            method: None,
                            headers,
                            query_params: Vec::new(),
                        });
                    }
                }
                let filters =
                    translate_http_filters(&rule.filters, r_ns, &grants, &mut needed_pools);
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
                        Ok(pool_id) => backends.push(WeightedBackendRef {
                            pool_id,
                            weight: bref.weight.unwrap_or(1),
                            filters: Vec::new(),
                        }),
                        Err(msg) => {
                            refs_ok = false;
                            refs_msg = msg;
                        }
                    }
                }
                let rid = format!("grpc:{r_ns}/{r_name}:{rule_idx}");
                http_routes.push(L7RouteSpec {
                    id: RouteId::new(rid.clone()),
                    site_id: SiteId::new(rid),
                    gateway_id: None,
                    namespace: r_ns.to_owned(),
                    name: r_name.to_owned(),
                    creation_timestamp_unix: ts,
                    is_grpc: true,
                    matches,
                    filters,
                    backends,
                    timeouts: None,
                    retry: None,
                    policy: RouteFeaturePolicy::default(),
                    flags: RouteFeatureFlags::empty(),
                });
            }

            route_statuses.push(ResourceStatusUpdate {
                resource_path: format!(
                    "/apis/gateway.networking.k8s.io/v1/namespaces/{r_ns}/grpcroutes/{r_name}"
                ),
                observed_generation: r_gen,
                status_json: json!({
                    "status": {
                        "parents": [{
                            "parentRef": {
                                "group": "gateway.networking.k8s.io",
                                "kind": "Gateway",
                                "namespace": gw_ns,
                                "name": gw_name,
                            },
                            "controllerName": cfg.controller_name,
                            "conditions": [
                                mk_cond("Accepted", "True", r_gen, &now_rfc3339, "Accepted", "GRPCRoute accepted"),
                                mk_cond(
                                    "ResolvedRefs",
                                    if refs_ok { "True" } else { "False" },
                                    r_gen,
                                    &now_rfc3339,
                                    if refs_ok { "ResolvedRefs" } else { "RefNotPermitted" },
                                    &refs_msg
                                ),
                            ]
                        }]
                    }
                }),
            });
        }

        // L4 Routes (TCPRoute, TLSRoute, UDPRoute)
        translate_l4_routes(
            input,
            &gw_index,
            &grants,
            &svc_map,
            &mut needed_pools,
            &mut l4_routes,
        );

        // Peer-Ring Origin Shield (optional headless Service).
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

        // Apply 4 Policy Attachment CRDs (Gateway tier -> Route tier precedence).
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

        // Build UpstreamPoolSpecs from referenced Services + EndpointSlices + BackendTLSPolicy.
        let mut upstreams = Vec::with_capacity(needed_pools.len());
        for (pool_id, (svc_ns, svc_name, port_opt)) in needed_pools {
            let svc = svc_map.get(&(svc_ns.as_str(), svc_name.as_str())).copied();
            let slices = slices_by_svc
                .get(&(svc_ns.as_str(), svc_name.as_str()))
                .map_or(&[][..], Vec::as_slice);
            let endpoints = collect_endpoints_for_service(slices, svc, port_opt);
            let protocol = derive_upstream_protocol(svc, port_opt);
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
            auto_tls: cfg.auto_tls.clone(),
            purge_watermarks: Vec::new(),
        };
        snapshot.recompute_all_route_flags();

        TranslationOutput {
            snapshot,
            gateway_class_statuses,
            gateway_statuses,
            route_statuses,
            policy_statuses: applied_policies.policy_statuses,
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

fn translate_l4_routes(
    input: &ClusterSnapshotInput,
    gw_index: &HashMap<(&str, &str), &Gateway>,
    grants: &ReferenceGrantIndex,
    svc_map: &HashMap<(&str, &str), &Service>,
    needed_pools: &mut BTreeMap<UpstreamPoolId, (String, String, Option<u16>)>,
    out: &mut Vec<L4RouteSpec>,
) {
    for tr in &input.tcp_routes {
        let r_ns = tr.metadata.namespace.as_deref().unwrap_or("default");
        let Some((_, _, gw)) = find_allowed_parent(r_ns, &tr.spec.parent_refs, gw_index) else {
            continue;
        };
        let port = target_listener_port(gw, &tr.spec.parent_refs, ListenerProtocol::Tcp);
        let mut backends = Vec::new();
        for rule in &tr.spec.rules {
            for bref in &rule.backend_refs {
                if let Ok(pid) =
                    resolve_backend_ref("TCPRoute", r_ns, bref, grants, svc_map, needed_pools)
                {
                    backends.push(WeightedBackendRef {
                        pool_id: pid,
                        weight: bref.weight.unwrap_or(1),
                        filters: Vec::new(),
                    });
                }
            }
        }
        out.push(L4RouteSpec {
            id: RouteId::new(format!("tcp:{r_ns}/{}", tr.metadata.name)),
            listener_port: port,
            kind: L4RouteKind::Tcp,
            backends,
            acl: IpAclConfig::default(),
            max_connections_per_ip: 0,
            idle_timeout_secs: 0,
        });
    }
    for tr in &input.tls_routes {
        let r_ns = tr.metadata.namespace.as_deref().unwrap_or("default");
        let Some((_, _, gw)) = find_allowed_parent(r_ns, &tr.spec.parent_refs, gw_index) else {
            continue;
        };
        let port = target_listener_port(gw, &tr.spec.parent_refs, ListenerProtocol::Tls);
        let mut backends = Vec::new();
        for rule in &tr.spec.rules {
            for bref in &rule.backend_refs {
                if let Ok(pid) =
                    resolve_backend_ref("TLSRoute", r_ns, bref, grants, svc_map, needed_pools)
                {
                    backends.push(WeightedBackendRef {
                        pool_id: pid,
                        weight: bref.weight.unwrap_or(1),
                        filters: Vec::new(),
                    });
                }
            }
        }
        out.push(L4RouteSpec {
            id: RouteId::new(format!("tls:{r_ns}/{}", tr.metadata.name)),
            listener_port: port,
            kind: L4RouteKind::TlsPassthrough {
                sni_hostnames: tr.spec.hostnames.clone(),
            },
            backends,
            acl: IpAclConfig::default(),
            max_connections_per_ip: 0,
            idle_timeout_secs: 0,
        });
    }
    for ur in &input.udp_routes {
        let r_ns = ur.metadata.namespace.as_deref().unwrap_or("default");
        let Some((_, _, gw)) = find_allowed_parent(r_ns, &ur.spec.parent_refs, gw_index) else {
            continue;
        };
        let port = target_listener_port(gw, &ur.spec.parent_refs, ListenerProtocol::Udp);
        let mut backends = Vec::new();
        for rule in &ur.spec.rules {
            for bref in &rule.backend_refs {
                if let Ok(pid) =
                    resolve_backend_ref("UDPRoute", r_ns, bref, grants, svc_map, needed_pools)
                {
                    backends.push(WeightedBackendRef {
                        pool_id: pid,
                        weight: bref.weight.unwrap_or(1),
                        filters: Vec::new(),
                    });
                }
            }
        }
        out.push(L4RouteSpec {
            id: RouteId::new(format!("udp:{r_ns}/{}", ur.metadata.name)),
            listener_port: port,
            kind: L4RouteKind::Udp,
            backends,
            acl: IpAclConfig::default(),
            max_connections_per_ip: 0,
            idle_timeout_secs: 0,
        });
    }
}

fn target_listener_port(
    gw: &Gateway,
    parent_refs: &[crate::models::ParentReference],
    proto: ListenerProtocol,
) -> u16 {
    if let Some(sec) = parent_refs.iter().find_map(|p| p.section_name.as_deref())
        && let Some(l) = gw.spec.listeners.iter().find(|l| l.name == sec)
    {
        return l.port;
    }
    let want = match proto {
        ListenerProtocol::Tcp => "TCP",
        ListenerProtocol::Tls => "TLS",
        ListenerProtocol::Udp => "UDP",
        _ => "HTTP",
    };
    gw.spec
        .listeners
        .iter()
        .find(|l| {
            l.protocol.eq_ignore_ascii_case(want)
                || (proto == ListenerProtocol::Tls && l.protocol.eq_ignore_ascii_case("HTTPS"))
        })
        .map_or(0, |l| l.port)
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

fn find_allowed_parent<'a>(
    route_ns: &'a str,
    parent_refs: &'a [crate::models::ParentReference],
    gw_index: &HashMap<(&'a str, &'a str), &'a Gateway>,
) -> Option<(&'a str, &'a str, &'a Gateway)> {
    for pref in parent_refs {
        let gw_ns = pref.namespace.as_deref().unwrap_or(route_ns);
        let Some(&gw) = gw_index.get(&(gw_ns, pref.name.as_str())) else {
            continue;
        };
        let listener_opt = match pref.section_name.as_deref() {
            Some(sec) => gw.spec.listeners.iter().find(|l| l.name == sec),
            None => gw.spec.listeners.first(),
        };
        let Some(listener) = listener_opt else {
            continue;
        };
        let from_policy = listener
            .allowed_routes
            .as_ref()
            .and_then(|ar| ar.namespaces.as_ref())
            .and_then(|ns| ns.from.as_deref())
            .unwrap_or("Same");
        let allowed = match from_policy {
            "All" => true,
            _ => gw_ns == route_ns,
        };
        if allowed {
            return Some((gw_ns, gw.metadata.name.as_str(), gw));
        }
    }
    None
}

fn resolve_backend_ref(
    from_kind: &str,
    from_ns: &str,
    bref: &BackendObjectReference,
    grants: &ReferenceGrantIndex,
    svc_map: &HashMap<(&str, &str), &Service>,
    needed_pools: &mut BTreeMap<UpstreamPoolId, (String, String, Option<u16>)>,
) -> Result<UpstreamPoolId, String> {
    let to_ns = bref.namespace.as_deref().unwrap_or(from_ns);
    let to_group = bref.group.as_deref().unwrap_or("");
    let to_kind = bref.kind.as_deref().unwrap_or("Service");
    if !grants.is_allowed(
        "gateway.networking.k8s.io",
        from_kind,
        from_ns,
        to_group,
        to_kind,
        to_ns,
        &bref.name,
    ) {
        return Err(format!(
            "ReferenceGrant missing for backend Service {to_ns}/{}",
            bref.name
        ));
    }
    if !svc_map.contains_key(&(to_ns, bref.name.as_str())) {
        return Err(format!("Service {to_ns}/{} not found", bref.name));
    }
    let pool_id = service_pool_id(to_ns, &bref.name, bref.port);
    needed_pools.insert(
        pool_id.clone(),
        (to_ns.to_owned(), bref.name.clone(), bref.port),
    );
    Ok(pool_id)
}

fn translate_http_filters(
    filters: &[HttpRouteFilter],
    from_ns: &str,
    grants: &ReferenceGrantIndex,
    needed_pools: &mut BTreeMap<UpstreamPoolId, (String, String, Option<u16>)>,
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
                    let to_ns = mr.backend_ref.namespace.as_deref().unwrap_or(from_ns);
                    if grants.is_allowed(
                        "gateway.networking.k8s.io",
                        "HTTPRoute",
                        from_ns,
                        mr.backend_ref.group.as_deref().unwrap_or(""),
                        mr.backend_ref.kind.as_deref().unwrap_or("Service"),
                        to_ns,
                        &mr.backend_ref.name,
                    ) {
                        let pid = service_pool_id(to_ns, &mr.backend_ref.name, mr.backend_ref.port);
                        needed_pools.insert(
                            pid.clone(),
                            (
                                to_ns.to_owned(),
                                mr.backend_ref.name.clone(),
                                mr.backend_ref.port,
                            ),
                        );
                        let frac = mr.percent.unwrap_or(100).min(100) * 10;
                        out.push(RouteFilter::RequestMirror {
                            backend_pool: pid,
                            fraction_per_mille: frac,
                        });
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
            .and_then(serde_json::Value::as_u64)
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
        "http" => UpstreamProtocol::Http1,
        _ => UpstreamProtocol::Auto,
    }
}

fn decode_tls_secret(
    secret: &Secret,
    hostname: Option<&str>,
    cert_id: &str,
) -> Option<EdgeCertificateBundle> {
    let crt_b64 = secret.data.get("tls.crt")?;
    let key_b64 = secret.data.get("tls.key")?;
    let chain_pem = String::from_utf8(BASE64_STANDARD.decode(crt_b64.trim()).ok()?).ok()?;
    let key_pem = String::from_utf8(BASE64_STANDARD.decode(key_b64.trim()).ok()?).ok()?;
    let subjects = match hostname {
        Some(h) if !h.trim().is_empty() => vec![h.trim().to_owned()],
        _ => vec!["*".to_owned()],
    };
    Some(EdgeCertificateBundle {
        id: CertId::new(cert_id.to_owned()),
        tenant_id: TenantId::new(
            secret
                .metadata
                .namespace
                .clone()
                .unwrap_or_else(|| "default".to_owned()),
        ),
        subjects,
        chain_pem,
        key_pem: SecretText::new(key_pem),
        not_after_unix: i64::MAX,
        source: CertSource::Custom,
    })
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

fn supported_kinds_for(proto: ListenerProtocol) -> serde_json::Value {
    match proto {
        ListenerProtocol::Http | ListenerProtocol::Https => json!([
            { "group": "gateway.networking.k8s.io", "kind": "HTTPRoute" },
            { "group": "gateway.networking.k8s.io", "kind": "GRPCRoute" }
        ]),
        ListenerProtocol::Tls => json!([
            { "group": "gateway.networking.k8s.io", "kind": "TLSRoute" }
        ]),
        ListenerProtocol::Tcp => json!([
            { "group": "gateway.networking.k8s.io", "kind": "TCPRoute" }
        ]),
        ListenerProtocol::Udp | ListenerProtocol::H3 => json!([
            { "group": "gateway.networking.k8s.io", "kind": "UDPRoute" }
        ]),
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

/// Parses simple Gateway API duration strings (`"250ms"`, `"5s"`, `"2m"`).
#[must_use]
pub fn parse_k8s_duration_ms(raw: &str) -> Option<u64> {
    let s = raw.trim();
    if let Some(ms) = s.strip_suffix("ms") {
        return ms.trim().parse::<u64>().ok();
    }
    if let Some(sec) = s.strip_suffix('s') {
        return sec
            .trim()
            .parse::<u64>()
            .ok()
            .map(|n| n.saturating_mul(1000));
    }
    if let Some(min) = s.strip_suffix('m') {
        return min
            .trim()
            .parse::<u64>()
            .ok()
            .map(|n| n.saturating_mul(60_000));
    }
    s.parse::<f64>()
        .ok()
        .map(|f| Duration::from_secs_f64(f.max(0.0)))
        .and_then(|d| u64::try_from(d.as_millis()).ok())
}
