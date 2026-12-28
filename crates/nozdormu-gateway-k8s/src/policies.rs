//! 3-tier Policy Attachment CRD compiler (`Global -> Gateway targetRef -> Route targetRef`)
//! for `NozdormuWafPolicy`, `NozdormuCachePolicy`, `NozdormuShieldPolicy`, and
//! `NozdormuTrafficPolicy`, emitting deduplicated `PolicyAncestorStatus` patches.

use std::collections::{BTreeMap, HashMap, HashSet};

use aws_lc_rs::digest::{Context, SHA256};
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as BASE64_STANDARD;
use nozdormu_gateway_ir::{
    ClientMtlsSpec, ClientMtlsVerifyMode, FeatureOverride, GatewayLbPolicy, L7RouteSpec,
    ListenerSpec, RetryPolicy, ShieldMode, ShieldRingSpec,
};
use nozdormu_proto::{
    RateLimitConfig, RateLimitKey, UpstreamPoolId, WafMode, WafProfileConfig, WafProfileId,
};
use serde_json::json;

use crate::models::{
    ConfigMap, MeshPolicySpec, NozdormuCachePolicy, NozdormuMeshPolicy, NozdormuShieldPolicy,
    NozdormuTrafficPolicy, NozdormuWafPolicy, PolicyTargetRef, Secret,
};
use crate::translator::{ClusterSnapshotInput, ResourceStatusUpdate, service_pool_id};

const BUILTIN_FAST_SEMANTIC_RULES: &str = "SecRuleEngine On\n\
SecRequestBodyAccess On\n\
SecResponseBodyAccess Off\n\
SecRule ARGS|REQUEST_URI \"@rx (?i)(union\\s+select|select\\s+.+\\s+from|or\\s+1\\s*=\\s*1|<script)\" \"id:900100,phase:1,deny,status:403,msg:'Nozdormu fast semantic SQLi/XSS'\"\n\
SecRule REQUEST_BODY \"@rx (?i)(union\\s+select|select\\s+.+\\s+from|<script)\" \"id:900101,phase:2,deny,status:403,msg:'Nozdormu fast semantic body SQLi/XSS'\"\n";

const BUILTIN_SEMANTIC_V3_RULES: &str = "SecRuleEngine On\n\
SecRequestBodyAccess On\n\
SecResponseBodyAccess On\n\
SecRule ARGS|REQUEST_URI \"@rx (?i)(union\\s+select|select\\s+.+\\s+from|or\\s+1\\s*=\\s*1|<script|\\.\\./\\.\\./)\" \"id:900200,phase:1,deny,status:403,msg:'Nozdormu semantic v3 SQLi/XSS/LFI'\"\n\
SecRule REQUEST_BODY \"@rx (?i)(union\\s+select|select\\s+.+\\s+from|<script|\\.\\./\\.\\./)\" \"id:900201,phase:2,deny,status:403,msg:'Nozdormu semantic v3 body'\"\n";

/// Extra outputs produced while applying the `gateway.nozdormu.io/v1alpha1` Policy CRDs.
#[derive(Debug, Default)]
pub(crate) struct AppliedPoliciesOutput {
    pub waf_profiles: Vec<WafProfileConfig>,
    pub shield_ring: Option<ShieldRingSpec>,
    pub ketama_pools: HashSet<UpstreamPoolId>,
    pub mesh_policy: Option<MeshPolicySpec>,
    pub policy_statuses: Vec<ResourceStatusUpdate>,
}

/// Applies all four Policy Attachment CRDs (`Gateway` tier first, then `HTTPRoute`/`GRPCRoute`
/// tier overriding) onto `listeners` and `routes`.
#[allow(clippy::too_many_arguments, clippy::too_many_lines)]
pub(crate) fn apply_policy_crds(
    input: &ClusterSnapshotInput,
    controller_name: &str,
    now_rfc3339: &str,
    pod_ip: Option<&str>,
    cm_map: &HashMap<(&str, &str), &ConfigMap>,
    secret_map: &HashMap<(&str, &str), &Secret>,
    listeners: &mut [ListenerSpec],
    routes: &mut [L7RouteSpec],
    needed_pools: &mut BTreeMap<UpstreamPoolId, (String, String, Option<u16>)>,
    mut shield_ring: Option<ShieldRingSpec>,
) -> AppliedPoliciesOutput {
    let mut out = AppliedPoliciesOutput::default();
    let mut waf_profile_map: BTreeMap<String, WafProfileConfig> = BTreeMap::new();

    // 1. NozdormuWafPolicy (Gateway tier, then Route tier).
    for policy in sorted_waf_policies(&input.waf_policies) {
        let p_ns = policy.metadata.namespace.as_deref().unwrap_or("default");
        let p_name = policy.metadata.name.as_str();
        let p_gen = policy.metadata.generation.unwrap_or(0);
        let tref = &policy.spec.target_ref;
        let mode = parse_waf_mode(policy.spec.mode.as_deref());
        let profile_opt = if mode == WafMode::Off {
            None
        } else {
            let pid = format!("crd:{p_ns}/{p_name}");
            let rules_text = resolve_waf_rules(policy, p_ns, cm_map);
            let inbound_only = policy.spec.inbound_only.unwrap_or_else(|| {
                policy
                    .spec
                    .profile_ref
                    .as_deref()
                    .is_some_and(|r| r == "zephrys-fast-semantic")
            });
            let profile = compile_waf_profile(
                &pid,
                rules_text,
                inbound_only,
                policy.spec.request_body_inspect_limit,
            );
            let id = profile.id.clone();
            waf_profile_map.insert(pid, profile);
            Some(id)
        };

        let mut matched = false;
        if tref.kind == "Gateway" {
            for l in listeners.iter_mut() {
                if listener_matches_target(l, p_ns, tref) {
                    l.feature_defaults.waf = if mode == WafMode::Off {
                        FeatureOverride::Disabled
                    } else {
                        FeatureOverride::Enabled
                    };
                    matched = true;
                }
            }
            for r in routes.iter_mut() {
                if route_attached_to_gateway(r, p_ns, tref) {
                    apply_waf_to_route(r, mode, profile_opt.as_ref(), &policy.spec);
                    matched = true;
                }
            }
        } else if tref.kind == "HTTPRoute" || tref.kind == "GRPCRoute" {
            for r in routes.iter_mut() {
                if route_matches_target(r, p_ns, tref) {
                    apply_waf_to_route(r, mode, profile_opt.as_ref(), &policy.spec);
                    matched = true;
                }
            }
        }

        out.policy_statuses.push(policy_status_patch(
            "nozdormuwafpolicies",
            p_ns,
            p_name,
            p_gen,
            controller_name,
            now_rfc3339,
            tref,
            matched,
            if matched {
                "WAF policy applied"
            } else {
                "Target not found"
            },
        ));
    }

    // 2. NozdormuCachePolicy (Gateway tier, then Route tier).
    for policy in sorted_cache_policies(&input.cache_policies) {
        let p_ns = policy.metadata.namespace.as_deref().unwrap_or("default");
        let p_name = policy.metadata.name.as_str();
        let p_gen = policy.metadata.generation.unwrap_or(0);
        let tref = &policy.spec.target_ref;

        let mut matched = false;
        if tref.kind == "Gateway" {
            for l in listeners.iter_mut() {
                if listener_matches_target(l, p_ns, tref) {
                    if let Some(l1) = policy.spec.l1_enabled {
                        l.feature_defaults.cache_l1 = bool_to_override(l1);
                    }
                    if let Some(l2) = policy.spec.l2_nvme_enabled {
                        l.feature_defaults.cache_l2_nvme = bool_to_override(l2);
                    }
                    matched = true;
                }
            }
            for r in routes.iter_mut() {
                if route_attached_to_gateway(r, p_ns, tref) {
                    apply_cache_to_route(r, &policy.spec);
                    matched = true;
                }
            }
        } else if tref.kind == "HTTPRoute" || tref.kind == "GRPCRoute" {
            for r in routes.iter_mut() {
                if route_matches_target(r, p_ns, tref) {
                    apply_cache_to_route(r, &policy.spec);
                    matched = true;
                }
            }
        }

        out.policy_statuses.push(policy_status_patch(
            "nozdormucachepolicies",
            p_ns,
            p_name,
            p_gen,
            controller_name,
            now_rfc3339,
            tref,
            matched,
            if matched {
                "Cache policy applied"
            } else {
                "Target not found"
            },
        ));
    }

    // 3. NozdormuShieldPolicy (Gateway tier, then Route tier).
    for policy in sorted_shield_policies(&input.shield_policies) {
        let p_ns = policy.metadata.namespace.as_deref().unwrap_or("default");
        let p_name = policy.metadata.name.as_str();
        let p_gen = policy.metadata.generation.unwrap_or(0);
        let tref = &policy.spec.target_ref;
        let enabled = policy.spec.enabled.unwrap_or(true);
        let shield_mode = match policy.spec.mode.as_deref() {
            Some(m) if m.eq_ignore_ascii_case("dedicated") => ShieldMode::Dedicated,
            _ => ShieldMode::PeerRing,
        };
        let pool_id_opt = if enabled {
            policy.spec.headless_service.as_deref().map(|svc_name| {
                let svc_ns = policy.spec.namespace.as_deref().unwrap_or(p_ns);
                let pid = service_pool_id(svc_ns, svc_name, policy.spec.port);
                needed_pools.insert(
                    pid.clone(),
                    (svc_ns.to_owned(), svc_name.to_owned(), policy.spec.port),
                );
                out.ketama_pools.insert(pid.clone());
                shield_ring = Some(ShieldRingSpec {
                    mode: shield_mode,
                    pool_id: pid.clone(),
                    max_hops: u32::from(policy.spec.max_hops.unwrap_or(4)),
                    self_endpoints: pod_ip.iter().map(|s| (*s).to_owned()).collect(),
                });
                pid
            })
        } else {
            None
        };

        let mut matched = false;
        if tref.kind == "Gateway" {
            for l in listeners.iter_mut() {
                if listener_matches_target(l, p_ns, tref) {
                    l.feature_defaults.origin_shield = bool_to_override(enabled);
                    matched = true;
                }
            }
            for r in routes.iter_mut() {
                if route_attached_to_gateway(r, p_ns, tref) {
                    apply_shield_to_route(r, enabled, pool_id_opt.as_ref());
                    matched = true;
                }
            }
        } else if tref.kind == "HTTPRoute" || tref.kind == "GRPCRoute" {
            for r in routes.iter_mut() {
                if route_matches_target(r, p_ns, tref) {
                    apply_shield_to_route(r, enabled, pool_id_opt.as_ref());
                    matched = true;
                }
            }
        }

        out.policy_statuses.push(policy_status_patch(
            "nozdormushieldpolicies",
            p_ns,
            p_name,
            p_gen,
            controller_name,
            now_rfc3339,
            tref,
            matched,
            if matched {
                "Shield policy applied"
            } else {
                "Target not found"
            },
        ));
    }

    // 4. NozdormuTrafficPolicy (Gateway tier, then Route tier).
    for policy in sorted_traffic_policies(&input.traffic_policies) {
        let p_ns = policy.metadata.namespace.as_deref().unwrap_or("default");
        let p_name = policy.metadata.name.as_str();
        let p_gen = policy.metadata.generation.unwrap_or(0);
        let tref = &policy.spec.target_ref;

        let mut matched = false;
        if tref.kind == "Gateway" {
            let mtls_opt = policy
                .spec
                .client_mtls
                .as_ref()
                .map(|m| resolve_client_mtls(m, p_ns, cm_map, secret_map));
            for l in listeners.iter_mut() {
                if listener_matches_target(l, p_ns, tref) {
                    if let Some(pqc) = policy.spec.pqc_strict {
                        l.pqc_strict = pqc;
                    }
                    if let Some(ref mtls) = mtls_opt {
                        l.client_mtls = mtls.clone();
                    }
                    matched = true;
                }
            }
            for r in routes.iter_mut() {
                if route_attached_to_gateway(r, p_ns, tref) {
                    apply_traffic_to_route(r, &policy.spec);
                    matched = true;
                }
            }
        } else if tref.kind == "HTTPRoute" || tref.kind == "GRPCRoute" {
            for r in routes.iter_mut() {
                if route_matches_target(r, p_ns, tref) {
                    apply_traffic_to_route(r, &policy.spec);
                    matched = true;
                }
            }
        }

        out.policy_statuses.push(policy_status_patch(
            "nozdormutrafficpolicies",
            p_ns,
            p_name,
            p_gen,
            controller_name,
            now_rfc3339,
            tref,
            matched,
            if matched {
                "Traffic policy applied"
            } else {
                "Target not found"
            },
        ));
    }

    // 5. NozdormuMeshPolicy (Gateway / Route targetRef validation and status patch).
    for policy in sorted_mesh_policies(&input.mesh_policies) {
        let p_ns = policy.metadata.namespace.as_deref().unwrap_or("default");
        let p_name = policy.metadata.name.as_str();
        let p_gen = policy.metadata.generation.unwrap_or(0);
        let tref = &policy.spec.target_ref;
        let matched = if tref.kind == "Gateway" {
            listeners
                .iter()
                .any(|l| listener_matches_target(l, p_ns, tref))
                || routes
                    .iter()
                    .any(|r| route_attached_to_gateway(r, p_ns, tref))
        } else if tref.kind == "HTTPRoute" || tref.kind == "GRPCRoute" {
            routes.iter().any(|r| route_matches_target(r, p_ns, tref))
        } else {
            false
        };
        if matched {
            out.mesh_policy = Some(policy.spec.clone());
        }
        out.policy_statuses.push(policy_status_patch(
            "nozdormumeshpolicies",
            p_ns,
            p_name,
            p_gen,
            controller_name,
            now_rfc3339,
            tref,
            matched,
            if matched {
                "Mesh policy applied"
            } else {
                "Target not found"
            },
        ));
    }

    out.waf_profiles = waf_profile_map.into_values().collect();
    out.shield_ring = shield_ring;
    out
}

/// Ensures Ketama consistent hashing is selected for any pool backing a `NozdormuShieldPolicy`.
pub(crate) fn shield_lb_policy(
    ketama_pools: &HashSet<UpstreamPoolId>,
    pool_id: &UpstreamPoolId,
) -> GatewayLbPolicy {
    if ketama_pools.contains(pool_id) {
        GatewayLbPolicy::KetamaHash
    } else {
        GatewayLbPolicy::P2cEwma
    }
}

const fn bool_to_override(enabled: bool) -> FeatureOverride {
    if enabled {
        FeatureOverride::Enabled
    } else {
        FeatureOverride::Disabled
    }
}

fn target_tier(tref: &PolicyTargetRef) -> u8 {
    u8::from(tref.kind != "Gateway")
}

fn sorted_waf_policies(policies: &[NozdormuWafPolicy]) -> Vec<&NozdormuWafPolicy> {
    let mut v: Vec<&NozdormuWafPolicy> = policies.iter().collect();
    v.sort_by_key(|p| {
        (
            target_tier(&p.spec.target_ref),
            p.metadata.creation_timestamp_unix(),
            p.metadata.namespace.as_deref().unwrap_or(""),
            p.metadata.name.as_str(),
        )
    });
    v
}

fn sorted_cache_policies(policies: &[NozdormuCachePolicy]) -> Vec<&NozdormuCachePolicy> {
    let mut v: Vec<&NozdormuCachePolicy> = policies.iter().collect();
    v.sort_by_key(|p| {
        (
            target_tier(&p.spec.target_ref),
            p.metadata.creation_timestamp_unix(),
            p.metadata.namespace.as_deref().unwrap_or(""),
            p.metadata.name.as_str(),
        )
    });
    v
}

fn sorted_shield_policies(policies: &[NozdormuShieldPolicy]) -> Vec<&NozdormuShieldPolicy> {
    let mut v: Vec<&NozdormuShieldPolicy> = policies.iter().collect();
    v.sort_by_key(|p| {
        (
            target_tier(&p.spec.target_ref),
            p.metadata.creation_timestamp_unix(),
            p.metadata.namespace.as_deref().unwrap_or(""),
            p.metadata.name.as_str(),
        )
    });
    v
}

fn sorted_mesh_policies(policies: &[NozdormuMeshPolicy]) -> Vec<&NozdormuMeshPolicy> {
    let mut v: Vec<&NozdormuMeshPolicy> = policies.iter().collect();
    v.sort_by_key(|p| {
        (
            target_tier(&p.spec.target_ref),
            p.metadata.creation_timestamp_unix(),
            p.metadata.namespace.as_deref().unwrap_or(""),
            p.metadata.name.as_str(),
        )
    });
    v
}

fn sorted_traffic_policies(policies: &[NozdormuTrafficPolicy]) -> Vec<&NozdormuTrafficPolicy> {
    let mut v: Vec<&NozdormuTrafficPolicy> = policies.iter().collect();
    v.sort_by_key(|p| {
        (
            target_tier(&p.spec.target_ref),
            p.metadata.creation_timestamp_unix(),
            p.metadata.namespace.as_deref().unwrap_or(""),
            p.metadata.name.as_str(),
        )
    });
    v
}

fn listener_matches_target(l: &ListenerSpec, policy_ns: &str, tref: &PolicyTargetRef) -> bool {
    let prefix = format!("{policy_ns}/{}/", tref.name);
    if !l.id.as_str().starts_with(&prefix) {
        return false;
    }
    match tref.section_name.as_deref() {
        Some(sec) => l.id.as_str().ends_with(&format!("/{sec}")),
        None => true,
    }
}

fn route_attached_to_gateway(r: &L7RouteSpec, policy_ns: &str, tref: &PolicyTargetRef) -> bool {
    let Some(gid) = r.gateway_id.as_ref() else {
        return false;
    };
    let prefix = format!("{policy_ns}/{}/", tref.name);
    if !gid.as_str().starts_with(&prefix) {
        return false;
    }
    match tref.section_name.as_deref() {
        Some(sec) => gid.as_str().ends_with(&format!("/{sec}")),
        None => true,
    }
}

fn route_matches_target(r: &L7RouteSpec, policy_ns: &str, tref: &PolicyTargetRef) -> bool {
    let kind_ok =
        (tref.kind == "HTTPRoute" && !r.is_grpc) || (tref.kind == "GRPCRoute" && r.is_grpc);
    kind_ok && r.namespace == policy_ns && r.name == tref.name
}

fn parse_waf_mode(raw: Option<&str>) -> WafMode {
    match raw.map(str::to_ascii_lowercase).as_deref() {
        Some("off") => WafMode::Off,
        Some("detection_only" | "detectiononly" | "detect") => WafMode::DetectionOnly,
        _ => WafMode::On,
    }
}

fn resolve_waf_rules(
    policy: &NozdormuWafPolicy,
    policy_ns: &str,
    cm_map: &HashMap<(&str, &str), &ConfigMap>,
) -> String {
    let mut parts = Vec::new();
    match policy.spec.profile_ref.as_deref() {
        Some("zephrys-fast-semantic") => parts.push(BUILTIN_FAST_SEMANTIC_RULES.to_owned()),
        Some("zephrys-semantic-v3") => parts.push(BUILTIN_SEMANTIC_V3_RULES.to_owned()),
        Some(cm_name) => {
            if let Some(cm) = cm_map.get(&(policy_ns, cm_name)) {
                for (k, v) in &cm.data {
                    if std::path::Path::new(k)
                        .extension()
                        .is_some_and(|ext| ext.eq_ignore_ascii_case("conf"))
                        || k == "rules"
                    {
                        parts.push(v.clone());
                    }
                }
            }
        }
        None if policy.spec.directives.is_none() => {
            parts.push(BUILTIN_FAST_SEMANTIC_RULES.to_owned());
        }
        None => {}
    }
    if let Some(ref extra) = policy.spec.directives {
        parts.push(extra.clone());
    }
    parts.join("\n")
}

fn compile_waf_profile(
    id: &str,
    mut rules_text: String,
    inbound_only: bool,
    _request_body_inspect_limit: Option<usize>,
) -> WafProfileConfig {
    if inbound_only && !rules_text.contains("SecResponseBodyAccess Off") {
        rules_text.push_str("\nSecResponseBodyAccess Off\n");
    }
    let vfs_path = format!("/{}.conf", id.replace([':', '/'], "_"));
    let directives_bundle = vec![(vfs_path, rules_text.into_bytes())];
    let mut ctx = Context::new(&SHA256);
    for (path, bytes) in &directives_bundle {
        ctx.update(&(path.len() as u64).to_be_bytes());
        ctx.update(path.as_bytes());
        ctx.update(&(bytes.len() as u64).to_be_bytes());
        ctx.update(bytes);
    }
    let d = ctx.finish();
    let mut sha = [0u8; 32];
    sha.copy_from_slice(d.as_ref());
    WafProfileConfig {
        id: WafProfileId::new(id),
        tenant_id: None,
        content_sha256: sha,
        directives_bundle,
    }
}

fn apply_waf_to_route(
    r: &mut L7RouteSpec,
    mode: WafMode,
    profile_id: Option<&WafProfileId>,
    spec: &crate::models::WafPolicySpec,
) {
    r.policy.waf.mode = mode;
    r.policy.waf.profile_id = profile_id.cloned();
    r.policy
        .waf
        .disabled_rule_ids
        .clone_from(&spec.disabled_rule_ids);
    r.policy.waf_override = if mode == WafMode::Off {
        FeatureOverride::Disabled
    } else {
        FeatureOverride::Enabled
    };
}

fn apply_cache_to_route(r: &mut L7RouteSpec, spec: &crate::models::CachePolicySpec) {
    if let Some(l1) = spec.l1_enabled {
        r.policy.cache_l1_override = bool_to_override(l1);
        r.policy.cache_policy.enabled = l1;
    }
    if let Some(l2) = spec.l2_nvme_enabled {
        r.policy.cache_l2_override = bool_to_override(l2);
    }
    if let Some(ttl) = spec.default_ttl_secs {
        r.policy.cache_policy.default_ttl_secs = ttl;
    }
    if let Some(swr) = spec.swr_secs {
        r.policy.cache_policy.swr_secs = swr;
    }
    if let Some(sie) = spec.sie_secs {
        r.policy.cache_policy.sie_secs = sie;
    }
    if let Some(rv) = spec.respect_vary {
        r.policy.cache_policy.respect_vary = rv;
    }
    if !spec.vary_headers.is_empty() {
        r.policy
            .cache_policy
            .vary_headers
            .clone_from(&spec.vary_headers);
    }
    if !spec.bypass_cookies.is_empty() {
        r.policy
            .cache_policy
            .bypass_cookies
            .clone_from(&spec.bypass_cookies);
    }
    if let Some(max_b) = spec.max_object_bytes {
        r.policy.cache_policy.max_object_bytes = max_b;
    }
}

fn apply_shield_to_route(r: &mut L7RouteSpec, enabled: bool, pool_id: Option<&UpstreamPoolId>) {
    r.policy.origin_shield_override = bool_to_override(enabled);
    if enabled {
        r.policy.origin_shield_pool = pool_id.cloned();
    } else {
        r.policy.origin_shield_pool = None;
    }
}

fn apply_traffic_to_route(r: &mut L7RouteSpec, spec: &crate::models::TrafficPolicySpec) {
    if let Some(ref rl) = spec.rate_limit {
        let key_by = match rl.key.as_deref() {
            Some("header") => RateLimitKey::Header(
                rl.header_name
                    .clone()
                    .unwrap_or_else(|| "x-api-key".to_owned()),
            ),
            _ => RateLimitKey::ClientIp,
        };
        r.policy.rate_limit = Some(RateLimitConfig {
            requests_per_sec: rl.requests_per_sec,
            burst: rl.burst.unwrap_or(rl.requests_per_sec).max(1),
            key_by,
        });
    }
    if let Some(ref acl) = spec.ip_acl {
        r.policy.acl.allow_cidrs.clone_from(&acl.allow_cidrs);
        r.policy.acl.deny_cidrs.clone_from(&acl.deny_cidrs);
        r.policy.acl.default_allow = acl.allow_cidrs.is_empty();
    }
    if let Some(ref comp) = spec.compression {
        r.policy.compression.gzip = comp.gzip;
        r.policy.compression.brotli = comp.brotli;
        if let Some(min_b) = comp.min_bytes {
            r.policy.compression.min_bytes = min_b;
        }
    }
    if let Some(ref rt) = spec.retry {
        r.retry = Some(RetryPolicy {
            max_attempts: rt.max_attempts.max(1),
            retry_on_statuses: if rt.retry_on_statuses.is_empty() {
                vec![502, 503, 504]
            } else {
                rt.retry_on_statuses.clone()
            },
            retry_on_connect_error: rt.retry_on_connect_error.unwrap_or(true),
            retry_non_idempotent: false,
            backoff_base_ms: rt.backoff_base_ms.unwrap_or(50),
        });
    }
    if let Some(h3) = spec.h3_alt_svc {
        r.policy.h3_alt_svc = h3;
    }
}

fn resolve_client_mtls(
    spec: &crate::models::ClientMtlsPolicySpec,
    policy_ns: &str,
    cm_map: &HashMap<(&str, &str), &ConfigMap>,
    secret_map: &HashMap<(&str, &str), &Secret>,
) -> ClientMtlsSpec {
    let mode = match spec.mode.as_deref().map(str::to_ascii_lowercase).as_deref() {
        Some("require") => ClientMtlsVerifyMode::Require,
        Some("optional") => ClientMtlsVerifyMode::Optional,
        _ => ClientMtlsVerifyMode::None,
    };
    let ns = spec.namespace.as_deref().unwrap_or(policy_ns);
    let client_ca_pem = spec
        .ca_config_map_ref
        .as_deref()
        .and_then(|name| cm_map.get(&(ns, name)))
        .and_then(|cm| cm.data.get("ca.crt").cloned())
        .or_else(|| {
            spec.ca_secret_ref
                .as_deref()
                .and_then(|name| secret_map.get(&(ns, name)))
                .and_then(|s| s.data.get("ca.crt"))
                .and_then(|b64| BASE64_STANDARD.decode(b64.trim()).ok())
                .and_then(|bytes| String::from_utf8(bytes).ok())
        });
    ClientMtlsSpec {
        verify_mode: mode,
        ca_pem: client_ca_pem,
    }
}

#[allow(clippy::too_many_arguments)]
fn policy_status_patch(
    plural: &str,
    ns: &str,
    name: &str,
    observed_generation: i64,
    controller_name: &str,
    now_rfc3339: &str,
    tref: &PolicyTargetRef,
    accepted: bool,
    message: &str,
) -> ResourceStatusUpdate {
    let reason = if accepted {
        "Accepted"
    } else {
        "TargetNotFound"
    };
    let status = if accepted { "True" } else { "False" };
    ResourceStatusUpdate {
        resource_path: format!(
            "/apis/gateway.nozdormu.io/v1alpha1/namespaces/{ns}/{plural}/{name}"
        ),
        observed_generation,
        status_json: json!({
            "status": {
                "ancestors": [{
                    "ancestorRef": {
                        "group": tref.group.as_deref().unwrap_or("gateway.networking.k8s.io"),
                        "kind": tref.kind,
                        "namespace": ns,
                        "name": tref.name,
                    },
                    "controllerName": controller_name,
                    "conditions": [{
                        "type": "Accepted",
                        "status": status,
                        "observedGeneration": observed_generation,
                        "lastTransitionTime": now_rfc3339,
                        "reason": reason,
                        "message": message,
                    }]
                }]
            }
        }),
    }
}
