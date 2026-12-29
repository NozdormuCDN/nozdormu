//! Configuration provider contract and zero-breakage [`LegacyCdnAdapter`].

use nozdormu_proto::{
    EdgeCertificateBundle, EdgeClusterSnapshot, EdgeSiteConfig, EdgeUpstreamPoolConfig,
    HealthCheckConfig, LbPolicy, PrefetchRequest, PurgeRequest, TenantId, UpstreamEndpoint,
    WafProfileConfig,
};
use thiserror::Error;

use crate::features::{FeatureOverride, GlobalFeatureGates, RouteFeatureFlags};
use crate::types::{
    EndpointDelta, EndpointStatus, GatewayEndpointSpec, GatewayHealthCheckSpec, GatewayLbPolicy,
    GatewaySnapshot, HealthCheckProtocol, L7RouteSpec, RouteFeaturePolicy, RouteId, RouteMatch,
    UpstreamPoolSpec, UpstreamProtocol, WeightedBackendRef,
};

/// Errors produced by a configuration provider or IR adapter.
#[derive(Debug, Error)]
pub enum IrError {
    /// Validation failure inside a candidate [`GatewaySnapshot`].
    #[error("invalid gateway IR: {0}")]
    Invalid(String),
    /// Transport or I/O error emitted by a provider.
    #[error("provider error: {0}")]
    Provider(String),
}

/// Event stream items emitted by pluggable configuration providers.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ProviderEvent {
    /// Complete immutable snapshot replacement.
    FullSnapshot(Box<GatewaySnapshot>),
    /// Fast-path endpoint membership update.
    EndpointDelta(EndpointDelta),
    /// Cache invalidation watermark event.
    Purge(PurgeRequest),
    /// Cache warmup prefetch request.
    Prefetch(PrefetchRequest),
}

/// Lossless adapter converting existing `nozdormu-ctrl` / `nozdormu-proto` CDN DTOs into
/// [`GatewaySnapshot`] and back.
#[derive(Debug, Default)]
pub struct LegacyCdnAdapter;

impl LegacyCdnAdapter {
    /// Converts a full [`EdgeClusterSnapshot`] into a [`GatewaySnapshot`].
    #[must_use]
    pub fn from_cdn_snapshot(
        snapshot: &EdgeClusterSnapshot,
        features: GlobalFeatureGates,
        cache_l2_configured: bool,
    ) -> GatewaySnapshot {
        Self::from_cdn_parts(
            &snapshot.sites,
            &snapshot.upstreams,
            &snapshot.waf_profiles,
            &snapshot.certificates,
            &snapshot.purge_watermarks,
            snapshot.revision.as_u64(),
            features,
            cache_l2_configured,
        )
    }

    /// Converts individual legacy CDN DTO slices into a [`GatewaySnapshot`].
    #[must_use]
    #[allow(clippy::too_many_arguments, clippy::too_many_lines)]
    pub fn from_cdn_parts(
        sites: &[EdgeSiteConfig],
        upstreams: &[EdgeUpstreamPoolConfig],
        waf_profiles: &[WafProfileConfig],
        certificates: &[EdgeCertificateBundle],
        purge_watermarks: &[PurgeRequest],
        revision: u64,
        features: GlobalFeatureGates,
        cache_l2_configured: bool,
    ) -> GatewaySnapshot {
        let http_routes = sites
            .iter()
            .map(|site| {
                let cache_l1_override = if site.cache_policy.enabled {
                    FeatureOverride::Enabled
                } else {
                    FeatureOverride::Disabled
                };
                let cache_l2_override = if site.cache_policy.enabled && cache_l2_configured {
                    FeatureOverride::Enabled
                } else {
                    FeatureOverride::Disabled
                };
                let origin_shield_override = if site.origin_shield.is_some() {
                    FeatureOverride::Enabled
                } else {
                    FeatureOverride::Disabled
                };

                L7RouteSpec {
                    id: RouteId::new(format!("cdn-site:{}", site.id.as_str())),
                    site_id: site.id.clone(),
                    gateway_id: None,
                    listener_port: None,
                    namespace: site.tenant_id.as_str().to_owned(),
                    name: site.id.as_str().to_owned(),
                    creation_timestamp_unix: 0,
                    is_grpc: false,
                    matches: vec![RouteMatch {
                        hostnames: site.hosts.clone(),
                        host_precedence_ranks: Vec::new(),
                        path: None,
                        method: None,
                        headers: Vec::new(),
                        query_params: Vec::new(),
                    }],
                    filters: Vec::new(),
                    backends: vec![WeightedBackendRef {
                        pool_id: site.upstream_pool.clone(),
                        weight: 100,
                        filters: Vec::new(),
                    }],
                    static_dir: None,
                    module: None,
                    timeouts: None,
                    retry: None,
                    policy: RouteFeaturePolicy {
                        automatic_https: site.automatic_https.clone(),
                        waf_override: FeatureOverride::Inherit,
                        waf: site.waf.clone(),
                        cache_l1_override,
                        cache_l2_override,
                        cache_policy: site.cache_policy.clone(),
                        origin_shield_override,
                        origin_shield_pool: site.origin_shield.clone(),
                        compression: site.compression.clone(),
                        acl: site.acl.clone(),
                        rate_limit: site.rate_limit.clone(),
                        url_auth: site.url_auth.clone(),
                        edge_rules: site.rules.clone(),
                        h3_alt_svc: site.h3_alt_svc,
                    },
                    flags: RouteFeatureFlags::empty(),
                }
            })
            .collect();

        let upstream_specs = upstreams
            .iter()
            .map(|pool| UpstreamPoolSpec {
                id: pool.id.clone(),
                endpoints: pool
                    .endpoints
                    .iter()
                    .map(|ep| GatewayEndpointSpec {
                        addr: ep.addr.clone(),
                        weight: ep.weight.max(1),
                        tls: ep.tls,
                        status: EndpointStatus::Ready,
                    })
                    .collect(),
                protocol: UpstreamProtocol::Auto,
                lb_policy: match pool.lb_policy {
                    LbPolicy::P2cEwma => GatewayLbPolicy::P2cEwma,
                    LbPolicy::KetamaHash => GatewayLbPolicy::KetamaHash,
                },
                health_check: GatewayHealthCheckSpec {
                    enabled: pool.health_check.enabled,
                    protocol: HealthCheckProtocol::Http {
                        path: pool.health_check.path.clone(),
                        expected_statuses: pool.health_check.expected_statuses.clone(),
                    },
                    interval_secs: pool.health_check.interval_secs,
                    timeout_secs: pool.health_check.timeout_secs,
                    unhealthy_threshold: pool.health_check.unhealthy_threshold,
                    healthy_threshold: pool.health_check.healthy_threshold,
                },
                origin_sni: pool.origin_sni.clone(),
                origin_mtls: pool.origin_mtls.clone(),
                pqc_strict: pool.pqc_strict,
                outlier_detection: None,
                session_affinity: crate::types::SessionAffinityPolicy::None,
                proxy_protocol_v2_outbound: false,
            })
            .collect();

        let mut snap = GatewaySnapshot {
            https: crate::HttpsProjection::default(),
            generation: revision,
            revision,
            features,
            listeners: Vec::new(),
            http_routes,
            l4_routes: Vec::new(),
            upstreams: upstream_specs,
            certificates: certificates.to_vec(),
            waf_profiles: waf_profiles.to_vec(),
            shield_ring: None,
            auto_tls: None,
            purge_watermarks: purge_watermarks.to_vec(),
        };
        snap.recompute_all_route_flags();
        snap
    }

    /// Projects L7 routes from a [`GatewaySnapshot`] back into legacy [`EdgeSiteConfig`] DTOs.
    #[must_use]
    pub fn to_edge_site_configs(snapshot: &GatewaySnapshot) -> Vec<EdgeSiteConfig> {
        snapshot
            .http_routes
            .iter()
            .filter_map(|route| {
                let primary_pool = route
                    .backends
                    .iter()
                    .find(|b| b.weight > 0)
                    .map(|b| b.pool_id.clone())?;
                let hosts = route
                    .matches
                    .first()
                    .map(|m| m.hostnames.clone())
                    .unwrap_or_default();
                let mut cache_policy = route.policy.cache_policy.clone();
                cache_policy.enabled = route.flags.contains(RouteFeatureFlags::CACHE_L1);
                let origin_shield = route
                    .flags
                    .contains(RouteFeatureFlags::ORIGIN_SHIELD)
                    .then(|| route.policy.origin_shield_pool.clone())
                    .flatten();

                Some(EdgeSiteConfig {
                    automatic_https: route.policy.automatic_https.clone(),
                    id: route.site_id.clone(),
                    tenant_id: TenantId::new(if route.namespace.is_empty() {
                        "default".to_owned()
                    } else {
                        route.namespace.clone()
                    }),
                    hosts,
                    upstream_pool: primary_pool,
                    origin_shield,
                    cache_policy,
                    rules: route.policy.edge_rules.clone(),
                    acl: route.policy.acl.clone(),
                    rate_limit: route.policy.rate_limit.clone(),
                    url_auth: route.policy.url_auth.clone(),
                    compression: route.policy.compression.clone(),
                    waf: route.policy.waf.clone(),
                    h3_alt_svc: route.policy.h3_alt_svc,
                })
            })
            .collect()
    }

    /// Projects upstream pools from a [`GatewaySnapshot`] back into legacy
    /// [`EdgeUpstreamPoolConfig`] DTOs.
    #[must_use]
    pub fn to_edge_upstream_configs(snapshot: &GatewaySnapshot) -> Vec<EdgeUpstreamPoolConfig> {
        snapshot
            .upstreams
            .iter()
            .map(|pool| {
                let (hc_path, expected_statuses) = match &pool.health_check.protocol {
                    HealthCheckProtocol::Http {
                        path,
                        expected_statuses,
                    } => (path.clone(), expected_statuses.clone()),
                    HealthCheckProtocol::Tcp | HealthCheckProtocol::Grpc { .. } => {
                        ("/healthz".to_owned(), vec![200])
                    }
                };
                EdgeUpstreamPoolConfig {
                    id: pool.id.clone(),
                    endpoints: pool
                        .endpoints
                        .iter()
                        .filter(|ep| ep.status == EndpointStatus::Ready)
                        .map(|ep| UpstreamEndpoint {
                            addr: ep.addr.clone(),
                            weight: ep.weight.max(1),
                            tls: ep.tls,
                        })
                        .collect(),
                    lb_policy: match pool.lb_policy {
                        GatewayLbPolicy::KetamaHash => LbPolicy::KetamaHash,
                        GatewayLbPolicy::P2cEwma
                        | GatewayLbPolicy::RoundRobin
                        | GatewayLbPolicy::LeastConn => LbPolicy::P2cEwma,
                    },
                    health_check: HealthCheckConfig {
                        enabled: pool.health_check.enabled,
                        path: hc_path,
                        interval_secs: pool.health_check.interval_secs,
                        timeout_secs: pool.health_check.timeout_secs,
                        unhealthy_threshold: pool.health_check.unhealthy_threshold,
                        healthy_threshold: pool.health_check.healthy_threshold,
                        expected_statuses,
                    },
                    origin_sni: pool.origin_sni.clone(),
                    origin_mtls: pool.origin_mtls.clone(),
                    pqc_strict: pool.pqc_strict,
                }
            })
            .collect()
    }
}
