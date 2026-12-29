#![forbid(unsafe_code)]
//! Unified immutable L4/L7 Gateway Intermediate Representation (IR), three-tier runtime
//! feature toggles, pre-computed route feature bitmasks, and [`LegacyCdnAdapter`].

pub mod features;
pub mod provider;
pub mod types;

pub use features::{
    FeatureOverride, GatewayFeatureDefaults, GlobalFeatureGates, GlobalFeatureMode,
    RouteFeatureFlags, resolve_three_tier,
};
pub use provider::{IrError, LegacyCdnAdapter, ProviderEvent};
pub use types::{
    AutoTlsSpec, ClientMtlsSpec, ClientMtlsVerifyMode, CorsPolicy, EndpointDelta, EndpointStatus,
    GatewayEndpointSpec, GatewayHealthCheckSpec, GatewayId, GatewayLbPolicy, GatewaySnapshot,
    HeaderMatch, HeaderOp, HealthCheckProtocol, HttpsProjection, INVALID_BACKEND_POOL_ID,
    L4RouteKind, L4RouteSpec, L7RouteSpec, ListenerId, ListenerProtocol, ListenerSpec,
    OutlierDetectionSpec, PathMatch, PathRewrite, QueryParamMatch, RetryPolicy, RouteFeaturePolicy,
    RouteFilter, RouteId, RouteMatch, SessionAffinityPolicy, ShieldMode, ShieldRingSpec,
    StaticDirSpec, TimeoutPolicy, TlsMode, UpstreamPoolSpec, UpstreamProtocol, WeightedBackendRef,
    hostname_precedence_rank,
};

#[doc = "Bind gateway subjects to a usable TLS server key and the actual leaf metadata."]
#[doc = "# Errors"]
#[doc = "Rejects invalid material, uncovered names and mismatched private keys."]
pub fn server_key(
    chain_pem: &str,
    key_pem: &str,
    subjects: &[String],
) -> zilliax::Result<(
    std::sync::Arc<rustls::sign::CertifiedKey>,
    zilliax::ServerIdentity,
)> {
    let chain = zilliax::Chain::from_pem(chain_pem)?;
    let server = chain.server_identity(time::OffsetDateTime::now_utc())?;
    if subjects
        .iter()
        .any(|name| name != "*" && !server.covers(name))
    {
        return Err(zilliax::Error::Invalid(
            "requested name is outside the server certificate SANs",
        ));
    }
    let key = chain.certified_key(key_pem, &nozdormu_proto::tls::pqc_priority_provider())?;
    Ok((std::sync::Arc::new(key), server))
}

#[cfg(test)]
mod tests {
    use nozdormu_proto::{
        CachePolicyConfig, CompressionConfig, EdgeClusterSnapshot, EdgeSiteConfig,
        EdgeUpstreamPoolConfig, HealthCheckConfig, IpAclConfig, LbPolicy, Revision, SiteId,
        SiteWafBinding, TenantId, UpstreamEndpoint, UpstreamPoolId, WafMode, WafProfileId,
    };

    use super::*;

    fn sample_cdn_snapshot() -> EdgeClusterSnapshot {
        let plain_site = EdgeSiteConfig {
            automatic_https: std::collections::BTreeMap::new(),
            id: SiteId::new("plain"),
            tenant_id: TenantId::new("t1"),
            hosts: vec!["plain.example.com".to_owned()],
            upstream_pool: UpstreamPoolId::new("origin"),
            origin_shield: None,
            cache_policy: CachePolicyConfig {
                enabled: false,
                ..Default::default()
            },
            rules: Vec::new(),
            acl: IpAclConfig::default(),
            rate_limit: None,
            url_auth: None,
            compression: CompressionConfig {
                gzip: false,
                brotli: false,
                min_bytes: 1024,
                level: 5,
            },
            waf: SiteWafBinding::default(),
            h3_alt_svc: false,
        };
        let full_site = EdgeSiteConfig {
            automatic_https: std::collections::BTreeMap::new(),
            id: SiteId::new("full"),
            tenant_id: TenantId::new("t1"),
            hosts: vec!["full.example.com".to_owned()],
            upstream_pool: UpstreamPoolId::new("origin"),
            origin_shield: Some(UpstreamPoolId::new("shield")),
            cache_policy: CachePolicyConfig {
                enabled: true,
                ..Default::default()
            },
            rules: Vec::new(),
            acl: IpAclConfig::default(),
            rate_limit: None,
            url_auth: None,
            compression: CompressionConfig::default(),
            waf: SiteWafBinding {
                profile_id: Some(WafProfileId::new("waf-main")),
                mode: WafMode::On,
                disabled_rule_ids: Vec::new(),
                disabled_rule_ranges: Vec::new(),
                disabled_tags: Vec::new(),
            },
            h3_alt_svc: true,
        };
        let origin = EdgeUpstreamPoolConfig {
            id: UpstreamPoolId::new("origin"),
            endpoints: vec![UpstreamEndpoint {
                addr: "127.0.0.1:8080".to_owned(),
                weight: 10,
                tls: false,
            }],
            lb_policy: LbPolicy::P2cEwma,
            health_check: HealthCheckConfig::default(),
            origin_sni: None,
            origin_mtls: None,
            pqc_strict: false,
        };
        let shield = EdgeUpstreamPoolConfig {
            id: UpstreamPoolId::new("shield"),
            endpoints: vec![UpstreamEndpoint {
                addr: "127.0.0.1:8090".to_owned(),
                weight: 1,
                tls: false,
            }],
            lb_policy: LbPolicy::KetamaHash,
            health_check: HealthCheckConfig::default(),
            origin_sni: None,
            origin_mtls: None,
            pqc_strict: false,
        };

        EdgeClusterSnapshot {
            revision: Revision::new(7),
            sites: vec![plain_site, full_site],
            upstreams: vec![origin, shield],
            waf_profiles: Vec::new(),
            certificates: Vec::new(),
            purge_watermarks: Vec::new(),
            node_auth_epoch: 1,
        }
    }

    #[test]
    fn three_tier_resolution_respects_global_kill_switch_and_inheritance() {
        // Global Off always wins.
        assert!(!resolve_three_tier(
            GlobalFeatureMode::Off,
            FeatureOverride::Enabled,
            FeatureOverride::Enabled
        ));
        // OnDemand defaults off unless Gateway or Route enables it.
        assert!(!resolve_three_tier(
            GlobalFeatureMode::OnDemand,
            FeatureOverride::Inherit,
            FeatureOverride::Inherit
        ));
        assert!(resolve_three_tier(
            GlobalFeatureMode::OnDemand,
            FeatureOverride::Enabled,
            FeatureOverride::Inherit
        ));
        assert!(!resolve_three_tier(
            GlobalFeatureMode::OnDemand,
            FeatureOverride::Enabled,
            FeatureOverride::Disabled
        ));
        // Global On defaults on unless Gateway or Route disables it.
        assert!(resolve_three_tier(
            GlobalFeatureMode::On,
            FeatureOverride::Inherit,
            FeatureOverride::Inherit
        ));
        assert!(!resolve_three_tier(
            GlobalFeatureMode::On,
            FeatureOverride::Disabled,
            FeatureOverride::Inherit
        ));
        assert!(resolve_three_tier(
            GlobalFeatureMode::On,
            FeatureOverride::Disabled,
            FeatureOverride::Enabled
        ));
    }

    #[test]
    fn legacy_cdn_adapter_roundtrip_and_feature_flags() {
        let legacy = sample_cdn_snapshot();
        let ir =
            LegacyCdnAdapter::from_cdn_snapshot(&legacy, GlobalFeatureGates::cdn_defaults(), true);
        assert_eq!(ir.revision, 7);
        assert!(ir.any_waf_active());
        assert!(ir.any_cache_l1_active());
        assert!(ir.any_cache_l2_active());
        assert!(ir.any_shield_active());
        assert!(!ir.any_auto_tls_active());

        let plain = &ir.http_routes[0];
        assert!(plain.flags.contains(RouteFeatureFlags::DIRECT_H1_ELIGIBLE));
        assert!(!plain.flags.contains(RouteFeatureFlags::WAF_ACTIVE));
        assert!(!plain.flags.contains(RouteFeatureFlags::CACHE_L1));

        let full = &ir.http_routes[1];
        assert!(!full.flags.contains(RouteFeatureFlags::DIRECT_H1_ELIGIBLE));
        assert!(full.flags.contains(RouteFeatureFlags::WAF_ACTIVE));
        assert!(full.flags.contains(RouteFeatureFlags::CACHE_L1));
        assert!(full.flags.contains(RouteFeatureFlags::CACHE_L2_NVME));
        assert!(full.flags.contains(RouteFeatureFlags::ORIGIN_SHIELD));

        // Roundtrip back to legacy DTOs preserves core configuration.
        let sites_out = LegacyCdnAdapter::to_edge_site_configs(&ir);
        assert_eq!(sites_out.len(), 2);
        assert_eq!(sites_out[0].id, SiteId::new("plain"));
        assert!(!sites_out[0].cache_policy.enabled);
        assert_eq!(sites_out[1].id, SiteId::new("full"));
        assert!(sites_out[1].cache_policy.enabled);
        assert_eq!(
            sites_out[1].origin_shield,
            Some(UpstreamPoolId::new("shield"))
        );

        let pools_out = LegacyCdnAdapter::to_edge_upstream_configs(&ir);
        assert_eq!(pools_out.len(), 2);
        assert_eq!(pools_out[1].lb_policy, LbPolicy::KetamaHash);

        // Hard kill-switch clears all optional subsystem flags.
        let ir_off =
            LegacyCdnAdapter::from_cdn_snapshot(&legacy, GlobalFeatureGates::all_off(), true);
        assert!(!ir_off.any_waf_active());
        assert!(!ir_off.any_cache_l1_active());
        assert!(!ir_off.any_cache_l2_active());
        assert!(!ir_off.any_shield_active());
    }

    #[test]
    fn recompute_route_flags_with_inbound_only_waf_enables_direct_h1() {
        let make_route = |id: &str, site_id: &str, profile: &str| L7RouteSpec {
            id: RouteId::new(id),
            site_id: SiteId::new(site_id),
            gateway_id: None,
            listener_port: None,
            namespace: "default".to_owned(),
            name: id.to_owned(),
            creation_timestamp_unix: 0,
            is_grpc: false,
            matches: Vec::new(),
            filters: Vec::new(),
            backends: vec![WeightedBackendRef {
                pool_id: UpstreamPoolId::new("origin"),
                weight: 1,
                filters: Vec::new(),
            }],
            static_dir: None,
            module: None,
            timeouts: None,
            retry: None,
            policy: RouteFeaturePolicy {
                waf: SiteWafBinding {
                    profile_id: Some(WafProfileId::new(profile)),
                    mode: WafMode::On,
                    ..Default::default()
                },
                ..Default::default()
            },
            flags: RouteFeatureFlags::empty(),
        };

        let mut snap = GatewaySnapshot {
            features: GlobalFeatureGates::on_demand(),
            http_routes: vec![
                make_route("inbound-waf", "s_inbound", "zephrys-fast-semantic"),
                make_route("response-waf", "s_resp", "phase3-custom"),
            ],
            ..Default::default()
        };

        snap.recompute_all_route_flags_with_waf(|id| id.as_str() == "zephrys-fast-semantic");

        let inbound = &snap.http_routes[0];
        assert!(inbound.flags.contains(RouteFeatureFlags::WAF_ACTIVE));
        assert!(inbound.flags.contains(RouteFeatureFlags::WAF_INBOUND_ONLY));
        assert!(
            inbound
                .flags
                .contains(RouteFeatureFlags::DIRECT_H1_ELIGIBLE)
        );

        let resp = &snap.http_routes[1];
        assert!(resp.flags.contains(RouteFeatureFlags::WAF_ACTIVE));
        assert!(!resp.flags.contains(RouteFeatureFlags::WAF_INBOUND_ONLY));
        assert!(!resp.flags.contains(RouteFeatureFlags::DIRECT_H1_ELIGIBLE));
    }
}
