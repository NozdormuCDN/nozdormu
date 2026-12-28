//! Unit tests verifying closed-loop mesh `GSLB` health signaling in `nozdormu-dns-gslb`.

#![forbid(unsafe_code)]
#![allow(clippy::expect_used, clippy::unwrap_used, clippy::too_many_lines)]

use std::net::{IpAddr, Ipv4Addr};
use std::str::FromStr;
use std::sync::Arc;

use nozdormu_dns_geo::GeoEngine;
use nozdormu_dns_gslb::{AuthoritativeEngine, QueryContext};
use nozdormu_dns_wire::{DnsMessage, DnsName, DnsQuestion, RData, RecordType};
use nozdormu_proto::{
    DnsRecordConfig, DnsRecordData, DnsRecordId, DnsZoneConfig, DnsZoneId, GslbEndpoint,
    GslbEndpointHealth, GslbHealthSnapshot, GslbPoolConfig, GslbPoolId, HealthCheckConfig,
    MeshGslbHealthSnapshotV1, MeshGslbNodeHealthDto, NodeId, TenantId,
};

fn ep(id: &str, ip: Ipv4Addr) -> GslbEndpoint {
    GslbEndpoint {
        id: id.to_owned(),
        ipv4: Some(ip),
        ipv6: None,
        node_id: Some(NodeId::new(id)),
        country: Some("JP".to_owned()),
        region: Some("tyo".to_owned()),
        lat_e7: 356_762_000,
        lon_e7: 1_396_503_000,
        asns: vec![],
        isp_tags: vec![],
        weight: 100,
        max_conns: 1000,
        enabled: true,
        probe_port: None,
        probe_tls: false,
    }
}

fn setup_engine(fail_open: bool) -> AuthoritativeEngine {
    let engine = AuthoritativeEngine::new(Arc::new(GeoEngine::new()));
    let zone_id = DnsZoneId::new("z-mesh");
    let pool_id = GslbPoolId::new("p-mesh");
    let tenant_id = TenantId::new("t-1");
    engine
        .upsert_zone(DnsZoneConfig {
            id: zone_id.clone(),
            tenant_id: tenant_id.clone(),
            origin: "example.com.".to_owned(),
            primary_ns: "ns1.example.com.".to_owned(),
            admin_mbox: "hostmaster.example.com.".to_owned(),
            ns_records: vec!["ns1.example.com.".to_owned()],
            soa_serial: 1,
            refresh_secs: 3600,
            retry_secs: 600,
            expire_secs: 86_400,
            minimum_ttl_secs: 60,
            dnssec_enabled: false,
            enabled: true,
        })
        .expect("zone");
    engine
        .upsert_gslb_pool(GslbPoolConfig {
            id: pool_id.clone(),
            tenant_id: tenant_id.clone(),
            endpoints: vec![
                ep("pop-tyo", Ipv4Addr::new(198, 51, 100, 1)),
                ep("pop-sjc", Ipv4Addr::new(198, 51, 100, 2)),
            ],
            backup_pool_id: None,
            max_answers: 1,
            ttl_secs: 60,
            overload_threshold_bps: 9000,
            error_5xx_threshold_bps: 1000,
            fail_open,
            health_check: HealthCheckConfig::default(),
        })
        .expect("pool");
    engine
        .upsert_record(DnsRecordConfig {
            id: DnsRecordId::new("r-cdn"),
            zone_id,
            tenant_id,
            name: "cdn.example.com.".to_owned(),
            ttl: 60,
            geo_view: None,
            asn_filter: vec![],
            enabled: true,
            data: DnsRecordData::GslbPool {
                pool_id,
                synthesize_https: false,
                https_alpn: vec![],
                https_port: None,
            },
        })
        .expect("record");
    engine
}

fn query_a(engine: &AuthoritativeEngine) -> (Vec<Ipv4Addr>, u32) {
    let qname = DnsName::from_str("cdn.example.com.").expect("qname");
    let query = DnsMessage::new_query(0x1234, DnsQuestion::new(qname, RecordType::A));
    let ctx = QueryContext::new(IpAddr::V4(Ipv4Addr::new(203, 0, 113, 10)));
    let resp = engine.resolve(&query, ctx);
    let ttl = resp.answers.first().map_or(0, |r| r.ttl);
    let ips = resp
        .answers
        .iter()
        .filter_map(|r| match r.rdata {
            RData::A(ip) => Some(ip),
            _ => None,
        })
        .collect();
    (ips, ttl)
}

#[test]
fn relay_rescued_keeps_pop_alive_and_isolated_drains_and_fail_open_caps_ttl() {
    let engine = setup_engine(true);
    let pool_id = GslbPoolId::new("p-mesh");

    // Mark pop-tyo origin unhealthy, pop-sjc healthy.
    engine.apply_health_snapshot(GslbHealthSnapshot {
        timestamp_ms: 1,
        endpoints: vec![
            GslbEndpointHealth {
                pool_id: pool_id.clone(),
                endpoint_id: "pop-tyo".to_owned(),
                node_id: Some(NodeId::new("pop-tyo")),
                healthy: false,
                active_conns: 10,
                max_conns: 1000,
                error_5xx_rate_bps: 5000,
                rtt_ms: 20,
            },
            GslbEndpointHealth {
                pool_id: pool_id.clone(),
                endpoint_id: "pop-sjc".to_owned(),
                node_id: Some(NodeId::new("pop-sjc")),
                healthy: true,
                active_conns: 10,
                max_conns: 1000,
                error_5xx_rate_bps: 0,
                rtt_ms: 20,
            },
        ],
    });

    // Without mesh rescue, pop-tyo is excluded -> pop-sjc returned.
    assert_eq!(query_a(&engine).0, vec![Ipv4Addr::new(198, 51, 100, 2)]);

    // With pop-tyo relay_rescued = true (and pop-sjc congested), pop-tyo stays alive!
    engine.apply_mesh_gslb_health(MeshGslbHealthSnapshotV1 {
        timestamp_ms: 2,
        nodes: vec![
            MeshGslbNodeHealthDto {
                node_id: NodeId::new("pop-tyo"),
                relay_rescued: true,
                all_egress_isolated: false,
                effective_origin_cost_ms: 35,
                bottleneck_bw_kbps: 100_000,
                egress_cong_q16: 0,
            },
            MeshGslbNodeHealthDto {
                node_id: NodeId::new("pop-sjc"),
                relay_rescued: false,
                all_egress_isolated: false,
                effective_origin_cost_ms: 35,
                bottleneck_bw_kbps: 100_000,
                egress_cong_q16: 50_000, // high windlord congestion
            },
        ],
    });
    assert_eq!(query_a(&engine).0, vec![Ipv4Addr::new(198, 51, 100, 1)]);

    // Total isolation of pop-tyo drains strictly to pop-sjc even if pop-tyo endpoint health is true.
    engine.apply_health_snapshot(GslbHealthSnapshot {
        timestamp_ms: 3,
        endpoints: vec![
            GslbEndpointHealth {
                pool_id: pool_id.clone(),
                endpoint_id: "pop-tyo".to_owned(),
                node_id: Some(NodeId::new("pop-tyo")),
                healthy: true,
                active_conns: 1,
                max_conns: 1000,
                error_5xx_rate_bps: 0,
                rtt_ms: 10,
            },
            GslbEndpointHealth {
                pool_id,
                endpoint_id: "pop-sjc".to_owned(),
                node_id: Some(NodeId::new("pop-sjc")),
                healthy: true,
                active_conns: 1,
                max_conns: 1000,
                error_5xx_rate_bps: 0,
                rtt_ms: 10,
            },
        ],
    });
    engine.apply_mesh_gslb_health(MeshGslbHealthSnapshotV1 {
        timestamp_ms: 4,
        nodes: vec![
            MeshGslbNodeHealthDto {
                node_id: NodeId::new("pop-tyo"),
                relay_rescued: false,
                all_egress_isolated: true,
                effective_origin_cost_ms: 0,
                bottleneck_bw_kbps: 0,
                egress_cong_q16: 0,
            },
            MeshGslbNodeHealthDto {
                node_id: NodeId::new("pop-sjc"),
                relay_rescued: false,
                all_egress_isolated: false,
                effective_origin_cost_ms: 10,
                bottleneck_bw_kbps: 100_000,
                egress_cong_q16: 0,
            },
        ],
    });
    assert_eq!(query_a(&engine).0, vec![Ipv4Addr::new(198, 51, 100, 2)]);

    // All isolated + fail_open = true returns capped short-TTL (<= 15s) degraded answer.
    engine.apply_mesh_gslb_health(MeshGslbHealthSnapshotV1 {
        timestamp_ms: 5,
        nodes: vec![
            MeshGslbNodeHealthDto {
                node_id: NodeId::new("pop-tyo"),
                relay_rescued: false,
                all_egress_isolated: true,
                effective_origin_cost_ms: 0,
                bottleneck_bw_kbps: 0,
                egress_cong_q16: 0,
            },
            MeshGslbNodeHealthDto {
                node_id: NodeId::new("pop-sjc"),
                relay_rescued: false,
                all_egress_isolated: true,
                effective_origin_cost_ms: 0,
                bottleneck_bw_kbps: 0,
                egress_cong_q16: 0,
            },
        ],
    });
    let (ips, ttl) = query_a(&engine);
    assert!(!ips.is_empty(), "fail_open must return degraded VIPs");
    assert!(ttl <= 15, "fail_open TTL must be capped <= 15s, got {ttl}");
}

#[test]
fn windlord_congestion_shifts_load_tiebreak_to_uncongested_pop() {
    let engine = setup_engine(true);
    engine.apply_mesh_gslb_health(MeshGslbHealthSnapshotV1 {
        timestamp_ms: 1,
        nodes: vec![
            MeshGslbNodeHealthDto {
                node_id: NodeId::new("pop-tyo"),
                relay_rescued: false,
                all_egress_isolated: false,
                effective_origin_cost_ms: 10,
                bottleneck_bw_kbps: 100_000,
                egress_cong_q16: 60_000,
            },
            MeshGslbNodeHealthDto {
                node_id: NodeId::new("pop-sjc"),
                relay_rescued: false,
                all_egress_isolated: false,
                effective_origin_cost_ms: 10,
                bottleneck_bw_kbps: 100_000,
                egress_cong_q16: 0,
            },
        ],
    });
    assert_eq!(query_a(&engine).0, vec![Ipv4Addr::new(198, 51, 100, 2)]);
}
