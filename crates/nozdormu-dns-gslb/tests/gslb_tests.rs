#![forbid(unsafe_code)]
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::too_many_lines,
    clippy::too_many_arguments,
    clippy::assert_is_empty
)]
//! Comprehensive unit and integration tests for `nozdormu-dns-gslb`.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::str::FromStr;
use std::sync::Arc;
use std::time::Duration;

use nozdormu_dns_dnssec::{
    DNSKEY_FLAGS_KSK, DNSKEY_FLAGS_ZSK, DNSSEC_ALG_ECDSAP256SHA256, DenialProofKind, DnssecKeyPair,
    compute_ds_data, compute_key_tag, dnskey_wire_rdata, verify_ds_against_dnskey,
    verify_nsec_denial_with_rrsigs, verify_rrsig_with_dnskey,
};
use nozdormu_dns_geo::{GeoEngine, MmdbBuilder, MmdbEntry, MmdbReader, OverrideRadixTrie};
use nozdormu_dns_gslb::{ActiveVipProberConfig, AuthoritativeEngine, GslbError, QueryContext};
use nozdormu_dns_wire::{
    ClientSubnet, DnsKeyData, DnsMessage, DnsName, DnsQuestion, DnsRecord, Edns0Opt, EdnsOption,
    RCode, RData, RecordType, SvcbParam, decode_message, encode_message,
};
use nozdormu_proto::{
    Dns01ChallengeLease, DnsClusterSnapshot, DnsConfigDeltaOp, DnsRecordConfig, DnsRecordData,
    DnsRecordId, DnsRevisionEvent, DnsZoneConfig, DnsZoneId, EdgeDnssecKeyMaterial,
    GeoOverrideRule, GslbEndpoint, GslbEndpointHealth, GslbHealthSnapshot, GslbPoolConfig,
    GslbPoolId, HealthCheckConfig, Revision, SecretBytes, TenantId,
};
use tokio::net::TcpListener;
use tokio::sync::watch;

const TEST_NOW: u32 = 1_750_000_000;

fn name(s: &str) -> DnsName {
    DnsName::from_str(s).expect("valid dns name")
}

fn make_query(
    qname: &str,
    qtype: RecordType,
    do_bit: bool,
    ecs: Option<ClientSubnet>,
) -> DnsMessage {
    let mut msg = DnsMessage::new_query(0x1234, DnsQuestion::new(name(qname), qtype));
    if do_bit || ecs.is_some() {
        let mut opt = Edns0Opt::new(1232, do_bit);
        if let Some(sub) = ecs {
            opt.options.push(EdnsOption::ClientSubnet(sub));
        }
        msg.edns = Some(opt);
    }
    msg
}

fn base_zone(id: &str, origin: &str, dnssec_enabled: bool) -> DnsZoneConfig {
    DnsZoneConfig {
        id: DnsZoneId::new(id),
        tenant_id: TenantId::new("tenant-1"),
        origin: origin.to_owned(),
        primary_ns: format!("ns1.{origin}"),
        admin_mbox: format!("hostmaster.{origin}"),
        soa_serial: 2_026_121_501,
        refresh_secs: 3600,
        retry_secs: 600,
        expire_secs: 604_800,
        minimum_ttl_secs: 300,
        ns_records: vec![format!("ns1.{origin}"), format!("ns2.{origin}")],
        dnssec_enabled,
        enabled: true,
    }
}

fn make_record(
    id: &str,
    zone_id: &str,
    rec_name: &str,
    ttl: u32,
    data: DnsRecordData,
) -> DnsRecordConfig {
    DnsRecordConfig {
        id: DnsRecordId::new(id),
        zone_id: DnsZoneId::new(zone_id),
        tenant_id: TenantId::new("tenant-1"),
        name: rec_name.to_owned(),
        ttl,
        geo_view: None,
        asn_filter: Vec::new(),
        enabled: true,
        data,
    }
}

fn make_endpoint(
    id: &str,
    v4: Option<Ipv4Addr>,
    v6: Option<Ipv6Addr>,
    country: Option<&str>,
    region: Option<&str>,
    lat_deg: f64,
    lon_deg: f64,
    asns: Vec<u32>,
    isp_tags: Vec<&str>,
) -> GslbEndpoint {
    let (lat_e7, lon_e7) = GslbEndpoint::from_degrees(lat_deg, lon_deg);
    GslbEndpoint {
        id: id.to_owned(),
        ipv4: v4,
        ipv6: v6,
        node_id: None,
        country: country.map(str::to_owned),
        region: region.map(str::to_owned),
        lat_e7,
        lon_e7,
        asns,
        isp_tags: isp_tags.into_iter().map(str::to_owned).collect(),
        weight: 100,
        max_conns: 1000,
        probe_port: None,
        probe_tls: false,
        enabled: true,
    }
}

fn generate_zone_key_materials(zone_id: &str) -> (EdgeDnssecKeyMaterial, EdgeDnssecKeyMaterial) {
    let zid = DnsZoneId::new(zone_id);
    let ksk = DnssecKeyPair::generate().expect("ksk");
    let zsk = DnssecKeyPair::generate().expect("zsk");
    let ksk_dk = ksk.to_dnskey(DNSKEY_FLAGS_KSK).expect("ksk dnskey");
    let zsk_dk = zsk.to_dnskey(DNSKEY_FLAGS_ZSK).expect("zsk dnskey");
    let ksk_wire = dnskey_wire_rdata(&ksk_dk);
    let zsk_wire = dnskey_wire_rdata(&zsk_dk);
    let ksk_tag = compute_key_tag(&ksk_wire);
    let zsk_tag = compute_key_tag(&zsk_wire);

    let ksk_mat = EdgeDnssecKeyMaterial {
        key_id: format!("{zone_id}:ksk:{ksk_tag}"),
        zone_id: zid.clone(),
        key_tag: ksk_tag,
        algorithm: DNSSEC_ALG_ECDSAP256SHA256,
        is_ksk: true,
        active: true,
        dnskey_rdata: ksk_wire,
        private_key_pkcs8_der: SecretBytes::new(ksk.to_pkcs8_der().expect("ksk der").to_vec()),
    };
    let zsk_mat = EdgeDnssecKeyMaterial {
        key_id: format!("{zone_id}:zsk:{zsk_tag}"),
        zone_id: zid,
        key_tag: zsk_tag,
        algorithm: DNSSEC_ALG_ECDSAP256SHA256,
        is_ksk: false,
        active: true,
        dnskey_rdata: zsk_wire,
        private_key_pkcs8_der: SecretBytes::new(zsk.to_pkcs8_der().expect("zsk der").to_vec()),
    };
    (ksk_mat, zsk_mat)
}

fn build_test_geo_engine() -> Arc<GeoEngine> {
    let mut builder = MmdbBuilder::new().with_database_type("Nozdormu-Test-Geo");
    // CN-BJ Telecom (ASN 4134)
    builder
        .add_cidr(
            "1.2.4.0/24",
            MmdbEntry::new()
                .with_country("CN")
                .with_region("BJ")
                .with_city("Beijing")
                .with_coords(39.9042, 116.4074)
                .with_asn(4134)
                .with_as_org("ChinaNet"),
        )
        .expect("insert CN-BJ");
    // CN-SH Unicom (ASN 4837)
    builder
        .add_cidr(
            "2.3.4.0/24",
            MmdbEntry::new()
                .with_country("CN")
                .with_region("SH")
                .with_city("Shanghai")
                .with_coords(31.2304, 121.4737)
                .with_asn(4837)
                .with_as_org("ChinaUnicom"),
        )
        .expect("insert CN-SH");
    // US-VA
    builder
        .add_cidr(
            "198.51.100.0/24",
            MmdbEntry::new()
                .with_country("US")
                .with_region("VA")
                .with_city("Ashburn")
                .with_coords(39.0438, -77.4874)
                .with_asn(15169)
                .with_as_org("US-Net"),
        )
        .expect("insert US-VA");
    // IPv6 DE-FRA
    builder
        .add_cidr(
            "2001:db8:de::/48",
            MmdbEntry::new()
                .with_country("DE")
                .with_region("HE")
                .with_city("Frankfurt")
                .with_coords(50.1109, 8.6821)
                .with_asn(3320)
                .with_as_org("DTAG"),
        )
        .expect("insert DE-FRA");

    let bytes = builder.build().expect("build mmdb");
    let reader = MmdbReader::from_bytes(Arc::from(bytes)).expect("parse mmdb");
    Arc::new(GeoEngine::with_state(
        Some(reader),
        OverrideRadixTrie::default(),
    ))
}

#[test]
fn ecs_geo_asn_distance_load_and_scope_writeback() {
    let geo = build_test_geo_engine();
    let pool = GslbPoolConfig {
        id: GslbPoolId::new("pool-main"),
        tenant_id: TenantId::new("tenant-1"),
        endpoints: vec![
            make_endpoint(
                "ep-bj-ct",
                Some(Ipv4Addr::new(10, 10, 1, 1)),
                Some("2001:db8:1::1".parse().expect("v6")),
                Some("CN"),
                Some("BJ"),
                39.9042,
                116.4074,
                vec![4134],
                vec!["ct"],
            ),
            make_endpoint(
                "ep-sh-cu",
                Some(Ipv4Addr::new(10, 10, 2, 1)),
                Some("2001:db8:2::1".parse().expect("v6")),
                Some("CN"),
                Some("SH"),
                31.2304,
                121.4737,
                vec![4837],
                vec!["cu"],
            ),
            make_endpoint(
                "ep-us-va-1",
                Some(Ipv4Addr::new(10, 10, 3, 1)),
                None,
                Some("US"),
                Some("VA"),
                39.0438,
                -77.4874,
                vec![],
                vec![],
            ),
            make_endpoint(
                "ep-us-va-2",
                Some(Ipv4Addr::new(10, 10, 3, 2)),
                None,
                Some("US"),
                Some("VA"),
                39.1000, // ~6km away (within 50km bucket of ep-us-va-1)
                -77.5000,
                vec![],
                vec![],
            ),
            make_endpoint(
                "ep-de-fra",
                Some(Ipv4Addr::new(10, 10, 4, 1)),
                Some("2001:db8:4::1".parse().expect("v6")),
                Some("DE"),
                Some("HE"),
                50.1109,
                8.6821,
                vec![3320],
                vec![],
            ),
        ],
        backup_pool_id: None,
        max_answers: 1,
        ttl_secs: 30,
        overload_threshold_bps: 9000,
        error_5xx_threshold_bps: 1000,
        health_check: HealthCheckConfig::default(),
        fail_open: true,
    };

    let snapshot = DnsClusterSnapshot {
        revision: Revision::new(1),
        zones: vec![base_zone("z1", "example.com", false)],
        records: vec![
            make_record(
                "r-www",
                "z1",
                "www",
                60,
                DnsRecordData::GslbPool {
                    pool_id: GslbPoolId::new("pool-main"),
                    synthesize_https: true,
                    https_alpn: vec!["h3".to_owned(), "h2".to_owned()],
                    https_port: None,
                },
            ),
            make_record(
                "r-static",
                "z1",
                "static",
                120,
                DnsRecordData::A(Ipv4Addr::new(192, 0, 2, 10)),
            ),
        ],
        gslb_pools: vec![pool],
        dnssec_keys: Vec::new(),
        geo_overrides: vec![GeoOverrideRule {
            id: "ovr-custom".to_owned(),
            cidr: "203.0.113.0/24".to_owned(),
            country: Some("CN".to_owned()),
            region: Some("SH".to_owned()),
            asn: Some(4837),
            isp_tag: Some("cu".to_owned()),
            lat_e7: Some(312_304_000),
            lon_e7: Some(1_214_737_000),
        }],
        health: None,
    };

    let engine = AuthoritativeEngine::from_snapshot(geo, snapshot).expect("init engine");
    let resolver_ip = IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8));

    // 1. ECS CN-BJ ASN 4134 (/28 -> scope /24)
    let ecs_bj = ClientSubnet::new(IpAddr::V4(Ipv4Addr::new(1, 2, 4, 16)), 28, 0).expect("ecs");
    let q_bj = make_query("www.example.com", RecordType::A, false, Some(ecs_bj));
    let r_bj = engine.resolve(&q_bj, QueryContext::with_time(resolver_ip, TEST_NOW));
    assert_eq!(r_bj.header.rcode, RCode::NoError);
    assert_eq!(r_bj.answers.len(), 1);
    assert_eq!(r_bj.answers[0].rdata, RData::A(Ipv4Addr::new(10, 10, 1, 1)));
    let reply_ecs_bj = r_bj.client_subnet().expect("reply ecs");
    assert_eq!(reply_ecs_bj.scope_prefix_len, 24);

    // 2. Custom Radix Override 203.0.113.0/24 (/16 vs /24 -> /24 -> scope 24) routes to CN-SH
    let ecs_ovr = ClientSubnet::new(IpAddr::V4(Ipv4Addr::new(203, 0, 113, 5)), 24, 0).expect("ecs");
    let q_ovr = make_query("www.example.com", RecordType::A, false, Some(ecs_ovr));
    let r_ovr = engine.resolve(&q_ovr, QueryContext::with_time(resolver_ip, TEST_NOW));
    assert_eq!(
        r_ovr.answers[0].rdata,
        RData::A(Ipv4Addr::new(10, 10, 2, 1))
    );
    assert_eq!(r_ovr.client_subnet().expect("ecs").scope_prefix_len, 24);

    // 3. IPv6 ECS /64 DE-FRA -> scope /48
    let ecs_de = ClientSubnet::new("2001:db8:de::1".parse().expect("v6"), 64, 0).expect("ecs");
    let q_de = make_query("www.example.com", RecordType::AAAA, false, Some(ecs_de));
    let r_de = engine.resolve(&q_de, QueryContext::with_time(resolver_ip, TEST_NOW));
    assert_eq!(
        r_de.answers[0].rdata,
        RData::AAAA("2001:db8:4::1".parse().expect("v6"))
    );
    assert_eq!(r_de.client_subnet().expect("ecs").scope_prefix_len, 48);

    // 4. US-VA: two endpoints inside 50km bucket -> Tier 4 prefers lower load!
    engine.apply_health_snapshot(GslbHealthSnapshot {
        timestamp_ms: 1000,
        endpoints: vec![
            GslbEndpointHealth {
                pool_id: GslbPoolId::new("pool-main"),
                endpoint_id: "ep-us-va-1".to_owned(),
                node_id: None,
                healthy: true,
                active_conns: 800,
                max_conns: 1000,
                error_5xx_rate_bps: 0,
                rtt_ms: 10,
            },
            GslbEndpointHealth {
                pool_id: GslbPoolId::new("pool-main"),
                endpoint_id: "ep-us-va-2".to_owned(),
                node_id: None,
                healthy: true,
                active_conns: 100,
                max_conns: 1000,
                error_5xx_rate_bps: 0,
                rtt_ms: 10,
            },
        ],
    });
    let ecs_us = ClientSubnet::new(IpAddr::V4(Ipv4Addr::new(198, 51, 100, 0)), 24, 0).expect("ecs");
    let q_us = make_query("www.example.com", RecordType::A, false, Some(ecs_us));
    let r_us = engine.resolve(&q_us, QueryContext::with_time(resolver_ip, TEST_NOW));
    assert_eq!(r_us.answers[0].rdata, RData::A(Ipv4Addr::new(10, 10, 3, 2)));

    // 5. Static record with ECS -> scope_prefix_len = 0 (no Geo/ASN decision difference)
    let ecs_short = ClientSubnet::new(IpAddr::V4(Ipv4Addr::new(1, 2, 0, 0)), 16, 0).expect("ecs");
    let q_static = make_query("static.example.com", RecordType::A, false, Some(ecs_short));
    let r_static = engine.resolve(&q_static, QueryContext::with_time(resolver_ip, TEST_NOW));
    assert_eq!(
        r_static.answers[0].rdata,
        RData::A(Ipv4Addr::new(192, 0, 2, 10))
    );
    assert_eq!(r_static.client_subnet().expect("ecs").scope_prefix_len, 0);

    // 6. Query without OPT -> response must not contain OPT
    let q_no_opt = make_query("static.example.com", RecordType::A, false, None);
    let r_no_opt = engine.resolve(&q_no_opt, QueryContext::with_time(resolver_ip, TEST_NOW));
    assert!(r_no_opt.edns.is_none());
}

#[test]
fn zone_apex_alias_flattening_and_dynamic_https_synthesis() {
    let geo = Arc::new(GeoEngine::new());
    let pool = GslbPoolConfig {
        id: GslbPoolId::new("pool-edge"),
        tenant_id: TenantId::new("tenant-1"),
        endpoints: vec![
            make_endpoint(
                "ep-1",
                Some(Ipv4Addr::new(203, 0, 113, 10)),
                Some("2001:db8:a::10".parse().expect("v6")),
                None,
                None,
                0.0,
                0.0,
                vec![],
                vec![],
            ),
            make_endpoint(
                "ep-2",
                Some(Ipv4Addr::new(203, 0, 113, 20)),
                Some("2001:db8:a::20".parse().expect("v6")),
                None,
                None,
                0.0,
                0.0,
                vec![],
                vec![],
            ),
        ],
        backup_pool_id: None,
        max_answers: 2,
        ttl_secs: 30,
        overload_threshold_bps: 9000,
        error_5xx_threshold_bps: 1000,
        health_check: HealthCheckConfig::default(),
        fail_open: true,
    };

    let snapshot = DnsClusterSnapshot {
        revision: Revision::new(1),
        zones: vec![base_zone("z1", "apex.test", false)],
        records: vec![
            // Zone Apex ALIAS directly bound to GSLB pool
            make_record(
                "r-apex-alias",
                "z1",
                "@",
                30,
                DnsRecordData::Alias {
                    target_name: None,
                    gslb_pool_id: Some(GslbPoolId::new("pool-edge")),
                },
            ),
            // Subdomain GslbPool with custom HTTPS ALPN and port
            make_record(
                "r-app",
                "z1",
                "app",
                30,
                DnsRecordData::GslbPool {
                    pool_id: GslbPoolId::new("pool-edge"),
                    synthesize_https: true,
                    https_alpn: vec!["h3".to_owned(), "h2".to_owned()],
                    https_port: Some(8443),
                },
            ),
            // Target-name ALIAS chaining via CNAME -> app.apex.test
            make_record(
                "r-cname-mid",
                "z1",
                "mid",
                30,
                DnsRecordData::CNAME("app.apex.test".to_owned()),
            ),
            make_record(
                "r-alias-target",
                "z1",
                "flat",
                30,
                DnsRecordData::Alias {
                    target_name: Some("mid.apex.test".to_owned()),
                    gslb_pool_id: None,
                },
            ),
        ],
        gslb_pools: vec![pool],
        dnssec_keys: Vec::new(),
        geo_overrides: Vec::new(),
        health: None,
    };

    let engine = AuthoritativeEngine::from_snapshot(geo, snapshot).expect("engine");
    let ctx = QueryContext::with_time(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1)), TEST_NOW);

    // 1. Apex A returns flattened A records, never CNAME
    let r_apex_a = engine.resolve(&make_query("apex.test", RecordType::A, false, None), ctx);
    assert_eq!(r_apex_a.header.rcode, RCode::NoError);
    assert_eq!(r_apex_a.answers.len(), 2);
    assert!(r_apex_a.answers.iter().all(|r| r.rtype == RecordType::A));
    assert!(r_apex_a.answers.iter().all(|r| r.name == name("apex.test")));

    // 2. Apex AAAA returns flattened AAAA records
    let r_apex_aaaa = engine.resolve(&make_query("apex.test", RecordType::AAAA, false, None), ctx);
    assert_eq!(r_apex_aaaa.answers.len(), 2);
    assert!(
        r_apex_aaaa
            .answers
            .iter()
            .all(|r| r.rtype == RecordType::AAAA)
    );

    // 3. Apex HTTPS synthesizes ServiceMode with alpn=["h3", "h2"] + v4/v6 hints
    let r_apex_https = engine.resolve(
        &make_query("apex.test", RecordType::HTTPS, false, None),
        ctx,
    );
    assert_eq!(r_apex_https.answers.len(), 1);
    let RData::HTTPS(svcb) = &r_apex_https.answers[0].rdata else {
        panic!("expected HTTPS RDATA");
    };
    assert_eq!(svcb.priority, 1);
    assert!(svcb.target_name.is_root());
    assert!(
        svcb.params
            .contains(&SvcbParam::Alpn(vec!["h3".to_owned(), "h2".to_owned()]))
    );
    assert!(
        svcb.params
            .iter()
            .any(|p| matches!(p, SvcbParam::Ipv4Hint(v) if v.len() == 2))
    );
    assert!(
        svcb.params
            .iter()
            .any(|p| matches!(p, SvcbParam::Ipv6Hint(v) if v.len() == 2))
    );

    // 4. App HTTPS includes Port(8443) and survives wire encode/decode roundtrip
    let r_app_https = engine.resolve(
        &make_query("app.apex.test", RecordType::HTTPS, false, None),
        ctx,
    );
    let wire = encode_message(&r_app_https, 1232).expect("encode");
    let decoded = decode_message(&wire).expect("decode");
    let RData::HTTPS(app_svcb) = &decoded.answers[0].rdata else {
        panic!("expected decoded HTTPS");
    };
    assert!(app_svcb.params.contains(&SvcbParam::Port(8443)));

    // 5. Target-name ALIAS flattening through CNAME -> GslbPool
    let r_flat = engine.resolve(
        &make_query("flat.apex.test", RecordType::A, false, None),
        ctx,
    );
    assert_eq!(r_flat.header.rcode, RCode::NoError);
    assert_eq!(r_flat.answers.len(), 2);
    assert!(
        r_flat
            .answers
            .iter()
            .all(|r| r.name == name("flat.apex.test") && r.rtype == RecordType::A)
    );
}

#[test]
fn ipv4_only_pool_returns_nodata_for_aaaa_without_backup_or_fail_open() {
    let geo = Arc::new(GeoEngine::new());
    let primary = GslbPoolConfig {
        id: GslbPoolId::new("v4-only"),
        tenant_id: TenantId::new("tenant-1"),
        endpoints: vec![make_endpoint(
            "ep-v4",
            Some(Ipv4Addr::new(192, 0, 2, 50)),
            None,
            None,
            None,
            0.0,
            0.0,
            vec![],
            vec![],
        )],
        backup_pool_id: Some(GslbPoolId::new("v6-backup")),
        max_answers: 2,
        ttl_secs: 30,
        overload_threshold_bps: 9000,
        error_5xx_threshold_bps: 1000,
        health_check: HealthCheckConfig::default(),
        fail_open: true,
    };
    let backup = GslbPoolConfig {
        id: GslbPoolId::new("v6-backup"),
        tenant_id: TenantId::new("tenant-1"),
        endpoints: vec![make_endpoint(
            "ep-v6-bk",
            Some(Ipv4Addr::new(192, 0, 2, 99)),
            Some("2001:db8:99::1".parse().expect("v6")),
            None,
            None,
            0.0,
            0.0,
            vec![],
            vec![],
        )],
        backup_pool_id: None,
        max_answers: 2,
        ttl_secs: 30,
        overload_threshold_bps: 9000,
        error_5xx_threshold_bps: 1000,
        health_check: HealthCheckConfig::default(),
        fail_open: true,
    };

    let engine = AuthoritativeEngine::from_snapshot(
        geo,
        DnsClusterSnapshot {
            revision: Revision::new(1),
            zones: vec![base_zone("z1", "v4only.test", false)],
            records: vec![make_record(
                "r1",
                "z1",
                "www",
                30,
                DnsRecordData::GslbPool {
                    pool_id: GslbPoolId::new("v4-only"),
                    synthesize_https: false,
                    https_alpn: Vec::new(),
                    https_port: None,
                },
            )],
            gslb_pools: vec![primary, backup],
            dnssec_keys: Vec::new(),
            geo_overrides: Vec::new(),
            health: None,
        },
    )
    .expect("engine");

    let ctx = QueryContext::with_time(IpAddr::V4(Ipv4Addr::new(198, 51, 100, 1)), TEST_NOW);
    let resp = engine.resolve(
        &make_query("www.v4only.test", RecordType::AAAA, false, None),
        ctx,
    );
    assert_eq!(resp.header.rcode, RCode::NoError);
    assert!(resp.answers.is_empty());
    assert_eq!(resp.authorities.len(), 1);
    assert_eq!(resp.authorities[0].rtype, RecordType::SOA);

    let snap = engine.metrics().snapshot();
    assert_eq!(snap.nodata_total, 1);
    assert_eq!(snap.gslb_backup_fallback_total, 0);
    assert_eq!(snap.gslb_fail_open_total, 0);

    // Also synthesize_https == false -> HTTPS query returns NODATA
    let resp_https = engine.resolve(
        &make_query("www.v4only.test", RecordType::HTTPS, false, None),
        ctx,
    );
    assert_eq!(resp_https.header.rcode, RCode::NoError);
    assert!(resp_https.answers.is_empty());

    // Single-stack IPv4 GSLB pool queried for AAAA with ECS MUST still return ECS with scope=0
    let ecs_in = ClientSubnet::new(IpAddr::V4(Ipv4Addr::new(198, 51, 100, 1)), 28, 0).expect("ecs");
    let resp_aaaa_ecs = engine.resolve(
        &make_query("www.v4only.test", RecordType::AAAA, false, Some(ecs_in)),
        ctx,
    );
    assert_eq!(resp_aaaa_ecs.header.rcode, RCode::NoError);
    assert!(resp_aaaa_ecs.answers.is_empty());
    let reply_ecs = resp_aaaa_ecs
        .client_subnet()
        .expect("NODATA response must preserve ECS option");
    assert_eq!(reply_ecs.scope_prefix_len, 0);
}

fn fallback_engine() -> AuthoritativeEngine {
    let geo = Arc::new(GeoEngine::new());
    let primary = GslbPoolConfig {
        id: GslbPoolId::new("primary"),
        tenant_id: TenantId::new("tenant-1"),
        endpoints: vec![
            make_endpoint(
                "p1",
                Some(Ipv4Addr::new(192, 0, 2, 1)),
                None,
                None,
                None,
                0.0,
                0.0,
                vec![],
                vec![],
            ),
            make_endpoint(
                "p2",
                Some(Ipv4Addr::new(192, 0, 2, 2)),
                None,
                None,
                None,
                0.0,
                0.0,
                vec![],
                vec![],
            ),
        ],
        backup_pool_id: Some(GslbPoolId::new("backup")),
        max_answers: 1,
        ttl_secs: 60,
        overload_threshold_bps: 9000,
        error_5xx_threshold_bps: 1000,
        health_check: HealthCheckConfig::default(),
        fail_open: true,
    };
    let backup = GslbPoolConfig {
        id: GslbPoolId::new("backup"),
        tenant_id: TenantId::new("tenant-1"),
        endpoints: vec![make_endpoint(
            "b1",
            Some(Ipv4Addr::new(198, 51, 100, 1)),
            None,
            None,
            None,
            0.0,
            0.0,
            vec![],
            vec![],
        )],
        backup_pool_id: None,
        max_answers: 1,
        ttl_secs: 45,
        overload_threshold_bps: 9000,
        error_5xx_threshold_bps: 1000,
        health_check: HealthCheckConfig::default(),
        fail_open: true,
    };

    AuthoritativeEngine::from_snapshot(
        geo,
        DnsClusterSnapshot {
            revision: Revision::new(1),
            zones: vec![base_zone("z1", "fallback.test", false)],
            records: vec![make_record(
                "r1",
                "z1",
                "api",
                60,
                DnsRecordData::GslbPool {
                    pool_id: GslbPoolId::new("primary"),
                    synthesize_https: false,
                    https_alpn: Vec::new(),
                    https_port: None,
                },
            )],
            gslb_pools: vec![primary, backup],
            dnssec_keys: Vec::new(),
            geo_overrides: Vec::new(),
            health: None,
        },
    )
    .expect("engine")
}

// Compare decoded sections as multisets: compression, case and RR order are not semantic.
// Keep duplicates, TTLs, flags (including TC), questions and EDNS options observable.
fn assert_udp_parity(
    engine: &AuthoritativeEngine,
    query: &DnsMessage,
    precompiled: bool,
) -> DnsMessage {
    use nozdormu_dns_wire::{FastPacketDisposition, inspect_fast_query};

    let ctx = QueryContext::with_time(IpAddr::V4(Ipv4Addr::new(203, 0, 113, 1)), TEST_NOW);
    let packet = encode_message(query, 1232).unwrap();
    let FastPacketDisposition::Fast(fast) = inspect_fast_query(&packet) else {
        panic!("fixture must enter the fast UDP dispatcher");
    };
    let max = fast.clamped_udp_max_bytes();
    let snapshot = engine.load_zone_snapshot();
    let zone = snapshot.find_zone_canonical_wire(fast.canonical_qname.as_wire());
    let mut out = [0; 1232];
    let mut scratch = Vec::new();
    let len = engine
        .resolve_fast_udp_into(
            &snapshot,
            zone,
            &fast,
            ctx,
            None,
            max,
            &mut out,
            &mut scratch,
            None,
        )
        .unwrap();
    assert_eq!(scratch.is_empty(), precompiled);
    let actual = decode_message(&out[..len]).unwrap();
    let resolved = engine.resolve(&decode_message(&packet).unwrap(), ctx);
    let expected = decode_message(&encode_message(&resolved, max).unwrap()).unwrap();
    assert_eq!(actual.header, expected.header);
    assert_eq!(actual.questions, expected.questions);
    assert_eq!(actual.edns, expected.edns);
    for (records, mut remaining) in [
        (&actual.answers, expected.answers),
        (&actual.authorities, expected.authorities),
        (&actual.additionals, expected.additionals),
    ] {
        for record in records {
            let pos = remaining
                .iter()
                .position(|other| other == record)
                .expect("unexpected RR");
            remaining.swap_remove(pos);
        }
        assert!(remaining.is_empty(), "missing RRs: {remaining:?}");
    }
    actual
}

#[test]
fn udp_parity_static_ecs_and_negative_answers() {
    let engine = fallback_engine();
    for i in 1..=2 {
        engine
            .upsert_record(make_record(
                &format!("static-{i}"),
                "z1",
                "static",
                120,
                DnsRecordData::A(Ipv4Addr::new(192, 0, 2, i)),
            ))
            .unwrap();
    }
    let subnet = ClientSubnet::new(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 0)), 24, 0).unwrap();
    for ecs in [None, Some(subnet)] {
        let query = make_query("Static.Fallback.test", RecordType::A, false, ecs);
        let reply = assert_udp_parity(&engine, &query, true);
        assert_eq!(reply.header.rcode, RCode::NoError);
        assert_eq!(reply.answers.len(), 2);
        assert!(reply.answers.iter().all(|rr| rr.ttl == 120));
        assert_eq!(
            reply.client_subnet().map(|s| s.scope_prefix_len),
            ecs.map(|_| 0)
        );
    }
    for (host, code) in [
        ("static.fallback.test", RCode::NoError),
        ("missing.fallback.test", RCode::NxDomain),
    ] {
        let reply = assert_udp_parity(
            &engine,
            &make_query(host, RecordType::AAAA, false, None),
            false,
        );
        assert_eq!(reply.header.rcode, code);
        assert!(reply.answers.is_empty());
        assert!(
            reply
                .authorities
                .iter()
                .any(|rr| rr.rtype == RecordType::SOA)
        );
    }
}

#[test]
fn udp_parity_health_backup_and_recovery() {
    let engine = fallback_engine();
    let query = make_query("api.fallback.test", RecordType::A, false, None);
    let primary = Ipv4Addr::new(192, 0, 2, 1);
    let backup = Ipv4Addr::new(198, 51, 100, 1);
    for (timestamp_ms, healthy, target, ttl) in [
        (10, true, primary, 60),
        (20, false, backup, 45),
        (30, true, primary, 60),
    ] {
        let endpoints = ["p1", "p2"]
            .into_iter()
            .map(|id| GslbEndpointHealth {
                pool_id: GslbPoolId::new("primary"),
                endpoint_id: id.to_owned(),
                node_id: None,
                healthy: healthy && id == "p1",
                active_conns: 0,
                max_conns: 1000,
                error_5xx_rate_bps: 0,
                rtt_ms: 5,
            })
            .collect();
        engine.apply_health_snapshot(GslbHealthSnapshot {
            timestamp_ms,
            endpoints,
        });
        let reply = assert_udp_parity(&engine, &query, false);
        assert_eq!(reply.header.rcode, RCode::NoError);
        assert_eq!(
            reply.answers,
            [DnsRecord::new(
                name("api.fallback.test"),
                ttl,
                RData::A(target)
            )]
        );
    }
}

#[test]
fn gslb_overload_5xx_backup_fallback_and_fail_open() {
    let engine = fallback_engine();
    let ctx = QueryContext::with_time(IpAddr::V4(Ipv4Addr::new(203, 0, 113, 1)), TEST_NOW);

    // 1. p1 hits 90% overload boundary (900/1000) -> p2 is chosen
    engine.apply_health_snapshot(GslbHealthSnapshot {
        timestamp_ms: 10,
        endpoints: vec![
            GslbEndpointHealth {
                pool_id: GslbPoolId::new("primary"),
                endpoint_id: "p1".to_owned(),
                node_id: None,
                healthy: true,
                active_conns: 900,
                max_conns: 1000,
                error_5xx_rate_bps: 0,
                rtt_ms: 5,
            },
            GslbEndpointHealth {
                pool_id: GslbPoolId::new("primary"),
                endpoint_id: "p2".to_owned(),
                node_id: None,
                healthy: true,
                active_conns: 100,
                max_conns: 1000,
                error_5xx_rate_bps: 0,
                rtt_ms: 5,
            },
        ],
    });
    let r1 = engine.resolve(
        &make_query("api.fallback.test", RecordType::A, false, None),
        ctx,
    );
    assert_eq!(r1.answers[0].rdata, RData::A(Ipv4Addr::new(192, 0, 2, 2)));

    // 2. p2 hits 5xx threshold (1000 bps) -> switches to backup pool `b1`
    engine.apply_health_snapshot(GslbHealthSnapshot {
        timestamp_ms: 20,
        endpoints: vec![
            GslbEndpointHealth {
                pool_id: GslbPoolId::new("primary"),
                endpoint_id: "p1".to_owned(),
                node_id: None,
                healthy: true,
                active_conns: 950,
                max_conns: 1000,
                error_5xx_rate_bps: 0,
                rtt_ms: 5,
            },
            GslbEndpointHealth {
                pool_id: GslbPoolId::new("primary"),
                endpoint_id: "p2".to_owned(),
                node_id: None,
                healthy: true,
                active_conns: 100,
                max_conns: 1000,
                error_5xx_rate_bps: 1000,
                rtt_ms: 5,
            },
        ],
    });
    let r2 = engine.resolve(
        &make_query("api.fallback.test", RecordType::A, false, None),
        ctx,
    );
    assert_eq!(
        r2.answers[0].rdata,
        RData::A(Ipv4Addr::new(198, 51, 100, 1))
    );
    assert_eq!(r2.answers[0].ttl, 45);
    assert_eq!(engine.metrics().snapshot().gslb_backup_fallback_total, 1);

    // 3. Backup also fails -> Fail-Open returns all enabled primary endpoints with TTL <= 15
    engine.apply_health_snapshot(GslbHealthSnapshot {
        timestamp_ms: 30,
        endpoints: vec![
            GslbEndpointHealth {
                pool_id: GslbPoolId::new("primary"),
                endpoint_id: "p1".to_owned(),
                node_id: None,
                healthy: false,
                active_conns: 0,
                max_conns: 1000,
                error_5xx_rate_bps: 0,
                rtt_ms: 0,
            },
            GslbEndpointHealth {
                pool_id: GslbPoolId::new("primary"),
                endpoint_id: "p2".to_owned(),
                node_id: None,
                healthy: false,
                active_conns: 0,
                max_conns: 1000,
                error_5xx_rate_bps: 0,
                rtt_ms: 0,
            },
            GslbEndpointHealth {
                pool_id: GslbPoolId::new("backup"),
                endpoint_id: "b1".to_owned(),
                node_id: None,
                healthy: false,
                active_conns: 0,
                max_conns: 1000,
                error_5xx_rate_bps: 0,
                rtt_ms: 0,
            },
        ],
    });
    let r3 = engine.resolve(
        &make_query("api.fallback.test", RecordType::A, false, None),
        ctx,
    );
    assert_eq!(r3.header.rcode, RCode::NoError);
    assert_eq!(r3.answers.len(), 2);
    assert!(r3.answers.iter().all(|a| a.ttl <= 15));
    assert_eq!(engine.metrics().snapshot().gslb_fail_open_total, 1);

    // 4. Disable fail_open -> returns ServFail
    engine
        .apply_delta_op(DnsConfigDeltaOp::UpsertGslbPool(Box::new(GslbPoolConfig {
            fail_open: false,
            id: GslbPoolId::new("primary"),
            tenant_id: TenantId::new("tenant-1"),
            endpoints: vec![make_endpoint(
                "p1",
                Some(Ipv4Addr::new(192, 0, 2, 1)),
                None,
                None,
                None,
                0.0,
                0.0,
                vec![],
                vec![],
            )],
            backup_pool_id: None,
            max_answers: 1,
            ttl_secs: 60,
            overload_threshold_bps: 9000,
            error_5xx_threshold_bps: 1000,
            health_check: HealthCheckConfig::default(),
        })))
        .expect("update pool");
    let r4 = engine.resolve(
        &make_query("api.fallback.test", RecordType::A, false, None),
        ctx,
    );
    assert_eq!(r4.header.rcode, RCode::ServFail);
}

#[test]
fn acme_challenge_overlay_and_expiration() {
    let geo = Arc::new(GeoEngine::new());
    let engine = AuthoritativeEngine::new(geo);
    engine
        .upsert_zone(base_zone("z1", "acme.test", false))
        .expect("zone");
    engine
        .upsert_record(make_record(
            "r-static-a",
            "z1",
            "_acme-challenge.with-a",
            120,
            DnsRecordData::A(Ipv4Addr::new(192, 0, 2, 77)),
        ))
        .expect("record");

    let lease_base = Dns01ChallengeLease {
        challenge_id: "ch-1".to_owned(),
        fqdn: "_acme-challenge.acme.test.".to_owned(),
        txt_value: "token-digest-1".to_owned(),
        ttl_secs: 60,
    };
    engine
        .upsert_acme_challenge_at(lease_base, u64::from(TEST_NOW))
        .expect("upsert challenge");

    let lease_with_a = Dns01ChallengeLease {
        challenge_id: "ch-2".to_owned(),
        fqdn: "_acme-challenge.with-a.acme.test".to_owned(),
        txt_value: "token-digest-2".to_owned(),
        ttl_secs: 300,
    };
    engine
        .upsert_acme_challenge_at(lease_with_a, u64::from(TEST_NOW))
        .expect("upsert challenge 2");

    let ip = IpAddr::V4(Ipv4Addr::new(198, 51, 100, 10));

    // TXT hit before expiration
    let r_txt = engine.resolve(
        &make_query("_acme-challenge.acme.test", RecordType::TXT, false, None),
        QueryContext::with_time(ip, TEST_NOW + 10),
    );
    assert_eq!(r_txt.header.rcode, RCode::NoError);
    assert_eq!(
        r_txt.answers[0].rdata,
        RData::txt_from_str("token-digest-1")
    );
    assert_eq!(engine.metrics().snapshot().acme_challenge_hits_total, 1);

    // Non-TXT query when no static A exists -> NODATA (not NXDOMAIN)
    let r_nodata = engine.resolve(
        &make_query("_acme-challenge.acme.test", RecordType::A, false, None),
        QueryContext::with_time(ip, TEST_NOW + 10),
    );
    assert_eq!(r_nodata.header.rcode, RCode::NoError);
    assert!(r_nodata.answers.is_empty());

    // Non-TXT query when static A exists -> returns static A
    let r_static_a = engine.resolve(
        &make_query(
            "_acme-challenge.with-a.acme.test",
            RecordType::A,
            false,
            None,
        ),
        QueryContext::with_time(ip, TEST_NOW + 10),
    );
    assert_eq!(r_static_a.header.rcode, RCode::NoError);
    assert_eq!(
        r_static_a.answers[0].rdata,
        RData::A(Ipv4Addr::new(192, 0, 2, 77))
    );

    // After TTL expiration -> auto-purged, returns NXDOMAIN
    let r_expired = engine.resolve(
        &make_query("_acme-challenge.acme.test", RecordType::TXT, false, None),
        QueryContext::with_time(ip, TEST_NOW + 60),
    );
    assert_eq!(r_expired.header.rcode, RCode::NxDomain);

    // Manual removal removes ch-2 immediately
    assert!(engine.remove_acme_challenge("ch-2"));
    let r_removed = engine.resolve(
        &make_query(
            "_acme-challenge.with-a.acme.test",
            RecordType::TXT,
            false,
            None,
        ),
        QueryContext::with_time(ip, TEST_NOW + 10),
    );
    assert_eq!(r_removed.header.rcode, RCode::NoError);
    assert!(r_removed.answers.is_empty());
}

#[test]
fn full_dnssec_verification_chain_and_rfc_semantics() {
    let geo = Arc::new(GeoEngine::new());
    let (ksk_mat, zsk_mat) = generate_zone_key_materials("z-sec");
    let ksk_dnskey = DnsKeyData::decode(&ksk_mat.dnskey_rdata).expect("ksk dnskey");
    let zsk_dnskey = DnsKeyData::decode(&zsk_mat.dnskey_rdata).expect("zsk dnskey");

    let pool = GslbPoolConfig {
        id: GslbPoolId::new("sec-pool"),
        tenant_id: TenantId::new("tenant-1"),
        endpoints: vec![make_endpoint(
            "ep-1",
            Some(Ipv4Addr::new(203, 0, 113, 88)),
            Some("2001:db8:88::1".parse().expect("v6")),
            None,
            None,
            0.0,
            0.0,
            vec![],
            vec![],
        )],
        backup_pool_id: None,
        max_answers: 1,
        ttl_secs: 300,
        overload_threshold_bps: 9000,
        error_5xx_threshold_bps: 1000,
        health_check: HealthCheckConfig::default(),
        fail_open: true,
    };

    let snapshot = DnsClusterSnapshot {
        revision: Revision::new(1),
        zones: vec![base_zone("z-sec", "sec.example", true)],
        records: vec![
            make_record(
                "r-www",
                "z-sec",
                "www",
                300,
                DnsRecordData::A(Ipv4Addr::new(192, 0, 2, 10)),
            ),
            make_record(
                "r-cname",
                "z-sec",
                "alias",
                300,
                DnsRecordData::CNAME("www.sec.example".to_owned()),
            ),
            make_record(
                "r-wild",
                "z-sec",
                "*.wild",
                300,
                DnsRecordData::A(Ipv4Addr::new(192, 0, 2, 200)),
            ),
            make_record(
                "r-ent-leaf",
                "z-sec",
                "leaf.ent",
                300,
                DnsRecordData::A(Ipv4Addr::new(192, 0, 2, 201)),
            ),
            make_record(
                "r-gslb",
                "z-sec",
                "cdn",
                300,
                DnsRecordData::GslbPool {
                    pool_id: GslbPoolId::new("sec-pool"),
                    synthesize_https: true,
                    https_alpn: vec!["h3".to_owned(), "h2".to_owned()],
                    https_port: None,
                },
            ),
        ],
        gslb_pools: vec![pool],
        dnssec_keys: vec![ksk_mat, zsk_mat],
        geo_overrides: Vec::new(),
        health: None,
    };

    let engine = AuthoritativeEngine::from_snapshot(geo, snapshot).expect("engine");
    let zone_name = name("sec.example");
    let ctx = QueryContext::with_time(
        IpAddr::V4(Ipv4Addr::new(198, 51, 100, 1)),
        current_now_for_test(&engine),
    );

    // 1. DS exported from KSK verifies against DNSKEY
    let ds = compute_ds_data(&zone_name, &ksk_dnskey);
    verify_ds_against_dnskey(&zone_name, &ds, &ksk_dnskey).expect("DS verifies KSK");

    // 2. Zone Apex DS query MUST return NODATA + valid SOA & NSEC
    let r_ds = engine.resolve(&make_query("sec.example", RecordType::DS, true, None), ctx);
    assert_eq!(r_ds.header.rcode, RCode::NoError);
    assert!(r_ds.answers.is_empty());
    verify_nsec_denial_with_rrsigs(
        &zone_name,
        &zone_name,
        &DenialProofKind::NoData {
            qtype: RecordType::DS,
        },
        &r_ds.authorities,
        &zsk_dnskey,
        ctx.now_unix,
    )
    .expect("Apex DS NODATA NSEC verifies");

    // 3. DNSKEY query returns [KSK, ZSK] + KSK-signed RRSIG(DNSKEY)
    let r_dnskey = engine.resolve(
        &make_query("sec.example", RecordType::DNSKEY, true, None),
        ctx,
    );
    let dk_records: Vec<DnsRecord> = r_dnskey
        .answers
        .iter()
        .filter(|r| r.rtype == RecordType::DNSKEY)
        .cloned()
        .collect();
    assert_eq!(dk_records.len(), 2);
    let RData::RRSIG(dk_sig) = &r_dnskey
        .answers
        .iter()
        .find(|r| r.rtype == RecordType::RRSIG)
        .expect("RRSIG(DNSKEY)")
        .rdata
    else {
        panic!("expected RRSIG");
    };
    verify_rrsig_with_dnskey(&zone_name, dk_sig, &dk_records, &ksk_dnskey, ctx.now_unix)
        .expect("RRSIG(DNSKEY) verifies against KSK");

    // 4. Static A record twice -> verify signature & RRSIG micro-cache hit
    let q_www = make_query("www.sec.example", RecordType::A, true, None);
    let r_www_1 = engine.resolve(&q_www, ctx);
    let wire_www = encode_message(&r_www_1, 1232).expect("encode");
    let dec_www = decode_message(&wire_www).expect("decode");
    let a_rrs: Vec<DnsRecord> = dec_www
        .answers
        .iter()
        .filter(|r| r.rtype == RecordType::A)
        .cloned()
        .collect();
    let RData::RRSIG(a_sig) = &dec_www
        .answers
        .iter()
        .find(|r| r.rtype == RecordType::RRSIG)
        .expect("RRSIG(A)")
        .rdata
    else {
        panic!("expected RRSIG");
    };
    verify_rrsig_with_dnskey(
        &name("www.sec.example"),
        a_sig,
        &a_rrs,
        &zsk_dnskey,
        ctx.now_unix,
    )
    .expect("RRSIG(A) verifies");

    let misses_before = engine.metrics().snapshot().rrsig_cache_misses;
    let _r_www_2 = engine.resolve(&q_www, ctx);
    let snap = engine.metrics().snapshot();
    assert!(snap.rrsig_cache_hits >= 1);
    assert_eq!(snap.rrsig_cache_misses, misses_before);

    // 5. Dynamic HTTPS GSLB record with DO=1 verifies cryptographically
    let r_https = engine.resolve(
        &make_query("cdn.sec.example", RecordType::HTTPS, true, None),
        ctx,
    );
    let https_rrs: Vec<DnsRecord> = r_https
        .answers
        .iter()
        .filter(|r| r.rtype == RecordType::HTTPS)
        .cloned()
        .collect();
    let RData::RRSIG(https_sig) = &r_https
        .answers
        .iter()
        .find(|r| r.rtype == RecordType::RRSIG)
        .expect("RRSIG(HTTPS)")
        .rdata
    else {
        panic!("expected RRSIG");
    };
    verify_rrsig_with_dnskey(
        &name("cdn.sec.example"),
        https_sig,
        &https_rrs,
        &zsk_dnskey,
        ctx.now_unix,
    )
    .expect("RRSIG(HTTPS) verifies");

    // 6. Wildcard `foo.wild.sec.example` matches `*.wild.sec.example` with RRSIG.labels == 3
    let r_wild = engine.resolve(
        &make_query("foo.wild.sec.example", RecordType::A, true, None),
        ctx,
    );
    let wild_rrs: Vec<DnsRecord> = r_wild
        .answers
        .iter()
        .filter(|r| r.rtype == RecordType::A)
        .cloned()
        .collect();
    assert_eq!(wild_rrs[0].name, name("foo.wild.sec.example"));
    let RData::RRSIG(wild_sig) = &r_wild
        .answers
        .iter()
        .find(|r| r.rtype == RecordType::RRSIG)
        .expect("RRSIG(wildcard)")
        .rdata
    else {
        panic!("expected RRSIG");
    };
    assert_eq!(wild_sig.labels, 3);
    verify_rrsig_with_dnskey(
        &name("foo.wild.sec.example"),
        wild_sig,
        &wild_rrs,
        &zsk_dnskey,
        ctx.now_unix,
    )
    .expect("wildcard RRSIG verifies");

    // 7. Exact owner with other type (www.sec.example MX) -> NODATA (not wildcard!)
    let r_nodata = engine.resolve(
        &make_query("www.sec.example", RecordType::MX, true, None),
        ctx,
    );
    assert_eq!(r_nodata.header.rcode, RCode::NoError);
    assert!(r_nodata.answers.is_empty());
    verify_nsec_denial_with_rrsigs(
        &zone_name,
        &name("www.sec.example"),
        &DenialProofKind::NoData {
            qtype: RecordType::MX,
        },
        &r_nodata.authorities,
        &zsk_dnskey,
        ctx.now_unix,
    )
    .expect("exact owner NODATA NSEC verifies");

    // 8. Empty Non-Terminal (`ent.sec.example`) -> NODATA
    let r_ent = engine.resolve(
        &make_query("ent.sec.example", RecordType::A, true, None),
        ctx,
    );
    assert_eq!(r_ent.header.rcode, RCode::NoError);
    assert!(r_ent.answers.is_empty());
    verify_nsec_denial_with_rrsigs(
        &zone_name,
        &name("ent.sec.example"),
        &DenialProofKind::NoData {
            qtype: RecordType::A,
        },
        &r_ent.authorities,
        &zsk_dnskey,
        ctx.now_unix,
    )
    .expect("ENT NODATA NSEC verifies");

    // 9. Non-existent domain -> NXDOMAIN with white-lie NSEC + wildcard non-existence
    let r_nx = engine.resolve(
        &make_query("doesnotexist.sec.example", RecordType::A, true, None),
        ctx,
    );
    assert_eq!(r_nx.header.rcode, RCode::NxDomain);
    verify_nsec_denial_with_rrsigs(
        &zone_name,
        &name("doesnotexist.sec.example"),
        &DenialProofKind::NxDomain {
            closest_encloser: Some(zone_name.clone()),
        },
        &r_nx.authorities,
        &zsk_dnskey,
        ctx.now_unix,
    )
    .expect("NXDOMAIN white-lie NSEC verifies");

    // 10. Non-apex CNAME chasing returns both CNAME and target A with independent RRSIGs
    let r_cname = engine.resolve(
        &make_query("alias.sec.example", RecordType::A, true, None),
        ctx,
    );
    assert_eq!(r_cname.header.rcode, RCode::NoError);
    assert!(r_cname.answers.iter().any(|r| r.rtype == RecordType::CNAME));
    assert!(r_cname.answers.iter().any(|r| r.rtype == RecordType::A));
}

fn current_now_for_test(_engine: &AuthoritativeEngine) -> u32 {
    u32::try_from(nozdormu_dns_gslb::current_unix_secs()).unwrap_or(TEST_NOW)
}

#[test]
fn validates_cname_coexistence_and_transactional_deltas() {
    let geo = Arc::new(GeoEngine::new());
    let engine = AuthoritativeEngine::new(geo);
    engine
        .upsert_zone(base_zone("z1", "delta.test", false))
        .expect("zone");
    engine
        .upsert_record(make_record(
            "r-a",
            "z1",
            "www",
            60,
            DnsRecordData::A(Ipv4Addr::new(192, 0, 2, 1)),
        ))
        .expect("A record");

    // Adding CNAME on same non-apex owner must fail and leave snapshot intact
    let err = engine
        .upsert_record(make_record(
            "r-cname",
            "z1",
            "www",
            60,
            DnsRecordData::CNAME("other.delta.test".to_owned()),
        ))
        .expect_err("CNAME coexistence rejected");
    assert!(matches!(err, GslbError::CnameCoexistence { .. }));

    // Existing A record still works
    let ctx = QueryContext::with_time(IpAddr::V4(Ipv4Addr::LOCALHOST), TEST_NOW);
    let r = engine.resolve(
        &make_query("www.delta.test", RecordType::A, false, None),
        ctx,
    );
    assert_eq!(r.answers[0].rdata, RData::A(Ipv4Addr::new(192, 0, 2, 1)));

    // Apply valid delta events
    engine
        .apply_delta_events(&[DnsRevisionEvent {
            revision: Revision::new(2),
            timestamp_ms: 1000,
            op: DnsConfigDeltaOp::UpsertRecord(Box::new(make_record(
                "r-txt",
                "z1",
                "info",
                60,
                DnsRecordData::TXT(vec!["hello".to_owned()]),
            ))),
        }])
        .expect("delta rev 2");
    assert_eq!(engine.revision(), Revision::new(2));

    // Revision regression must fail
    let reg = engine
        .apply_delta_events(&[DnsRevisionEvent {
            revision: Revision::new(2),
            timestamp_ms: 1001,
            op: DnsConfigDeltaOp::DeleteRecord(DnsRecordId::new("r-txt")),
        }])
        .expect_err("regression rejected");
    assert!(matches!(reg, GslbError::RevisionRegression { .. }));

    // Unknown zone returns REFUSED
    let ref_resp = engine.resolve(
        &make_query("unknown.other", RecordType::A, false, None),
        ctx,
    );
    assert_eq!(ref_resp.header.rcode, RCode::Refused);
}

#[tokio::test]
async fn active_vip_prober_removes_failed_listener_and_recovers() {
    let listener1 = TcpListener::bind("127.0.0.1:0").await.expect("bind 1");
    let port1 = listener1.local_addr().expect("addr1").port();
    let listener2 = TcpListener::bind("127.0.0.1:0").await.expect("bind 2");
    let _port2 = listener2.local_addr().expect("addr2").port();

    let mut ep1 = make_endpoint(
        "ep-1",
        Some(Ipv4Addr::LOCALHOST),
        None,
        None,
        None,
        0.0,
        0.0,
        vec![],
        vec![],
    );
    ep1.probe_port = Some(port1);
    ep1.weight = 200; // Normally preferred when both healthy

    let mut ep2 = make_endpoint(
        "ep-2",
        Some(Ipv4Addr::new(127, 0, 0, 2)),
        None,
        None,
        None,
        0.0,
        0.0,
        vec![],
        vec![],
    );
    // For local probe test, bind ep2's real address to 127.0.0.1? Wait: ep2 has 127.0.0.2!
    // Linux loopback 127.0.0.0/8 accepts connections to 127.0.0.2 when listener2 is on 127.0.0.1?
    // No, listener2 is on 127.0.0.1:port2! So keep ep2 on 127.0.0.1 with port2 OR bind listener2 on 127.0.0.2:0.
    // Let's check: use distinct loopback IPs 127.0.0.1 and 127.0.0.2 bound directly!
    drop(listener2);
    let listener2 = TcpListener::bind("127.0.0.2:0")
        .await
        .expect("bind 2 on 127.0.0.2");
    let port2 = listener2.local_addr().expect("addr2").port();
    ep2.probe_port = Some(port2);
    ep2.weight = 100;

    let pool = GslbPoolConfig {
        id: GslbPoolId::new("probe-pool"),
        tenant_id: TenantId::new("tenant-1"),
        endpoints: vec![ep1, ep2],
        backup_pool_id: None,
        max_answers: 1,
        ttl_secs: 30,
        overload_threshold_bps: 9000,
        error_5xx_threshold_bps: 1000,
        health_check: HealthCheckConfig {
            enabled: true,
            path: "/healthz".to_owned(),
            interval_secs: 1,
            timeout_secs: 1,
            unhealthy_threshold: 2,
            healthy_threshold: 2,
            expected_statuses: vec![200],
        },
        fail_open: false,
    };

    let engine = Arc::new(
        AuthoritativeEngine::from_snapshot(
            Arc::new(GeoEngine::new()),
            DnsClusterSnapshot {
                revision: Revision::new(1),
                zones: vec![base_zone("z1", "probe.test", false)],
                records: vec![make_record(
                    "r1",
                    "z1",
                    "vip",
                    30,
                    DnsRecordData::GslbPool {
                        pool_id: GslbPoolId::new("probe-pool"),
                        synthesize_https: false,
                        https_alpn: Vec::new(),
                        https_port: None,
                    },
                )],
                gslb_pools: vec![pool],
                dnssec_keys: Vec::new(),
                geo_overrides: Vec::new(),
                health: None,
            },
        )
        .expect("engine"),
    );

    let prober = engine.create_vip_prober(ActiveVipProberConfig {
        interval_override: Some(Duration::from_millis(20)),
        timeout_override: Some(Duration::from_millis(200)),
    });

    let ctx = QueryContext::with_time(IpAddr::V4(Ipv4Addr::new(198, 51, 100, 1)), TEST_NOW);

    // Both healthy -> ep-1 (weight 200) is chosen
    prober.probe_once().await;
    assert!(
        engine
            .prober_health()
            .is_healthy(&GslbPoolId::new("probe-pool"), "ep-1")
    );
    assert!(
        engine
            .prober_health()
            .is_healthy(&GslbPoolId::new("probe-pool"), "ep-2")
    );
    let r_both = engine.resolve(
        &make_query("vip.probe.test", RecordType::A, false, None),
        ctx,
    );
    assert_eq!(r_both.answers[0].rdata, RData::A(Ipv4Addr::LOCALHOST));

    // Drop listener1 -> 2 failed probes -> ep-1 evicted, traffic routes to ep-2 (127.0.0.2)
    drop(listener1);
    prober.probe_once().await;
    assert!(
        engine
            .prober_health()
            .is_healthy(&GslbPoolId::new("probe-pool"), "ep-1")
    );
    prober.probe_once().await;
    assert!(
        !engine
            .prober_health()
            .is_healthy(&GslbPoolId::new("probe-pool"), "ep-1")
    );
    let r_failover = engine.resolve(
        &make_query("vip.probe.test", RecordType::A, false, None),
        ctx,
    );
    assert_eq!(
        r_failover.answers[0].rdata,
        RData::A(Ipv4Addr::new(127, 0, 0, 2))
    );

    // Re-bind listener1 on same address -> 2 successful probes via background task -> recovers!
    let _rebound1 = TcpListener::bind(("127.0.0.1", port1))
        .await
        .expect("rebind listener1");
    let (tx, rx) = watch::channel(false);
    let handle = engine.spawn_vip_prober(
        ActiveVipProberConfig {
            interval_override: Some(Duration::from_millis(20)),
            timeout_override: Some(Duration::from_millis(200)),
        },
        rx,
    );

    tokio::time::timeout(Duration::from_secs(2), async {
        loop {
            if engine
                .prober_health()
                .is_healthy(&GslbPoolId::new("probe-pool"), "ep-1")
            {
                break;
            }
            tokio::time::sleep(Duration::from_millis(15)).await;
        }
    })
    .await
    .expect("ep-1 recovered within timeout");

    let r_recovered = engine.resolve(
        &make_query("vip.probe.test", RecordType::A, false, None),
        ctx,
    );
    assert_eq!(r_recovered.answers[0].rdata, RData::A(Ipv4Addr::LOCALHOST));

    let _ = tx.send(true);
    handle.await.expect("prober shutdown cleanly");
}

#[test]
fn alias_loop_returns_servfail_and_longest_zone_suffix_and_acme_dnssec() {
    let geo = build_test_geo_engine();
    let (ksk_mat, zsk_mat) = generate_zone_key_materials("z-parent");
    let zsk_dnskey = DnsKeyData::decode(&zsk_mat.dnskey_rdata).expect("zsk");

    let snapshot = DnsClusterSnapshot {
        revision: Revision::new(1),
        zones: vec![
            base_zone("z-parent", "corp.test", true),
            base_zone("z-child", "sub.corp.test", false),
        ],
        records: vec![
            make_record(
                "r-loop-a",
                "z-child",
                "a",
                60,
                DnsRecordData::Alias {
                    target_name: Some("b.sub.corp.test".to_owned()),
                    gslb_pool_id: None,
                },
            ),
            make_record(
                "r-loop-b",
                "z-child",
                "b",
                60,
                DnsRecordData::Alias {
                    target_name: Some("a.sub.corp.test".to_owned()),
                    gslb_pool_id: None,
                },
            ),
            make_record(
                "r-child-www",
                "z-child",
                "www",
                60,
                DnsRecordData::A(Ipv4Addr::new(192, 0, 2, 111)),
            ),
            DnsRecordConfig {
                id: DnsRecordId::new("r-view-ct"),
                zone_id: DnsZoneId::new("z-parent"),
                tenant_id: TenantId::new("tenant-1"),
                name: "view".to_owned(),
                ttl: 60,
                geo_view: None,
                asn_filter: vec![4134],
                enabled: true,
                data: DnsRecordData::A(Ipv4Addr::new(10, 0, 0, 1)),
            },
            DnsRecordConfig {
                id: DnsRecordId::new("r-view-default"),
                zone_id: DnsZoneId::new("z-parent"),
                tenant_id: TenantId::new("tenant-1"),
                name: "view".to_owned(),
                ttl: 60,
                geo_view: None,
                asn_filter: Vec::new(),
                enabled: true,
                data: DnsRecordData::A(Ipv4Addr::new(10, 0, 0, 254)),
            },
        ],
        gslb_pools: Vec::new(),
        dnssec_keys: vec![ksk_mat, zsk_mat],
        geo_overrides: Vec::new(),
        health: None,
    };

    let engine = AuthoritativeEngine::from_snapshot(geo, snapshot).expect("engine");
    let now = current_now_for_test(&engine);
    let ctx_ct = QueryContext::with_time(IpAddr::V4(Ipv4Addr::new(1, 2, 4, 5)), now);
    let ctx_other = QueryContext::with_time(IpAddr::V4(Ipv4Addr::new(198, 51, 100, 5)), now);

    // 1. Alias cycle returns ServFail
    let r_loop = engine.resolve(
        &make_query("a.sub.corp.test", RecordType::A, false, None),
        ctx_other,
    );
    assert_eq!(r_loop.header.rcode, RCode::ServFail);

    // 2. Child zone longest-suffix match works for SOA and A
    let r_soa = engine.resolve(
        &make_query("sub.corp.test", RecordType::SOA, false, None),
        ctx_other,
    );
    assert_eq!(r_soa.header.rcode, RCode::NoError);
    assert_eq!(r_soa.answers[0].rtype, RecordType::SOA);
    let r_child_a = engine.resolve(
        &make_query("www.sub.corp.test", RecordType::A, false, None),
        ctx_other,
    );
    assert_eq!(
        r_child_a.answers[0].rdata,
        RData::A(Ipv4Addr::new(192, 0, 2, 111))
    );

    // 3. Record-level ASN filter split-horizon (and geo-matched NODATA ECS scope)
    let r_ct = engine.resolve(
        &make_query("view.corp.test", RecordType::A, false, None),
        ctx_ct,
    );
    assert_eq!(r_ct.answers[0].rdata, RData::A(Ipv4Addr::new(10, 0, 0, 1)));
    let r_def = engine.resolve(
        &make_query("view.corp.test", RecordType::A, false, None),
        ctx_other,
    );
    assert_eq!(
        r_def.answers[0].rdata,
        RData::A(Ipv4Addr::new(10, 0, 0, 254))
    );
    let ecs_ct = ClientSubnet::new(IpAddr::V4(Ipv4Addr::new(1, 2, 4, 5)), 28, 0).expect("ecs");
    let r_ct_nodata = engine.resolve(
        &make_query("view.corp.test", RecordType::AAAA, false, Some(ecs_ct)),
        ctx_other,
    );
    assert_eq!(r_ct_nodata.header.rcode, RCode::NoError);
    assert!(r_ct_nodata.answers.is_empty());
    assert_eq!(
        r_ct_nodata
            .client_subnet()
            .expect("geo-matched NODATA preserves ECS")
            .scope_prefix_len,
        24
    );

    // 4. ACME TXT overlay in DNSSEC-enabled zone signs TXT with ZSK
    engine
        .upsert_acme_challenge_at(
            Dns01ChallengeLease {
                challenge_id: "ch-sec".to_owned(),
                fqdn: "_acme-challenge.corp.test".to_owned(),
                txt_value: "signed-acme-token".to_owned(),
                ttl_secs: 60,
            },
            u64::from(now),
        )
        .expect("acme lease");
    let r_acme = engine.resolve(
        &make_query("_acme-challenge.corp.test", RecordType::TXT, true, None),
        ctx_other,
    );
    let txt_rrs: Vec<DnsRecord> = r_acme
        .answers
        .iter()
        .filter(|r| r.rtype == RecordType::TXT)
        .cloned()
        .collect();
    let RData::RRSIG(txt_sig) = &r_acme
        .answers
        .iter()
        .find(|r| r.rtype == RecordType::RRSIG)
        .expect("RRSIG(TXT)")
        .rdata
    else {
        panic!("expected RRSIG");
    };
    verify_rrsig_with_dnskey(
        &name("_acme-challenge.corp.test"),
        txt_sig,
        &txt_rrs,
        &zsk_dnskey,
        now,
    )
    .expect("ACME TXT RRSIG verifies");
}

#[test]
fn multi_hop_alias_and_cname_propagate_servfail_from_fail_open_false_pool() {
    let pool = GslbPoolConfig {
        id: GslbPoolId::new("down-pool"),
        tenant_id: TenantId::new("tenant-1"),
        endpoints: vec![make_endpoint(
            "ep-down",
            Some(Ipv4Addr::new(192, 0, 2, 1)),
            None,
            None,
            None,
            0.0,
            0.0,
            vec![],
            vec![],
        )],
        backup_pool_id: None,
        max_answers: 1,
        ttl_secs: 30,
        overload_threshold_bps: 9000,
        error_5xx_threshold_bps: 1000,
        health_check: HealthCheckConfig::default(),
        fail_open: false,
    };

    let engine = AuthoritativeEngine::from_snapshot(
        Arc::new(GeoEngine::new()),
        DnsClusterSnapshot {
            revision: Revision::new(1),
            zones: vec![base_zone("z1", "prop2.test", false)],
            records: vec![
                make_record(
                    "r-pool",
                    "z1",
                    "poolhost",
                    30,
                    DnsRecordData::GslbPool {
                        pool_id: GslbPoolId::new("down-pool"),
                        synthesize_https: false,
                        https_alpn: vec![],
                        https_port: None,
                    },
                ),
                make_record(
                    "r-alias-mid",
                    "z1",
                    "mid",
                    30,
                    DnsRecordData::Alias {
                        target_name: Some("poolhost.prop2.test".to_owned()),
                        gslb_pool_id: None,
                    },
                ),
                make_record(
                    "r-alias-apex",
                    "z1",
                    "@",
                    30,
                    DnsRecordData::Alias {
                        target_name: Some("mid.prop2.test".to_owned()),
                        gslb_pool_id: None,
                    },
                ),
                make_record(
                    "r-cname",
                    "z1",
                    "cn",
                    30,
                    DnsRecordData::CNAME("poolhost.prop2.test".to_owned()),
                ),
            ],
            gslb_pools: vec![pool],
            dnssec_keys: vec![],
            geo_overrides: vec![],
            health: Some(GslbHealthSnapshot {
                timestamp_ms: 100,
                endpoints: vec![GslbEndpointHealth {
                    pool_id: GslbPoolId::new("down-pool"),
                    endpoint_id: "ep-down".to_owned(),
                    node_id: None,
                    healthy: false,
                    active_conns: 0,
                    max_conns: 1000,
                    error_5xx_rate_bps: 0,
                    rtt_ms: 0,
                }],
            }),
        },
    )
    .expect("engine");

    let ctx = QueryContext::with_time(IpAddr::V4(Ipv4Addr::new(198, 51, 100, 1)), TEST_NOW);

    // Multi-hop ALIAS -> ALIAS -> fail_open=false pool -> ServFail
    let r_alias = engine.resolve(&make_query("prop2.test", RecordType::A, false, None), ctx);
    assert_eq!(r_alias.header.rcode, RCode::ServFail);

    // CNAME -> fail_open=false pool -> ServFail
    let r_cname = engine.resolve(
        &make_query("cn.prop2.test", RecordType::A, false, None),
        ctx,
    );
    assert_eq!(r_cname.header.rcode, RCode::ServFail);
}
