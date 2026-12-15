#![forbid(unsafe_code)]
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::too_many_lines,
    clippy::assert_is_empty
)]
//! Gate 2 Orthogonal Challenger adversarial probes for `nozdormu-dns-gslb`.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::str::FromStr;
use std::sync::Arc;

use nozdormu_dns_dnssec::{
    DNSKEY_FLAGS_KSK, DNSKEY_FLAGS_ZSK, DNSSEC_ALG_ECDSAP256SHA256, DenialProofKind, DnssecKeyPair,
    compute_key_tag, dnskey_wire_rdata, verify_nsec_denial_with_rrsigs,
};
use nozdormu_dns_geo::GeoEngine;
use nozdormu_dns_gslb::{AuthoritativeEngine, MAX_ALIAS_HOPS, QueryContext};
use nozdormu_dns_wire::{
    ClientSubnet, DnsKeyData, DnsMessage, DnsName, DnsQuestion, Edns0Opt, EdnsOption, RCode, RData,
    RecordType,
};
use nozdormu_proto::{
    DnsClusterSnapshot, DnsRecordConfig, DnsRecordData, DnsRecordId, DnsZoneConfig, DnsZoneId,
    EdgeDnssecKeyMaterial, GslbEndpoint, GslbEndpointHealth, GslbHealthSnapshot, GslbPoolConfig,
    GslbPoolId, HealthCheckConfig, Revision, SecretBytes, TenantId,
};

const NOW: u32 = 1_750_000_000;

fn name(s: &str) -> DnsName {
    DnsName::from_str(s).expect("valid DnsName")
}

fn make_query(
    qname: &str,
    qtype: RecordType,
    do_bit: bool,
    ecs: Option<ClientSubnet>,
) -> DnsMessage {
    let mut msg = DnsMessage::new_query(0x3141, DnsQuestion::new(name(qname), qtype));
    if do_bit || ecs.is_some() {
        let mut opt = Edns0Opt::new(1232, do_bit);
        if let Some(sub) = ecs {
            opt.options.push(EdnsOption::ClientSubnet(sub));
        }
        msg.edns = Some(opt);
    }
    msg
}

fn zone_cfg(id: &str, origin: &str, dnssec_enabled: bool) -> DnsZoneConfig {
    DnsZoneConfig {
        id: DnsZoneId::new(id),
        tenant_id: TenantId::new("t1"),
        origin: origin.to_owned(),
        primary_ns: format!("ns1.{origin}"),
        admin_mbox: format!("hostmaster.{origin}"),
        soa_serial: 2_026_121_501,
        refresh_secs: 3600,
        retry_secs: 600,
        expire_secs: 604_800,
        minimum_ttl_secs: 300,
        ns_records: vec![format!("ns1.{origin}")],
        dnssec_enabled,
        enabled: true,
    }
}

fn rec_cfg(
    id: &str,
    zone_id: &str,
    rec_name: &str,
    ttl: u32,
    data: DnsRecordData,
) -> DnsRecordConfig {
    DnsRecordConfig {
        id: DnsRecordId::new(id),
        zone_id: DnsZoneId::new(zone_id),
        tenant_id: TenantId::new("t1"),
        name: rec_name.to_owned(),
        ttl,
        geo_view: None,
        asn_filter: Vec::new(),
        enabled: true,
        data,
    }
}

fn gen_keys(zone_id: &str) -> (EdgeDnssecKeyMaterial, EdgeDnssecKeyMaterial, DnsKeyData) {
    let zid = DnsZoneId::new(zone_id);
    let ksk = DnssecKeyPair::generate().expect("ksk");
    let zsk = DnssecKeyPair::generate().expect("zsk");
    let ksk_dk = ksk.to_dnskey(DNSKEY_FLAGS_KSK).expect("ksk dk");
    let zsk_dk = zsk.to_dnskey(DNSKEY_FLAGS_ZSK).expect("zsk dk");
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
    (ksk_mat, zsk_mat, zsk_dk)
}

fn ep(id: &str, v4: Option<Ipv4Addr>, v6: Option<Ipv6Addr>, max_conns: u64) -> GslbEndpoint {
    GslbEndpoint {
        id: id.to_owned(),
        ipv4: v4,
        ipv6: v6,
        node_id: None,
        country: Some("CN".to_owned()),
        region: Some("BJ".to_owned()),
        lat_e7: 399_042_000,
        lon_e7: 1_164_074_000,
        asns: vec![],
        isp_tags: vec![],
        weight: 100,
        max_conns,
        probe_port: None,
        probe_tls: false,
        enabled: true,
    }
}

#[test]
fn probe_single_stack_pool_ecs_nodata_and_zone_apex_ds_dnssec_nodata() {
    let (ksk, zsk, zsk_dk) = gen_keys("z1");
    let v4_primary = GslbPoolConfig {
        id: GslbPoolId::new("v4-only"),
        tenant_id: TenantId::new("t1"),
        endpoints: vec![ep("ep-v4", Some(Ipv4Addr::new(192, 0, 2, 10)), None, 1000)],
        backup_pool_id: Some(GslbPoolId::new("dual-backup")),
        max_answers: 1,
        ttl_secs: 30,
        overload_threshold_bps: 9000,
        error_5xx_threshold_bps: 1000,
        health_check: HealthCheckConfig::default(),
        fail_open: true,
    };
    let dual_backup = GslbPoolConfig {
        id: GslbPoolId::new("dual-backup"),
        tenant_id: TenantId::new("t1"),
        endpoints: vec![ep(
            "ep-bk",
            Some(Ipv4Addr::new(198, 51, 100, 10)),
            Some("2001:db8:99::1".parse().expect("v6")),
            1000,
        )],
        backup_pool_id: None,
        max_answers: 1,
        ttl_secs: 30,
        overload_threshold_bps: 9000,
        error_5xx_threshold_bps: 1000,
        health_check: HealthCheckConfig::default(),
        fail_open: true,
    };
    let v6_only = GslbPoolConfig {
        id: GslbPoolId::new("v6-only"),
        tenant_id: TenantId::new("t1"),
        endpoints: vec![ep(
            "ep-v6",
            None,
            Some("2001:db8:1::1".parse().expect("v6")),
            1000,
        )],
        backup_pool_id: Some(GslbPoolId::new("dual-backup")),
        max_answers: 1,
        ttl_secs: 30,
        overload_threshold_bps: 9000,
        error_5xx_threshold_bps: 1000,
        health_check: HealthCheckConfig::default(),
        fail_open: true,
    };

    let engine = AuthoritativeEngine::from_snapshot(
        Arc::new(GeoEngine::new()),
        DnsClusterSnapshot {
            revision: Revision::new(1),
            zones: vec![zone_cfg("z1", "probe.test", true)],
            records: vec![
                rec_cfg(
                    "r-v4",
                    "z1",
                    "v4host",
                    60,
                    DnsRecordData::GslbPool {
                        pool_id: GslbPoolId::new("v4-only"),
                        synthesize_https: true,
                        https_alpn: vec!["h3".to_owned()],
                        https_port: None,
                    },
                ),
                rec_cfg(
                    "r-v6",
                    "z1",
                    "v6host",
                    60,
                    DnsRecordData::GslbPool {
                        pool_id: GslbPoolId::new("v6-only"),
                        synthesize_https: false,
                        https_alpn: vec![],
                        https_port: None,
                    },
                ),
            ],
            gslb_pools: vec![v4_primary, dual_backup, v6_only],
            dnssec_keys: vec![ksk, zsk],
            geo_overrides: vec![],
            health: None,
        },
    )
    .expect("engine");

    let ctx = QueryContext::with_time(IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8)), NOW);
    let ecs = ClientSubnet::new(IpAddr::V4(Ipv4Addr::new(203, 0, 113, 5)), 24, 0).expect("ecs");

    // 1. Single-stack IPv4 pool + AAAA query + ECS + DO=1 -> NODATA with ECS scope=0 & signed NSEC
    let r_aaaa = engine.resolve(
        &make_query("v4host.probe.test", RecordType::AAAA, true, Some(ecs)),
        ctx,
    );
    assert_eq!(r_aaaa.header.rcode, RCode::NoError);
    assert!(r_aaaa.answers.is_empty());
    assert_eq!(r_aaaa.client_subnet().expect("ecs").scope_prefix_len, 0);
    verify_nsec_denial_with_rrsigs(
        &name("probe.test."),
        &name("v4host.probe.test."),
        &DenialProofKind::NoData {
            qtype: RecordType::AAAA,
        },
        &r_aaaa.authorities,
        &zsk_dk,
        NOW,
    )
    .expect("v4-only AAAA NODATA NSEC verifies");

    // 2. Single-stack IPv6 pool + A query + ECS -> NODATA with ECS scope=0 (no backup/fail-open)
    let r_a = engine.resolve(
        &make_query("v6host.probe.test", RecordType::A, true, Some(ecs)),
        ctx,
    );
    assert_eq!(r_a.header.rcode, RCode::NoError);
    assert!(r_a.answers.is_empty());
    assert_eq!(r_a.client_subnet().expect("ecs").scope_prefix_len, 0);
    assert_eq!(engine.metrics().snapshot().gslb_backup_fallback_total, 0);
    assert_eq!(engine.metrics().snapshot().gslb_fail_open_total, 0);

    // 3. Zone Apex `qtype == DS` with DNSSEC enabled MUST return NODATA + valid NSEC (no DS)
    let r_ds = engine.resolve(&make_query("probe.test", RecordType::DS, true, None), ctx);
    assert_eq!(r_ds.header.rcode, RCode::NoError);
    assert!(r_ds.answers.is_empty());
    verify_nsec_denial_with_rrsigs(
        &name("probe.test."),
        &name("probe.test."),
        &DenialProofKind::NoData {
            qtype: RecordType::DS,
        },
        &r_ds.authorities,
        &zsk_dk,
        NOW,
    )
    .expect("Zone Apex DS NODATA NSEC verifies");
}

#[test]
fn probe_alias_8_hop_boundary_9_hop_overflow_and_loops_return_servfail() {
    assert_eq!(MAX_ALIAS_HOPS, 8);
    let mut records = vec![rec_cfg(
        "r-target",
        "z1",
        "target",
        60,
        DnsRecordData::A(Ipv4Addr::new(192, 0, 2, 77)),
    )];

    // Chain: h9 -> h8 -> h7 -> h6 -> h5 -> h4 -> h3 -> h2 -> h1 -> target
    // Querying `h8` traverses h7..h1..target = 8 hops (MAX_ALIAS_HOPS) -> succeeds!
    // Querying `h9` traverses h8..h1..target = 9 hops (> MAX_ALIAS_HOPS) -> ServFail!
    records.push(rec_cfg(
        "r-h1",
        "z1",
        "h1",
        60,
        DnsRecordData::Alias {
            target_name: Some("target.alias.test".to_owned()),
            gslb_pool_id: None,
        },
    ));
    for hop in 2..=9usize {
        records.push(rec_cfg(
            &format!("r-h{hop}"),
            "z1",
            &format!("h{hop}"),
            60,
            DnsRecordData::Alias {
                target_name: Some(format!("h{}.alias.test", hop - 1)),
                gslb_pool_id: None,
            },
        ));
    }

    // Self-loop and 2-node/3-node loops
    records.push(rec_cfg(
        "r-self",
        "z1",
        "self",
        60,
        DnsRecordData::Alias {
            target_name: Some("self.alias.test".to_owned()),
            gslb_pool_id: None,
        },
    ));
    records.push(rec_cfg(
        "r-la",
        "z1",
        "la",
        60,
        DnsRecordData::Alias {
            target_name: Some("lb.alias.test".to_owned()),
            gslb_pool_id: None,
        },
    ));
    records.push(rec_cfg(
        "r-lb",
        "z1",
        "lb",
        60,
        DnsRecordData::Alias {
            target_name: Some("la.alias.test".to_owned()),
            gslb_pool_id: None,
        },
    ));
    records.push(rec_cfg(
        "r-c1",
        "z1",
        "c1",
        60,
        DnsRecordData::Alias {
            target_name: Some("c2.alias.test".to_owned()),
            gslb_pool_id: None,
        },
    ));
    records.push(rec_cfg(
        "r-c2",
        "z1",
        "c2",
        60,
        DnsRecordData::CNAME("c3.alias.test".to_owned()),
    ));
    records.push(rec_cfg(
        "r-c3",
        "z1",
        "c3",
        60,
        DnsRecordData::Alias {
            target_name: Some("c1.alias.test".to_owned()),
            gslb_pool_id: None,
        },
    ));

    let engine = AuthoritativeEngine::from_snapshot(
        Arc::new(GeoEngine::new()),
        DnsClusterSnapshot {
            revision: Revision::new(1),
            zones: vec![zone_cfg("z1", "alias.test", false)],
            records,
            gslb_pools: vec![],
            dnssec_keys: vec![],
            geo_overrides: vec![],
            health: None,
        },
    )
    .expect("engine");

    let ctx = QueryContext::with_time(IpAddr::V4(Ipv4Addr::new(198, 51, 100, 1)), NOW);

    // 8 hops succeeds
    let r8 = engine.resolve(
        &make_query("h8.alias.test", RecordType::A, false, None),
        ctx,
    );
    assert_eq!(r8.header.rcode, RCode::NoError);
    assert_eq!(r8.answers.len(), 1);
    assert_eq!(r8.answers[0].name, name("h8.alias.test."));
    assert_eq!(r8.answers[0].rdata, RData::A(Ipv4Addr::new(192, 0, 2, 77)));

    // 9 hops -> ServFail
    let r9 = engine.resolve(
        &make_query("h9.alias.test", RecordType::A, false, None),
        ctx,
    );
    assert_eq!(r9.header.rcode, RCode::ServFail);

    // Loops -> ServFail
    for loop_host in ["self.alias.test", "la.alias.test", "c1.alias.test"] {
        let rl = engine.resolve(&make_query(loop_host, RecordType::A, false, None), ctx);
        assert_eq!(
            rl.header.rcode,
            RCode::ServFail,
            "{loop_host} loop must return ServFail"
        );
    }
}

#[test]
fn probe_integer_bps_circuit_breaker_exact_8999_vs_9000_and_fail_open_false_servfail() {
    let pool = GslbPoolConfig {
        id: GslbPoolId::new("strict-pool"),
        tenant_id: TenantId::new("t1"),
        endpoints: vec![ep("ep-1", Some(Ipv4Addr::new(192, 0, 2, 55)), None, 10_000)],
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
            zones: vec![zone_cfg("z1", "cb.test", false)],
            records: vec![rec_cfg(
                "r-app",
                "z1",
                "app",
                30,
                DnsRecordData::GslbPool {
                    pool_id: GslbPoolId::new("strict-pool"),
                    synthesize_https: false,
                    https_alpn: vec![],
                    https_port: None,
                },
            )],
            gslb_pools: vec![pool],
            dnssec_keys: vec![],
            geo_overrides: vec![],
            health: None,
        },
    )
    .expect("engine");

    let ctx = QueryContext::with_time(IpAddr::V4(Ipv4Addr::new(203, 0, 113, 1)), NOW);
    let q = make_query("app.cb.test", RecordType::A, false, None);

    // 1. 8999 / 10000 = 8999 bps -> strictly below 9000 bps threshold -> HEALTHY!
    engine.apply_health_snapshot(GslbHealthSnapshot {
        timestamp_ms: 100,
        endpoints: vec![GslbEndpointHealth {
            pool_id: GslbPoolId::new("strict-pool"),
            endpoint_id: "ep-1".to_owned(),
            node_id: None,
            healthy: true,
            active_conns: 8999,
            max_conns: 10_000,
            error_5xx_rate_bps: 999,
            rtt_ms: 5,
        }],
    });
    let ok_resp = engine.resolve(&q, ctx);
    assert_eq!(ok_resp.header.rcode, RCode::NoError);
    assert_eq!(ok_resp.answers.len(), 1);
    assert_eq!(
        ok_resp.answers[0].rdata,
        RData::A(Ipv4Addr::new(192, 0, 2, 55))
    );

    // 2. 9000 / 10000 = 9000 bps -> hits overload threshold (>= 9000) -> tripped -> fail_open=false -> ServFail!
    engine.apply_health_snapshot(GslbHealthSnapshot {
        timestamp_ms: 200,
        endpoints: vec![GslbEndpointHealth {
            pool_id: GslbPoolId::new("strict-pool"),
            endpoint_id: "ep-1".to_owned(),
            node_id: None,
            healthy: true,
            active_conns: 9000,
            max_conns: 10_000,
            error_5xx_rate_bps: 0,
            rtt_ms: 5,
        }],
    });
    let overload_resp = engine.resolve(&q, ctx);
    assert_eq!(overload_resp.header.rcode, RCode::ServFail);
    assert!(overload_resp.answers.is_empty());

    // 3. 5xx error threshold exact boundary: 1000 bps trips even when active_conns = 0
    engine.apply_health_snapshot(GslbHealthSnapshot {
        timestamp_ms: 300,
        endpoints: vec![GslbEndpointHealth {
            pool_id: GslbPoolId::new("strict-pool"),
            endpoint_id: "ep-1".to_owned(),
            node_id: None,
            healthy: true,
            active_conns: 0,
            max_conns: 10_000,
            error_5xx_rate_bps: 1000,
            rtt_ms: 5,
        }],
    });
    let err_5xx_resp = engine.resolve(&q, ctx);
    assert_eq!(err_5xx_resp.header.rcode, RCode::ServFail);
}

#[test]
fn probe_rfc4592_ent_returns_nodata_instead_of_wildcard_or_nxdomain() {
    let (ksk, zsk, zsk_dk) = gen_keys("z1");
    let engine = AuthoritativeEngine::from_snapshot(
        Arc::new(GeoEngine::new()),
        DnsClusterSnapshot {
            revision: Revision::new(1),
            zones: vec![zone_cfg("z1", "ent.test", true)],
            records: vec![
                // Broad wildcard `*.ent.test.` MUST NOT match ENT `deep.ent.test.` or `mid.deep.ent.test.`!
                rec_cfg(
                    "r-wc",
                    "z1",
                    "*",
                    60,
                    DnsRecordData::A(Ipv4Addr::new(192, 0, 2, 200)),
                ),
                // Deep descendant creating ENTs `deep.ent.test.` and `mid.deep.ent.test.`
                rec_cfg(
                    "r-leaf",
                    "z1",
                    "leaf.mid.deep",
                    60,
                    DnsRecordData::A(Ipv4Addr::new(192, 0, 2, 1)),
                ),
            ],
            gslb_pools: vec![],
            dnssec_keys: vec![ksk, zsk],
            geo_overrides: vec![],
            health: None,
        },
    )
    .expect("engine");

    let ctx = QueryContext::with_time(IpAddr::V4(Ipv4Addr::new(198, 51, 100, 1)), NOW);

    for ent in ["deep.ent.test", "mid.deep.ent.test"] {
        for rtype in [RecordType::A, RecordType::AAAA, RecordType::TXT] {
            let resp = engine.resolve(&make_query(ent, rtype, true, None), ctx);
            assert_eq!(
                resp.header.rcode,
                RCode::NoError,
                "ENT {ent} ({rtype}) must return NoError/NODATA, not NXDOMAIN"
            );
            assert!(
                resp.answers.is_empty(),
                "ENT {ent} ({rtype}) must not fall back to wildcard *.ent.test"
            );
            verify_nsec_denial_with_rrsigs(
                &name("ent.test."),
                &name(ent),
                &DenialProofKind::NoData { qtype: rtype },
                &resp.authorities,
                &zsk_dk,
                NOW,
            )
            .expect("ENT NODATA NSEC verifies");
        }
    }

    // Sibling under ENT `other.mid.deep.ent.test.` -> NXDOMAIN (closest encloser is `mid.deep.ent.test.`, NOT `*.ent.test.`)
    let nx_resp = engine.resolve(
        &make_query("other.mid.deep.ent.test", RecordType::A, true, None),
        ctx,
    );
    assert_eq!(nx_resp.header.rcode, RCode::NxDomain);
    verify_nsec_denial_with_rrsigs(
        &name("ent.test."),
        &name("other.mid.deep.ent.test."),
        &DenialProofKind::NxDomain {
            closest_encloser: Some(name("mid.deep.ent.test.")),
        },
        &nx_resp.authorities,
        &zsk_dk,
        NOW,
    )
    .expect("NXDOMAIN under ENT verifies");
}

#[test]
fn probe_alias_target_name_to_unhealthy_fail_open_false_pool_propagates_servfail() {
    let pool = GslbPoolConfig {
        id: GslbPoolId::new("down-pool"),
        tenant_id: TenantId::new("t1"),
        endpoints: vec![ep("ep-1", Some(Ipv4Addr::new(192, 0, 2, 1)), None, 1000)],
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
            zones: vec![zone_cfg("z1", "prop.test", false)],
            records: vec![
                rec_cfg(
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
                rec_cfg(
                    "r-alias-target",
                    "z1",
                    "@",
                    30,
                    DnsRecordData::Alias {
                        target_name: Some("poolhost.prop.test".to_owned()),
                        gslb_pool_id: None,
                    },
                ),
            ],
            gslb_pools: vec![pool],
            dnssec_keys: vec![],
            geo_overrides: vec![],
            health: Some(GslbHealthSnapshot {
                timestamp_ms: 100,
                endpoints: vec![GslbEndpointHealth {
                    pool_id: GslbPoolId::new("down-pool"),
                    endpoint_id: "ep-1".to_owned(),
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

    let ctx = QueryContext::with_time(IpAddr::V4(Ipv4Addr::new(198, 51, 100, 1)), NOW);
    let direct = engine.resolve(
        &make_query("poolhost.prop.test", RecordType::A, false, None),
        ctx,
    );
    assert_eq!(direct.header.rcode, RCode::ServFail);

    let via_alias = engine.resolve(&make_query("prop.test", RecordType::A, false, None), ctx);
    assert_eq!(
        via_alias.header.rcode,
        RCode::ServFail,
        "ALIAS target_name pointing to ServFail GSLB pool must propagate ServFail rather than returning NODATA"
    );
}
