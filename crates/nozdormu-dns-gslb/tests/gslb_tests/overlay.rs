use super::{TEST_NOW, base_zone, make_query, make_record, name};
use nozdormu_dns_geo::GeoEngine;
use nozdormu_dns_gslb::{AuthoritativeEngine, QueryContext};
use nozdormu_dns_wire::{RCode, RData, RecordType};
use nozdormu_proto::{Dns01ChallengeLease, DnsRecordData};
use std::{
    net::{IpAddr, Ipv4Addr},
    sync::Arc,
};

#[test]
fn delegated_txt_includes_each_live_proof_at_the_terminal_owner() {
    let engine = AuthoritativeEngine::new(Arc::new(GeoEngine::new()));
    engine
        .upsert_zone(base_zone("a", "resolver.test", false))
        .unwrap();
    engine
        .upsert_zone(base_zone("b", "proof.test", false))
        .unwrap();
    for (zone, owner, target) in [
        ("a", "_acme-challenge", "intermediate.proof.test."),
        ("b", "intermediate", "_acme-challenge.proof.test."),
    ] {
        engine
            .upsert_record(make_record(
                zone,
                zone,
                owner,
                120,
                DnsRecordData::CNAME(target.into()),
            ))
            .unwrap();
    }
    let terminal = "_acme-challenge.proof.test.";
    let query = make_query(
        "_acme-challenge.resolver.test",
        RecordType::TXT,
        false,
        None,
    );
    let lookup = |age| {
        engine.resolve(
            &query,
            QueryContext::with_time(Ipv4Addr::LOCALHOST.into(), TEST_NOW + age),
        )
    };
    assert_eq!(lookup(0).answers.len(), 2);
    for (id, ttl) in [("apex", 90), ("wildcard", 60)] {
        engine
            .upsert_acme_challenge_at(
                Dns01ChallengeLease {
                    challenge_id: id.into(),
                    fqdn: terminal.into(),
                    txt_value: id.into(),
                    ttl_secs: ttl,
                },
                u64::from(TEST_NOW),
            )
            .unwrap();
    }
    let response = lookup(10);
    assert_eq!(response.answers.len(), 4);
    assert!(
        response.answers[2..]
            .iter()
            .all(|rr| rr.rtype == RecordType::TXT && rr.name == name(terminal) && rr.ttl == 50)
    );
    assert_eq!(lookup(60).answers[2].rdata, RData::txt_from_str("apex"));
    assert!(engine.remove_acme_challenge("apex"));
    assert_eq!(lookup(61).answers.len(), 2);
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

    let r_nodata = engine.resolve(
        &make_query("_acme-challenge.acme.test", RecordType::A, false, None),
        QueryContext::with_time(ip, TEST_NOW + 10),
    );
    assert_eq!(r_nodata.header.rcode, RCode::NoError);
    assert!(r_nodata.answers.is_empty());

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

    let r_expired = engine.resolve(
        &make_query("_acme-challenge.acme.test", RecordType::TXT, false, None),
        QueryContext::with_time(ip, TEST_NOW + 60),
    );
    assert_eq!(r_expired.header.rcode, RCode::NxDomain);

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
