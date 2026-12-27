#![forbid(unsafe_code)]
#![allow(clippy::unwrap_used, clippy::expect_used)]
//! Integration tests for `nozdormu-dns-dnssec`.

use std::net::{Ipv4Addr, Ipv6Addr};
use std::str::FromStr;

use nozdormu_dns_dnssec::{
    DNSKEY_FLAGS_KSK, DNSKEY_FLAGS_ZSK, DNSKEY_PROTOCOL, DNSSEC_ALG_ECDSAP256SHA256,
    DS_DIGEST_SHA256, DenialProofKind, DnssecError, DnssecKeyPair, RRSIG_CACHE_SHARDS,
    ShardedRrsigCache, ZoneSigningState, build_nodata_nsec, build_nxdomain_nsec,
    canonical_epsilon_successor, canonical_epsilon_successor_in_zone, canonical_predecessor,
    canonical_predecessor_in_zone, canonical_successor, canonical_successor_in_zone,
    compute_ds_data, compute_ds_sha256, compute_key_tag, compute_rrsig_labels,
    dnskey_rdata_from_public_key, dnskey_wire_rdata, nsec_covers_name, verify_ds_against_dnskey,
    verify_nsec_denial, verify_nsec_denial_with_rrsigs, verify_rrsig_with_dnskey,
};
use nozdormu_dns_wire::{
    DnsHeader, DnsMessage, DnsName, DnsQuestion, DnsRecord, DsData, Edns0Opt, RCode, RData,
    RecordType, decode_message, encode_message,
};

const TEST_NOW: u32 = 1_797_300_123;

fn name(s: &str) -> DnsName {
    DnsName::from_str(s).expect("valid domain name")
}

#[test]
fn keypair_generate_pkcs8_roundtrip_and_sec1_validation() {
    let ksk = DnssecKeyPair::generate().expect("generate KSK");
    let der = ksk.to_pkcs8_der().expect("export PKCS#8 DER");
    assert!(!der.is_empty());

    let restored = DnssecKeyPair::from_pkcs8_der(&der).expect("import PKCS#8 DER");
    assert_eq!(ksk.public_key_sec1(), restored.public_key_sec1());
    assert_eq!(ksk.public_key_sec1().len(), 65);
    assert_eq!(ksk.public_key_sec1()[0], 0x04);

    let ksk_rdata = ksk
        .to_dnskey(DNSKEY_FLAGS_KSK)
        .expect("build KSK DNSKEY RDATA");
    assert_eq!(ksk_rdata.flags, 257);
    assert_eq!(ksk_rdata.protocol, DNSKEY_PROTOCOL);
    assert_eq!(ksk_rdata.algorithm, DNSSEC_ALG_ECDSAP256SHA256);
    assert_eq!(ksk_rdata.public_key.len(), 64);
    assert_eq!(ksk_rdata.public_key, ksk.public_key_sec1()[1..]);

    let zsk = DnssecKeyPair::generate().expect("generate ZSK");
    let zsk_rdata = zsk
        .to_dnskey(DNSKEY_FLAGS_ZSK)
        .expect("build ZSK DNSKEY RDATA");
    assert_eq!(zsk_rdata.flags, 256);

    // Reject malformed PKCS#8 DER.
    assert!(matches!(
        DnssecKeyPair::from_pkcs8_der(b"not-valid-pkcs8"),
        Err(DnssecError::KeyRejected(_))
    ));

    // Reject public keys without 0x04 uncompressed prefix or wrong length.
    let mut bad_prefix = ksk.public_key_sec1().to_vec();
    bad_prefix[0] = 0x02;
    assert!(matches!(
        dnskey_rdata_from_public_key(DNSKEY_FLAGS_KSK, &bad_prefix),
        Err(DnssecError::InvalidPublicKey { len: 65 })
    ));
    assert!(matches!(
        dnskey_rdata_from_public_key(DNSKEY_FLAGS_KSK, &ksk.public_key_sec1()[1..]),
        Err(DnssecError::InvalidPublicKey { len: 64 })
    ));
}

#[test]
fn key_tag_and_ds_sha256_verification() {
    // Verify RFC 4034 Appendix B key tag calculation directly on a deterministic vector.
    let sample_rdata = [
        0x01, 0x01, // flags = 257
        0x03, // protocol = 3
        0x0D, // alg = 13
        0x11, 0x22, 0x33, 0x44,
    ];
    // 0x0101 + 0x030D + 0x1122 + 0x3344 = 0x4874
    assert_eq!(compute_key_tag(&sample_rdata), 0x4874);

    let zone = name("example.com.");
    let ksk = DnssecKeyPair::generate().expect("generate KSK");
    let dnskey = ksk.to_dnskey(DNSKEY_FLAGS_KSK).expect("ksk dnskey");
    let wire = dnskey_wire_rdata(&dnskey);
    let ds = compute_ds_data(&zone, &dnskey);

    assert_eq!(ds.key_tag, compute_key_tag(&wire));
    assert_eq!(ds.algorithm, DNSSEC_ALG_ECDSAP256SHA256);
    assert_eq!(ds.digest_type, DS_DIGEST_SHA256);
    assert_eq!(ds.digest.as_slice(), &compute_ds_sha256(&zone, &wire));

    verify_ds_against_dnskey(&zone, &ds, &dnskey).expect("DS verifies against KSK");

    // Wrong zone must fail DS verification.
    assert!(matches!(
        verify_ds_against_dnskey(&name("other.com."), &ds, &dnskey),
        Err(DnssecError::DsMismatch(_))
    ));

    // Tampered DS digest must fail.
    let mut tampered_ds = ds.clone();
    tampered_ds.digest[0] ^= 0xFF;
    assert!(matches!(
        verify_ds_against_dnskey(&zone, &tampered_ds, &dnskey),
        Err(DnssecError::DsMismatch(_))
    ));

    // Tampered key_tag must fail.
    let mut bad_tag_ds = ds;
    bad_tag_ds.key_tag = bad_tag_ds.key_tag.wrapping_add(1);
    assert!(matches!(
        verify_ds_against_dnskey(&zone, &bad_tag_ds, &dnskey),
        Err(DnssecError::DsMismatch(_))
    ));

    // ZSK cannot validate as a valid Zone-Key DS unless its own DS is computed; missing Zone Key
    // flag (flags = 0) must be rejected.
    let mut non_zone_key = dnskey;
    non_zone_key.flags = 0;
    let fake_ds = DsData {
        key_tag: compute_key_tag(&non_zone_key.encode()),
        algorithm: DNSSEC_ALG_ECDSAP256SHA256,
        digest_type: DS_DIGEST_SHA256,
        digest: compute_ds_sha256(&zone, &non_zone_key.encode()).to_vec(),
    };
    assert!(matches!(
        verify_ds_against_dnskey(&zone, &fake_ds, &non_zone_key),
        Err(DnssecError::InvalidDnsKey(_))
    ));
}

#[test]
fn full_chain_ds_ksk_dnskey_zsk_rrsig_and_canonical_sorting() {
    let zone = name("example.com.");
    let state = ZoneSigningState::generate(&zone, 3600, TEST_NOW).expect("zone state");
    let ds = state.ds_data();

    // Step 1: DS -> KSK
    verify_ds_against_dnskey(&zone, &ds, state.ksk_dnskey()).expect("DS -> KSK");

    // Step 2: KSK -> RRSIG(DNSKEY) -> ZSK
    let (dnskey_rrset, dnskey_rrsig_rec) = state
        .dnskey_response_records(TEST_NOW, None)
        .expect("DNSKEY response");
    let RData::RRSIG(dnskey_rrsig) = &dnskey_rrsig_rec.rdata else {
        panic!("expected RRSIG");
    };
    verify_rrsig_with_dnskey(
        &zone,
        dnskey_rrsig,
        &dnskey_rrset,
        state.ksk_dnskey(),
        TEST_NOW,
    )
    .expect("KSK verifies DNSKEY RRset");

    // Step 3: ZSK -> RRSIG(A) with multiple records in unsorted input order + different TTLs
    let owner = name("WWW.Example.COM.");
    let rec1 = DnsRecord::new(owner.clone(), 60, RData::A(Ipv4Addr::new(198, 51, 100, 20)));
    let rec2 = DnsRecord::new(owner.clone(), 60, RData::A(Ipv4Addr::new(198, 51, 100, 10)));
    let rrsig_a = state
        .sign_rrset(&owner, &[rec1.clone(), rec2.clone()], 60, TEST_NOW, None)
        .expect("sign A RRset");

    // Verification must succeed even when records are supplied in reversed order and with
    // decremented cache TTLs (original_ttl in RRSIG governs canonical signing input).
    let mut rec1_cached = rec1;
    rec1_cached.ttl = 12;
    let mut rec2_cached = rec2;
    rec2_cached.ttl = 12;
    verify_rrsig_with_dnskey(
        &name("www.example.com."),
        &rrsig_a,
        &[rec2_cached, rec1_cached],
        state.zsk_dnskey(),
        TEST_NOW,
    )
    .expect("ZSK verifies canonical A RRset regardless of order or case");

    // Step 4: Prefix RDATA canonical ordering (RFC 4034 §6.3): "a" < "a\x00" (NOT by rdlength).
    let txt1 = DnsRecord::new(owner.clone(), 300, RData::txt_from_str("a\x00"));
    let txt2 = DnsRecord::new(owner.clone(), 300, RData::txt_from_str("a"));
    let rrsig_txt = state
        .sign_rrset(&owner, &[txt1.clone(), txt2.clone()], 300, TEST_NOW, None)
        .expect("sign TXT RRset");
    verify_rrsig_with_dnskey(
        &owner,
        &rrsig_txt,
        &[txt2, txt1],
        state.zsk_dnskey(),
        TEST_NOW,
    )
    .expect("ZSK verifies TXT prefix ordering");
}

#[test]
fn wildcard_labels_rfc4034_and_wire_roundtrip() {
    let zone = name("example.com.");
    let state = ZoneSigningState::generate(&zone, 3600, TEST_NOW).expect("zone state");

    let wildcard_owner = name("*.sub.example.com.");
    assert_eq!(compute_rrsig_labels(&wildcard_owner), 3);
    assert_eq!(compute_rrsig_labels(&name("*.example.com.")), 2);
    assert_eq!(compute_rrsig_labels(&name("example.com.")), 2);
    assert_eq!(compute_rrsig_labels(&name("*.")), 0);

    let expanded_qname = name("deep.nested.sub.example.com.");
    let answer_rr = DnsRecord::new(
        expanded_qname.clone(),
        120,
        RData::AAAA(Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 1)),
    );

    let rrsig_rec = state
        .sign_rrset_record(
            &expanded_qname,
            &wildcard_owner,
            std::slice::from_ref(&answer_rr),
            120,
            TEST_NOW,
            None,
        )
        .expect("sign wildcard RRset");

    let RData::RRSIG(ref rrsig) = rrsig_rec.rdata else {
        panic!("expected RRSIG");
    };
    assert_eq!(rrsig.labels, 3);

    // Encode full DNS message to wire and decode back before verifying!
    let msg = DnsMessage {
        header: DnsHeader {
            id: 0x1234,
            qr: true,
            aa: true,
            rd: true,
            ra: false,
            ad: false,
            cd: false,
            rcode: RCode::NoError,
            ..DnsHeader::default()
        },
        questions: vec![DnsQuestion::new(expanded_qname.clone(), RecordType::AAAA)],
        answers: vec![answer_rr, rrsig_rec],
        authorities: Vec::new(),
        additionals: Vec::new(),
        edns: Some(Edns0Opt::new(1232, true)),
    };
    let wire = encode_message(&msg, 1232).expect("encode signed DNS response");
    let decoded = decode_message(&wire).expect("decode signed DNS response");

    let wire_answer = &decoded.answers[0];
    let RData::RRSIG(ref wire_rrsig) = decoded.answers[1].rdata else {
        panic!("expected decoded RRSIG");
    };
    verify_rrsig_with_dnskey(
        &expanded_qname,
        wire_rrsig,
        std::slice::from_ref(wire_answer),
        state.zsk_dnskey(),
        TEST_NOW,
    )
    .expect("wildcard RRSIG verifies over expanded qname after wire roundtrip");

    // Wrong labels count must fail verification.
    let mut bad_labels_sig = wire_rrsig.clone();
    bad_labels_sig.labels = 5; // matches expanded qname instead of *.sub.example.com.
    assert!(matches!(
        verify_rrsig_with_dnskey(
            &expanded_qname,
            &bad_labels_sig,
            std::slice::from_ref(wire_answer),
            state.zsk_dnskey(),
            TEST_NOW,
        ),
        Err(DnssecError::SignatureInvalid)
    ));
}

#[test]
fn nodata_white_lie_nsec_synthesis_and_verification() {
    let zone = name("example.com.");
    let state = ZoneSigningState::generate(&zone, 3600, TEST_NOW).expect("zone state");
    let qname = name("api.example.com.");

    let proof = build_nodata_nsec(
        &state,
        &qname,
        &[RecordType::A, RecordType::TXT],
        300,
        TEST_NOW,
        None,
    )
    .expect("build NODATA NSEC");

    assert_eq!(proof.records.len(), 2);
    assert_eq!(proof.records[0].name, qname);
    let RData::NSEC(ref nsec) = proof.records[0].rdata else {
        panic!("expected NSEC");
    };
    assert_eq!(
        nsec.next_domain_name,
        canonical_epsilon_successor(&qname).expect("epsilon successor")
    );
    assert!(qname < nsec.next_domain_name);
    assert!(nsec.types.contains(&RecordType::A));
    assert!(nsec.types.contains(&RecordType::TXT));
    assert!(nsec.types.contains(&RecordType::RRSIG));
    assert!(nsec.types.contains(&RecordType::NSEC));
    assert!(!nsec.types.contains(&RecordType::AAAA));

    verify_nsec_denial_with_rrsigs(
        &zone,
        &qname,
        &DenialProofKind::NoData {
            qtype: RecordType::AAAA,
        },
        &proof.records,
        state.zsk_dnskey(),
        TEST_NOW,
    )
    .expect("NODATA NSEC + RRSIG verifies");

    // Querying a type that IS in the bitmap must fail NODATA verification.
    assert!(matches!(
        verify_nsec_denial_with_rrsigs(
            &zone,
            &qname,
            &DenialProofKind::NoData {
                qtype: RecordType::A,
            },
            &proof.records,
            state.zsk_dnskey(),
            TEST_NOW,
        ),
        Err(DnssecError::DenialProofFailed(_))
    ));
}

#[test]
fn nxdomain_white_lie_nsec_with_wildcard_proof_and_boundary_cases() {
    let zone = name("example.com.");
    let state = ZoneSigningState::generate(&zone, 3600, TEST_NOW).expect("zone state");

    // Test various names including uppercase, '[', 'a', and binary '\x00' boundary.
    let cases = [
        ("missing.example.com.", "example.com."),
        ("a.example.com.", "example.com."),
        ("[.example.com.", "example.com."),
        ("MiXeD.Sub.Example.COM.", "sub.example.com."),
        ("\\000.sub.example.com.", "sub.example.com."),
        ("foo\\000.example.com.", "example.com."),
    ];

    for (q_str, ce_str) in cases {
        let qname = name(q_str);
        let ce = name(ce_str);
        let proof = build_nxdomain_nsec(&state, &qname, &ce, false, 300, TEST_NOW, None)
            .expect("build NXDOMAIN NSEC");

        // Expect 2 NSECs + 2 RRSIGs (qname coverage + *.<ce> wildcard non-existence).
        assert_eq!(proof.records.len(), 4, "case {q_str}");

        let RData::NSEC(ref q_nsec) = proof.records[0].rdata else {
            panic!("expected NSEC");
        };
        assert!(
            proof.records[0].name < qname && qname < q_nsec.next_domain_name,
            "strict ordering failed for {q_str}: {} < {} < {}",
            proof.records[0].name,
            qname,
            q_nsec.next_domain_name
        );

        // Verify non-collision with adjacent real hostname `missinh` / `missinf` for `missing`.
        if q_str == "missing.example.com." {
            assert_ne!(proof.records[0].name, name("missinf.example.com."));
            assert!(name("missinf.example.com.") < proof.records[0].name);
        }

        verify_nsec_denial_with_rrsigs(
            &zone,
            &qname,
            &DenialProofKind::NxDomain {
                closest_encloser: Some(ce.clone()),
            },
            &proof.records,
            state.zsk_dnskey(),
            TEST_NOW,
        )
        .expect("NXDOMAIN NSEC + wildcard non-existence + RRSIGs verify");

        // Stripping the wildcard NSEC must fail RFC 4035 §5.4 verification when `closest_encloser`
        // is required.
        assert!(matches!(
            verify_nsec_denial(
                &zone,
                &qname,
                &DenialProofKind::NxDomain {
                    closest_encloser: Some(ce),
                },
                &proof.records[..2],
            ),
            Err(DnssecError::DenialProofFailed(_))
        ));
    }

    // Direct query for `*.example.com.` needs only 1 NSEC + 1 RRSIG since it covers wildcard itself.
    let direct_wc = name("*.example.com.");
    let wc_proof = build_nxdomain_nsec(&state, &direct_wc, &zone, false, 300, TEST_NOW, None)
        .expect("build direct wildcard NXDOMAIN NSEC");
    assert_eq!(wc_proof.records.len(), 2);
    verify_nsec_denial_with_rrsigs(
        &zone,
        &direct_wc,
        &DenialProofKind::NxDomain {
            closest_encloser: Some(zone.clone()),
        },
        &wc_proof.records,
        state.zsk_dnskey(),
        TEST_NOW,
    )
    .expect("direct wildcard NXDOMAIN NSEC verifies");

    // 254-byte domain name near MAX_NAME_WIRE_LEN (255) boundary.
    let l1 = "a".repeat(63);
    let l2 = "b".repeat(63);
    let l3 = "c".repeat(63);
    let l4 = "d".repeat(49); // 4*(1+63 or 49) + "example.com."(13) = 64+64+64+50+13 = 255!
    let long_name = name(&format!("{l1}.{l2}.{l3}.{l4}.example.com."));
    assert_eq!(long_name.as_wire().len(), 255);
    let long_pred = canonical_predecessor(&long_name).expect("long predecessor");
    let long_succ = canonical_successor(&long_name).expect("long successor");
    assert!(long_pred < long_name && long_name < long_succ);
    assert!(nsec_covers_name(&zone, &long_pred, &long_succ, &long_name));

    // Root domain has no strictly smaller predecessor.
    assert!(matches!(
        canonical_predecessor(&DnsName::root()),
        Err(DnssecError::InvalidNameBoundary(_))
    ));
}

#[test]
fn zone_bounded_nsec_neighbors_and_wraparound() {
    // Zone-bounded predecessor/successor guarantees no escape from zone apex.
    let zone_apex = name("example.");
    let apex_state = ZoneSigningState::generate(&zone_apex, 3600, TEST_NOW).expect("apex state");
    let ff53 = vec![0xFFu8; 53];
    let ff63 = vec![0xFFu8; 63];
    let max_ce = DnsName::from_labels([
        ff63.as_slice(),
        ff63.as_slice(),
        ff63.as_slice(),
        b"example",
    ])
    .expect("max ce");
    let max_in_zone = max_ce.prepend_label(&ff53).expect("max 255B in zone");
    assert_eq!(max_in_zone.as_wire().len(), 255);
    assert_eq!(
        canonical_successor_in_zone(&zone_apex, &max_in_zone).expect("wrap successor"),
        zone_apex
    );
    assert_eq!(
        canonical_epsilon_successor_in_zone(&zone_apex, &max_in_zone)
            .expect("wrap epsilon successor"),
        zone_apex
    );
    let pred_in_zone =
        canonical_predecessor_in_zone(&zone_apex, &max_in_zone).expect("pred in zone");
    assert!(pred_in_zone < max_in_zone && pred_in_zone.is_subdomain_of(&zone_apex));
    assert!(matches!(
        canonical_predecessor_in_zone(&zone_apex, &zone_apex),
        Err(DnssecError::InvalidNameBoundary(_))
    ));
    let nodata_max = build_nodata_nsec(
        &apex_state,
        &max_in_zone,
        &[RecordType::A],
        300,
        TEST_NOW,
        None,
    )
    .expect("nodata max");
    verify_nsec_denial_with_rrsigs(
        &zone_apex,
        &max_in_zone,
        &DenialProofKind::NoData {
            qtype: RecordType::AAAA,
        },
        &nodata_max.records,
        apex_state.zsk_dnskey(),
        TEST_NOW,
    )
    .expect("255B max-0xFF NODATA wraparound NSEC verifies");
}

#[test]
fn sharded_rrsig_cache_hits_misses_slot_windows_key_tag_isolation_and_eviction() {
    assert_eq!(RRSIG_CACHE_SHARDS, 64);

    let zone = name("example.com.");
    let owner = name("cache.example.com.");
    let rr = DnsRecord::new(owner.clone(), 60, RData::A(Ipv4Addr::new(203, 0, 113, 1)));

    let ksk = DnssecKeyPair::generate().expect("KSK");
    let zsk1 = DnssecKeyPair::generate().expect("ZSK 1");
    let zsk2 = DnssecKeyPair::generate().expect("ZSK 2");

    let state1 =
        ZoneSigningState::from_keypairs(&zone, ksk.clone(), zsk1, 3600, TEST_NOW).expect("state1");
    let state2 = ZoneSigningState::from_keypairs(&zone, ksk, zsk2, 3600, TEST_NOW).expect("state2");
    assert_ne!(state1.zsk_key_tag(), state2.zsk_key_tag());

    let cache = ShardedRrsigCache::new();
    let t0 = 1_797_300_000u32; // exact 300s boundary (slot = 5_991_000)

    let sig1 = state1
        .sign_rrset(&owner, std::slice::from_ref(&rr), 60, t0, Some(&cache))
        .expect("first sign misses cache");
    assert_eq!(cache.misses(), 1);
    assert_eq!(cache.hits(), 0);
    assert_eq!(sig1.inception, t0 - 300);
    assert_eq!(sig1.expiration, t0 + 3600);

    // Same slot (+150s), same key_tag -> guaranteed cache hit & identical signature bytes!
    let sig1_hit = state1
        .sign_rrset(
            &owner,
            std::slice::from_ref(&rr),
            60,
            t0 + 150,
            Some(&cache),
        )
        .expect("second sign hits cache");
    assert_eq!(cache.hits(), 1);
    assert_eq!(cache.misses(), 1);
    assert_eq!(sig1, sig1_hit);

    // ZSK rotation in the SAME time slot: different `key_tag` must miss and sign with ZSK 2!
    let sig2 = state2
        .sign_rrset(
            &owner,
            std::slice::from_ref(&rr),
            60,
            t0 + 150,
            Some(&cache),
        )
        .expect("rotated ZSK misses cache");
    assert_eq!(cache.misses(), 2);
    assert_eq!(sig2.key_tag, state2.zsk_key_tag());
    verify_rrsig_with_dnskey(
        &owner,
        &sig2,
        std::slice::from_ref(&rr),
        state2.zsk_dnskey(),
        t0 + 150,
    )
    .expect("rotated ZSK signature verifies with ZSK 2");
    assert!(matches!(
        verify_rrsig_with_dnskey(
            &owner,
            &sig2,
            std::slice::from_ref(&rr),
            state1.zsk_dnskey(),
            t0 + 150,
        ),
        Err(DnssecError::KeyMismatch(_))
    ));

    // Next time slot (+300s) must miss and produce updated inception/expiration.
    let sig1_next_slot = state1
        .sign_rrset(
            &owner,
            std::slice::from_ref(&rr),
            60,
            t0 + 300,
            Some(&cache),
        )
        .expect("next slot misses cache");
    assert_eq!(cache.misses(), 3);
    assert_eq!(sig1_next_slot.inception, t0);
    assert_eq!(sig1_next_slot.expiration, t0 + 3900);

    // Bounded capacity eviction check.
    let small_cache = ShardedRrsigCache::with_config(2, 300, 300, 3600);
    for idx in 0..500u32 {
        let host = name(&format!("h{idx}.example.com."));
        let host_rr = DnsRecord::new(host.clone(), 60, RData::A(Ipv4Addr::new(10, 0, 0, 1)));
        let _ = state1
            .sign_rrset(&host, &[host_rr], 60, t0, Some(&small_cache))
            .expect("sign bounded");
    }
    assert!(small_cache.len() <= RRSIG_CACHE_SHARDS * 2);
}

#[test]
fn rejects_tampered_records_wrong_key_expired_and_premature_signatures() {
    let zone = name("example.com.");
    let state = ZoneSigningState::generate(&zone, 3600, TEST_NOW).expect("zone state");
    let owner = name("app.example.com.");
    let rr = DnsRecord::new(owner.clone(), 120, RData::A(Ipv4Addr::new(192, 0, 2, 1)));
    let rrsig = state
        .sign_rrset(&owner, std::slice::from_ref(&rr), 120, TEST_NOW, None)
        .expect("sign");

    // 1. Tampered IP address in RRset.
    let tampered_rr = DnsRecord::new(owner.clone(), 120, RData::A(Ipv4Addr::new(192, 0, 2, 2)));
    assert!(matches!(
        verify_rrsig_with_dnskey(&owner, &rrsig, &[tampered_rr], state.zsk_dnskey(), TEST_NOW),
        Err(DnssecError::SignatureInvalid)
    ));

    // 2. Expired timestamp (`now > expiration`).
    assert!(matches!(
        verify_rrsig_with_dnskey(
            &owner,
            &rrsig,
            std::slice::from_ref(&rr),
            state.zsk_dnskey(),
            rrsig.expiration + 1,
        ),
        Err(DnssecError::SignatureExpired { .. })
    ));

    // 3. Premature timestamp (`now < inception`).
    assert!(matches!(
        verify_rrsig_with_dnskey(
            &owner,
            &rrsig,
            std::slice::from_ref(&rr),
            state.zsk_dnskey(),
            rrsig.inception - 1,
        ),
        Err(DnssecError::SignatureNotYetValid { .. })
    ));

    // 4. Wrong key (KSK used instead of ZSK).
    assert!(matches!(
        verify_rrsig_with_dnskey(
            &owner,
            &rrsig,
            std::slice::from_ref(&rr),
            state.ksk_dnskey(),
            TEST_NOW,
        ),
        Err(DnssecError::KeyMismatch(_))
    ));

    // 5. Same key_tag spoofed with another key's public bytes.
    let other_zsk = DnssecKeyPair::generate()
        .expect("other")
        .to_dnskey(DNSKEY_FLAGS_ZSK)
        .expect("dnskey");
    let mut forged_sig = rrsig;
    forged_sig.key_tag = compute_key_tag(&other_zsk.encode());
    assert!(matches!(
        verify_rrsig_with_dnskey(&owner, &forged_sig, &[rr], &other_zsk, TEST_NOW),
        Err(DnssecError::SignatureInvalid)
    ));
}
