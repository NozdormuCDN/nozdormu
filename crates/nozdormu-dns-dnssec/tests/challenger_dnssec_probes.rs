#![forbid(unsafe_code)]
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::too_many_lines)]
//! Gate 2 Orthogonal Challenger adversarial probes for `nozdormu-dns-dnssec`.

use std::net::{Ipv4Addr, Ipv6Addr};
use std::str::FromStr;

use nozdormu_dns_dnssec::{
    DenialProofKind, DnssecError, DnssecKeyPair, RrsigCacheKey, ShardedRrsigCache,
    ZoneSigningState, build_nodata_nsec, build_nxdomain_nsec, canonical_predecessor,
    canonical_successor, compute_rrsig_labels, verify_nsec_denial_with_rrsigs,
    verify_rrsig_with_dnskey,
};
use nozdormu_dns_wire::{
    DnsHeader, DnsMessage, DnsName, DnsQuestion, DnsRecord, Edns0Opt, MAX_LABEL_LEN,
    MAX_NAME_WIRE_LEN, RData, RecordType, decode_message, encode_message,
};

const NOW: u32 = 1_797_300_123;

fn name(s: &str) -> DnsName {
    DnsName::from_str(s).expect("valid DnsName")
}

#[test]
fn probe_extreme_domain_white_lie_nsec_boundaries() {
    let zone = name("example.");
    let state = ZoneSigningState::generate(&zone, 3600, NOW).expect("zone state");

    // 1. \x00.example., z.example., \xff.example., 63B labels, and near-255B names
    let l63_a = vec![b'a'; MAX_LABEL_LEN];
    let l63_z = vec![b'z'; MAX_LABEL_LEN];
    let l63_nul = vec![0x00u8; MAX_LABEL_LEN];
    let l63_ff = vec![0xFFu8; MAX_LABEL_LEN];
    let l63_b = vec![b'b'; MAX_LABEL_LEN];
    let l63_c = vec![b'c'; MAX_LABEL_LEN];

    let mut extreme_cases: Vec<(DnsName, DnsName)> = vec![
        (
            DnsName::from_labels([&[0x00u8][..], b"example"]).expect("nul"),
            zone.clone(),
        ),
        (
            DnsName::from_labels([&[0x00u8, 0x00u8][..], b"example"]).expect("nul2"),
            zone.clone(),
        ),
        (name("z.example."), zone.clone()),
        (
            DnsName::from_labels([&[0xFFu8][..], b"example"]).expect("ff"),
            zone.clone(),
        ),
        (
            DnsName::from_labels([l63_a.as_slice(), b"example"]).expect("63 a"),
            zone.clone(),
        ),
        (
            DnsName::from_labels([l63_z.as_slice(), b"example"]).expect("63 z"),
            zone.clone(),
        ),
        (
            DnsName::from_labels([l63_nul.as_slice(), b"example"]).expect("63 nul"),
            zone.clone(),
        ),
        (
            DnsName::from_labels([l63_ff.as_slice(), b"example"]).expect("63 ff"),
            zone.clone(),
        ),
    ];

    // Near-255B names under `example.` (wire len of `example.` = 9 bytes):
    // 253B: 63 + 63 + 63 + 51 + example. => 64+64+64+52+9 = 253
    // 254B: 63 + 63 + 63 + 52 + example. => 64+64+64+53+9 = 254
    // 255B: 63 + 63 + 63 + 53 + example. => 64+64+64+54+9 = 255
    for (tail_len, expected_wire_len) in [(51usize, 253usize), (52, 254), (53, 255)] {
        let l_tail = vec![b'd'; tail_len];
        let ce = DnsName::from_labels([
            l63_b.as_slice(),
            l63_c.as_slice(),
            l_tail.as_slice(),
            b"example",
        ])
        .expect("valid ce");
        let q = ce.prepend_label(&l63_a).expect("valid near-255 qname");
        assert_eq!(q.as_wire().len(), expected_wire_len);
        extreme_cases.push((q, ce));
    }

    // 255B name with leftmost `\x00` (cannot prepend `\x00`, must increment leftmost):
    // 1(0x00) => 2B + 64 + 64 + 64 + 52 + 9 = 255B
    let l51 = vec![b'e'; 51];
    let nul_255_ce = DnsName::from_labels([
        l63_a.as_slice(),
        l63_b.as_slice(),
        l63_c.as_slice(),
        l51.as_slice(),
        b"example",
    ])
    .expect("ce 253");
    let nul_255_q = nul_255_ce.prepend_label(&[0x00]).expect("255B nul qname");
    assert_eq!(nul_255_q.as_wire().len(), MAX_NAME_WIRE_LEN);
    extreme_cases.push((nul_255_q, nul_255_ce));

    for (qname, ce) in &extreme_cases {
        let pred = canonical_predecessor(qname).expect("predecessor");
        let succ = canonical_successor(qname).expect("successor");
        assert!(
            pred < *qname && *qname < succ,
            "strict order failed for {qname}: {pred} < {qname} < {succ}"
        );

        let proof =
            build_nxdomain_nsec(&state, qname, ce, false, 300, NOW, None).expect("nxdomain proof");
        let RData::NSEC(ref first_nsec) = proof.records[0].rdata else {
            panic!("expected NSEC");
        };
        assert!(
            proof.records[0].name < *qname && *qname < first_nsec.next_domain_name,
            "NSEC bounds failed for {qname}"
        );
        verify_nsec_denial_with_rrsigs(
            &zone,
            qname,
            &DenialProofKind::NxDomain {
                closest_encloser: Some(ce.clone()),
            },
            &proof.records,
            state.zsk_dnskey(),
            NOW,
        )
        .unwrap_or_else(|e| panic!("verify_nsec_denial_with_rrsigs failed for {qname}: {e}"));

        // Also test NODATA NSEC on every extreme name
        let nodata =
            build_nodata_nsec(&state, qname, &[RecordType::TXT], 300, NOW, None).expect("nodata");
        verify_nsec_denial_with_rrsigs(
            &zone,
            qname,
            &DenialProofKind::NoData {
                qtype: RecordType::AAAA,
            },
            &nodata.records,
            state.zsk_dnskey(),
            NOW,
        )
        .unwrap_or_else(|e| panic!("NODATA verify failed for {qname}: {e}"));
    }
}

#[test]
fn probe_255b_all_0xff_subdomain_nxdomain_stays_inside_zone() {
    // Adversarial boundary: the lexicographically maximal 255-byte subdomain inside `example.`
    // (`\xff*53 . \xff*63 . \xff*63 . \xff*63 . example.`).
    // Its NSEC next_domain_name MUST stay inside `example.` (via zone wraparound) rather than
    // incrementing the zone apex label `"example"` into `"example\x00."` outside the zone!
    let zone = name("example.");
    let state = ZoneSigningState::generate(&zone, 3600, NOW).expect("zone state");

    let ff53 = vec![0xFFu8; 53];
    let ff63 = vec![0xFFu8; 63];
    let ce = DnsName::from_labels([
        ff63.as_slice(),
        ff63.as_slice(),
        ff63.as_slice(),
        b"example",
    ])
    .expect("ce");
    let max_q = ce.prepend_label(&ff53).expect("max 255B name in zone");
    assert_eq!(max_q.as_wire().len(), 255);

    let proof =
        build_nxdomain_nsec(&state, &max_q, &ce, false, 300, NOW, None).expect("build nxdomain");
    verify_nsec_denial_with_rrsigs(
        &zone,
        &max_q,
        &DenialProofKind::NxDomain {
            closest_encloser: Some(ce),
        },
        &proof.records,
        state.zsk_dnskey(),
        NOW,
    )
    .expect("255B max-0xFF subdomain NXDOMAIN NSEC must verify inside zone");
}

#[test]
fn probe_wildcard_rrsig_labels_and_same_slot_key_tag_cache_isolation() {
    let zone = name("example.");
    let ksk = DnssecKeyPair::generate().expect("ksk");
    let zsk1 = DnssecKeyPair::generate().expect("zsk1");
    let zsk2 = DnssecKeyPair::generate().expect("zsk2");

    let state1 = ZoneSigningState::from_keypairs(&zone, ksk.clone(), zsk1, 3600, NOW).expect("s1");
    let state2 = ZoneSigningState::from_keypairs(&zone, ksk, zsk2, 3600, NOW).expect("s2");
    assert_ne!(state1.zsk_key_tag(), state2.zsk_key_tag());

    // 1. Wildcard RRSIG.labels verification across wire roundtrip
    let wc_owner = name("*.edge.example.");
    assert_eq!(compute_rrsig_labels(&wc_owner), 2);
    let qname = name("a.b.c.edge.example.");
    let ans = DnsRecord::new(
        qname.clone(),
        60,
        RData::AAAA(Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 42)),
    );
    let cache = ShardedRrsigCache::with_config(16, 300, 300, 3600);
    let sig_wc = state1
        .sign_rrset_record(
            &qname,
            &wc_owner,
            std::slice::from_ref(&ans),
            60,
            NOW,
            Some(&cache),
        )
        .expect("sign wildcard");
    let RData::RRSIG(ref sig_data) = sig_wc.rdata else {
        panic!("expected RRSIG");
    };
    assert_eq!(sig_data.labels, 2);

    let msg = DnsMessage {
        header: DnsHeader {
            id: 0x9999,
            qr: true,
            aa: true,
            ..DnsHeader::default()
        },
        questions: vec![DnsQuestion::new(qname.clone(), RecordType::AAAA)],
        answers: vec![ans, sig_wc],
        authorities: Vec::new(),
        additionals: Vec::new(),
        edns: Some(Edns0Opt::new(1232, true)),
    };
    let wire = encode_message(&msg, 1232).expect("encode");
    let dec = decode_message(&wire).expect("decode");
    let RData::RRSIG(ref wire_sig) = dec.answers[1].rdata else {
        panic!("expected RRSIG");
    };
    verify_rrsig_with_dnskey(
        &qname,
        wire_sig,
        std::slice::from_ref(&dec.answers[0]),
        state1.zsk_dnskey(),
        NOW,
    )
    .expect("wildcard RRSIG verifies");

    // 2. ZSK rotation within the same time_slot MUST NOT hit old ZSK's signature in ShardedRrsigCache
    let host = name("api.example.");
    let host_rr = DnsRecord::new(host.clone(), 60, RData::A(Ipv4Addr::new(203, 0, 113, 88)));
    let rrsig_1 = state1
        .sign_rrset(&host, std::slice::from_ref(&host_rr), 60, NOW, Some(&cache))
        .expect("sign zsk1");
    let rrsig_2 = state2
        .sign_rrset(&host, std::slice::from_ref(&host_rr), 60, NOW, Some(&cache))
        .expect("sign zsk2");
    assert_eq!(rrsig_1.key_tag, state1.zsk_key_tag());
    assert_eq!(rrsig_2.key_tag, state2.zsk_key_tag());
    assert_ne!(rrsig_1.signature, rrsig_2.signature);
    verify_rrsig_with_dnskey(
        &host,
        &rrsig_2,
        std::slice::from_ref(&host_rr),
        state2.zsk_dnskey(),
        NOW,
    )
    .expect("zsk2 verifies");

    // 3. Direct single-shard (forced 1-entry-per-shard / identical key fields except key_tag) isolation check
    let tiny_cache = ShardedRrsigCache::with_config(4, 300, 300, 3600);
    let mut base_key = RrsigCacheKey {
        zone_hash: 0xDEAD_BEEF,
        qname_hash: 0xCAFE_BABE,
        rtype: RecordType::A.to_u16(),
        key_tag: 1001,
        time_slot: 12345,
        rrset_canonical_hash: 0x1122_3344_5566_7788,
    };
    tiny_cache.insert(base_key, rrsig_1.clone());

    for tag in 1002..=1200u16 {
        base_key.key_tag = tag;
        assert!(
            tiny_cache.get(&base_key).is_none(),
            "cache leaked entry across different key_tag {tag}"
        );
    }
    base_key.key_tag = 1001;
    assert_eq!(tiny_cache.get(&base_key), Some(rrsig_1));
    assert!(matches!(
        verify_rrsig_with_dnskey(
            &host,
            &rrsig_2,
            std::slice::from_ref(&host_rr),
            state1.zsk_dnskey(),
            NOW
        ),
        Err(DnssecError::KeyMismatch(_))
    ));
}
