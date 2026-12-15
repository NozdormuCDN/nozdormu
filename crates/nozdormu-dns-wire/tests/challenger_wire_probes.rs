#![forbid(unsafe_code)]
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::assert_is_empty,
    clippy::items_after_statements
)]
//! Gate 2 Orthogonal Challenger adversarial probes for `nozdormu-dns-wire`.

use std::cmp::Ordering;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::str::FromStr;

use nozdormu_dns_wire::{
    ClientSubnet, DNS_HEADER_LEN, DnsMessage, DnsName, DnsQuestion, DnsRecord, Edns0Opt,
    EdnsOption, MAX_COMPRESSION_JUMPS, MAX_LABEL_LEN, MAX_NAME_WIRE_LEN, NsecData, NsecTypeBitmap,
    RCode, RData, RecordType, RrsigData, SvcbData, SvcbParam, WireError, decode_message,
    encode_message, encode_tcp_frame, try_decode_tcp_frame,
};

fn name(s: &str) -> DnsName {
    DnsName::from_str(s).expect("valid DnsName")
}

#[test]
fn probe_malformed_compression_pointers_loops_and_hop_limits() {
    // 1a. Direct self-referential pointer at offset 12 -> 12
    let mut direct_self = vec![0u8; 18];
    direct_self[4..6].copy_from_slice(&1u16.to_be_bytes());
    direct_self[12] = 0xC0;
    direct_self[13] = 12;
    assert_eq!(
        decode_message(&direct_self),
        Err(WireError::CompressionLoop)
    );

    // 1b. Label-prefixed self-loop: offset 12 is `\x03foo\xC0\x0C` (jumps back to 12, exceeds 16 hops)
    let mut label_self = vec![0u8; 12];
    label_self[4..6].copy_from_slice(&1u16.to_be_bytes());
    label_self.extend_from_slice(b"\x03foo\xC0\x0C");
    label_self.extend_from_slice(&1u16.to_be_bytes());
    label_self.extend_from_slice(&1u16.to_be_bytes());
    assert_eq!(decode_message(&label_self), Err(WireError::CompressionLoop));

    // 2a. Two-node mutual loop in Question: offset 12 -> 14, offset 14 -> 12 (first hop is forward)
    let mut two_node_q = vec![0u8; 20];
    two_node_q[4..6].copy_from_slice(&1u16.to_be_bytes());
    two_node_q[12] = 0xC0;
    two_node_q[13] = 14;
    two_node_q[14] = 0xC0;
    two_node_q[15] = 12;
    assert_eq!(
        decode_message(&two_node_q),
        Err(WireError::InvalidCompressionPointer {
            offset: 12,
            target: 14,
        })
    );

    // 2b. Two-node mutual loop with labels: offset 12 is `\x01a\xC0\x10` (target 16), offset 16 is `\x01b\xC0\x0C`
    let mut two_node_labels = vec![0u8; 12];
    two_node_labels[4..6].copy_from_slice(&1u16.to_be_bytes());
    two_node_labels.extend_from_slice(&[0x01, b'a', 0xC0, 16, 0x01, b'b', 0xC0, 12]);
    assert_eq!(
        decode_message(&two_node_labels),
        Err(WireError::InvalidCompressionPointer {
            offset: 14,
            target: 16,
        })
    );

    // 3. Forward pointer inside CNAME RDATA pointing past rdata_end (and inside packet)
    let mut fwd_rdata = vec![0u8; 12];
    fwd_rdata[4..6].copy_from_slice(&1u16.to_be_bytes()); // QD=1
    fwd_rdata[6..8].copy_from_slice(&1u16.to_be_bytes()); // AN=1
    // Question: `a.` (offset 12..19)
    fwd_rdata.extend_from_slice(b"\x01a\x00\x00\x05\x00\x01");
    // Answer: owner ptr -> 12, TYPE=CNAME(5), CLASS=IN(1), TTL=60, RDLENGTH=2, RDATA=ptr->35 (forward!)
    let rdata_ptr_offset = fwd_rdata.len() + 12;
    fwd_rdata.extend_from_slice(&[0xC0, 12]);
    fwd_rdata.extend_from_slice(&5u16.to_be_bytes());
    fwd_rdata.extend_from_slice(&1u16.to_be_bytes());
    fwd_rdata.extend_from_slice(&60u32.to_be_bytes());
    fwd_rdata.extend_from_slice(&2u16.to_be_bytes());
    fwd_rdata.extend_from_slice(&[0xC0, 45]);
    fwd_rdata.extend_from_slice(b"\x01b\x00");
    assert_eq!(
        decode_message(&fwd_rdata),
        Err(WireError::InvalidCompressionPointer {
            offset: rdata_ptr_offset,
            target: 45,
        })
    );

    // 4. 16 hops succeeds vs 17 hops fails with CompressionLoop
    let build_hop_chain = |hops: usize| -> Vec<u8> {
        let mut pkt = vec![0u8; 12];
        let qd = u16::try_from(hops + 1).expect("small qd");
        pkt[4..6].copy_from_slice(&qd.to_be_bytes());
        let mut prev_off = 12u16;
        pkt.extend_from_slice(&[0x00, 0x00, 0x01, 0x00, 0x01]);
        for _ in 1..hops {
            let cur = u16::try_from(pkt.len()).expect("small pkt");
            pkt.extend_from_slice(&[0x01, b'x']);
            pkt.extend_from_slice(&(0xC000u16 | prev_off).to_be_bytes());
            pkt.extend_from_slice(&[0x00, 0x01, 0x00, 0x01]);
            prev_off = cur;
        }
        pkt.extend_from_slice(&(0xC000u16 | prev_off).to_be_bytes());
        pkt.extend_from_slice(&[0x00, 0x01, 0x00, 0x01]);
        pkt
    };
    assert!(decode_message(&build_hop_chain(MAX_COMPRESSION_JUMPS)).is_ok());
    assert_eq!(
        decode_message(&build_hop_chain(MAX_COMPRESSION_JUMPS + 1)),
        Err(WireError::CompressionLoop)
    );
}

#[test]
fn probe_every_one_byte_truncation_and_trailing_byte_fails() {
    let q = DnsQuestion::new(name("probe.example.com."), RecordType::HTTPS);
    let mut msg = DnsMessage::new_response(&DnsMessage::new_query(0x4242, q), RCode::NoError);
    msg.answers = vec![
        DnsRecord::new(
            name("probe.example.com."),
            60,
            RData::HTTPS(SvcbData {
                priority: 1,
                target_name: DnsName::root(),
                params: vec![
                    SvcbParam::Alpn(vec!["h3".to_owned(), "h2".to_owned()]),
                    SvcbParam::Port(8443),
                    SvcbParam::Ipv4Hint(vec![Ipv4Addr::new(192, 0, 2, 1)]),
                ],
            }),
        ),
        DnsRecord::new(
            name("probe.example.com."),
            60,
            RData::RRSIG(RrsigData {
                type_covered: RecordType::HTTPS,
                algorithm: 13,
                labels: 3,
                original_ttl: 60,
                expiration: 1_800_000_000,
                inception: 1_700_000_000,
                key_tag: 12345,
                signer_name: name("example.com."),
                signature: vec![0xAA; 64],
            }),
        ),
    ];
    msg.authorities = vec![DnsRecord::new(
        name("probe.example.com."),
        300,
        RData::NSEC(NsecData {
            next_domain_name: name("\\000.probe.example.com."),
            types: vec![RecordType::HTTPS, RecordType::RRSIG, RecordType::NSEC],
        }),
    )];
    msg.edns = Some(Edns0Opt {
        udp_payload_size: 1232,
        extended_rcode: 0,
        version: 0,
        do_bit: true,
        options: vec![EdnsOption::ClientSubnet(
            ClientSubnet::new(IpAddr::V4(Ipv4Addr::new(203, 0, 113, 1)), 24, 24)
                .expect("valid ecs"),
        )],
    });

    let wire = encode_message(&msg, 4096).expect("encode full message");
    assert!(decode_message(&wire).is_ok());

    // Every strict prefix (1-byte out-of-bounds truncation at every position) must fail cleanly.
    for cut in 0..wire.len() {
        assert!(
            decode_message(&wire[..cut]).is_err(),
            "truncated packet of length {cut}/{} unexpectedly decoded",
            wire.len()
        );
    }

    // 1 trailing byte must fail with TrailingBytes { remaining: 1 }.
    let mut with_trailing = wire.clone();
    with_trailing.push(0x00);
    assert_eq!(
        decode_message(&with_trailing),
        Err(WireError::TrailingBytes { remaining: 1 })
    );

    // TCP frame 1-byte underflow check.
    let framed = encode_tcp_frame(&wire).expect("frame");
    for cut in 0..framed.len() {
        assert_eq!(try_decode_tcp_frame(&framed[..cut]), Ok(None));
    }
}

#[test]
fn probe_oversized_64b_label_and_256b_name_and_invalid_label_types() {
    // 1. 64B label rejected via constructors and text parser
    let label_63 = vec![b'a'; MAX_LABEL_LEN];
    let label_64 = vec![b'a'; MAX_LABEL_LEN + 1];
    assert!(DnsName::from_labels([label_63.as_slice()]).is_ok());
    assert_eq!(
        DnsName::from_labels([label_64.as_slice()]),
        Err(WireError::LabelTooLong { len: 64 })
    );
    assert_eq!(
        DnsName::from_str(&"a".repeat(64)),
        Err(WireError::LabelTooLong { len: 64 })
    );

    // 2. Wire byte 64 (0x40) and 128 (0x80) are extended/reserved label types -> InvalidLabelType
    let mut pkt_64 = vec![0u8; 12];
    pkt_64[4..6].copy_from_slice(&1u16.to_be_bytes());
    pkt_64.push(64);
    pkt_64.extend_from_slice(&[b'a'; 64]);
    pkt_64.extend_from_slice(&[0x00, 0x00, 0x01, 0x00, 0x01]);
    assert_eq!(
        decode_message(&pkt_64),
        Err(WireError::InvalidLabelType(64))
    );

    let mut pkt_80 = vec![0u8; 12];
    pkt_80[4..6].copy_from_slice(&1u16.to_be_bytes());
    pkt_80.push(0x80);
    pkt_80.extend_from_slice(&[0x00, 0x00, 0x01, 0x00, 0x01]);
    assert_eq!(
        decode_message(&pkt_80),
        Err(WireError::InvalidLabelType(0x80))
    );

    // 3. 255B succeeds; 256B fails via from_labels, prepend_label, from_raw_wire, and compressed packet
    let l63 = vec![b'b'; 63];
    let l61 = vec![b'c'; 61];
    let l62 = vec![b'd'; 62];
    let n255 = DnsName::from_labels([
        l63.as_slice(),
        l63.as_slice(),
        l63.as_slice(),
        l61.as_slice(),
    ])
    .expect("255 bytes must succeed");
    assert_eq!(n255.as_wire().len(), MAX_NAME_WIRE_LEN);

    assert_eq!(
        DnsName::from_labels([
            l63.as_slice(),
            l63.as_slice(),
            l63.as_slice(),
            l62.as_slice(),
        ]),
        Err(WireError::NameTooLong { len: 256 })
    );
    assert_eq!(
        n255.prepend_label(b"x"),
        Err(WireError::NameTooLong { len: 257 })
    );

    // Raw uncompressed 256B wire
    let mut wire_256 = Vec::new();
    for _ in 0..3 {
        wire_256.push(63);
        wire_256.extend_from_slice(&[b'x'; 63]);
    }
    wire_256.push(62);
    wire_256.extend_from_slice(&[b'y'; 62]);
    wire_256.push(0);
    assert_eq!(wire_256.len(), 256);
    assert_eq!(
        DnsName::from_raw_wire(&wire_256),
        Err(WireError::NameTooLong { len: 256 })
    );

    // Compressed wire expanding to 256B across pointer jump:
    // Q0 at offset 12: 63 + 63 + 63 + root (193B)
    // Q1: 62B label + pointer to Q0 -> 63 + 193 = 256B -> NameTooLong
    let mut pkt_comp_256 = vec![0u8; 12];
    pkt_comp_256[4..6].copy_from_slice(&2u16.to_be_bytes());
    for _ in 0..3 {
        pkt_comp_256.push(63);
        pkt_comp_256.extend_from_slice(&[b'x'; 63]);
    }
    pkt_comp_256.push(0);
    pkt_comp_256.extend_from_slice(&[0x00, 0x01, 0x00, 0x01]);
    pkt_comp_256.push(62);
    pkt_comp_256.extend_from_slice(&[b'y'; 62]);
    pkt_comp_256.extend_from_slice(&[0xC0, 12]);
    pkt_comp_256.extend_from_slice(&[0x00, 0x01, 0x00, 0x01]);
    assert_eq!(
        decode_message(&pkt_comp_256),
        Err(WireError::NameTooLong { len: 256 })
    );
}

#[test]
fn probe_ecs_prefix_bounds_and_wire_malformed_inputs() {
    // IPv4 /33 (both source and scope) and IPv6 /129 rejected at construction & wire decode
    assert_eq!(
        ClientSubnet::new(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1)), 33, 0),
        Err(WireError::InvalidPrefixLen {
            family: "IPv4",
            prefix_len: 33,
        })
    );
    assert_eq!(
        ClientSubnet::new(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1)), 24, 33),
        Err(WireError::InvalidPrefixLen {
            family: "IPv4",
            prefix_len: 33,
        })
    );
    assert_eq!(
        ClientSubnet::new(IpAddr::V6(Ipv6Addr::LOCALHOST), 129, 0),
        Err(WireError::InvalidPrefixLen {
            family: "IPv6",
            prefix_len: 129,
        })
    );
    assert_eq!(
        ClientSubnet::new(IpAddr::V6(Ipv6Addr::LOCALHOST), 64, 129),
        Err(WireError::InvalidPrefixLen {
            family: "IPv6",
            prefix_len: 129,
        })
    );

    // Wire decode rejects /33 (v4) and /129 (v6)
    assert_eq!(
        ClientSubnet::decode(&[0x00, 0x01, 33, 0, 192, 0, 2, 1, 0]),
        Err(WireError::InvalidPrefixLen {
            family: "IPv4",
            prefix_len: 33,
        })
    );
    assert_eq!(
        ClientSubnet::decode(&[0x00, 0x02, 129, 0]),
        Err(WireError::InvalidPrefixLen {
            family: "IPv6",
            prefix_len: 129,
        })
    );

    // Wire decode rejects invalid address family and mismatched truncated address length
    assert_eq!(
        ClientSubnet::decode(&[0x00, 0x03, 24, 0, 1, 2, 3]),
        Err(WireError::InvalidAddressFamily(3))
    );
    assert!(matches!(
        ClientSubnet::decode(&[0x00, 0x01, 24, 0, 192, 0]),
        Err(WireError::InvalidRData {
            rtype: RecordType::OPT,
            ..
        })
    ));

    // Boundary /32 and /128 succeed and preserve all bits
    let v4_host = ClientSubnet::new(IpAddr::V4(Ipv4Addr::new(203, 0, 113, 77)), 32, 32)
        .expect("v4 /32 valid");
    assert_eq!(
        ClientSubnet::decode(&v4_host.encode().expect("encode")),
        Ok(v4_host)
    );
    let v6_host = ClientSubnet::new(
        IpAddr::V6("2001:db8::dead:beef".parse().expect("v6")),
        128,
        128,
    )
    .expect("v6 /128 valid");
    assert_eq!(
        ClientSubnet::decode(&v6_host.encode().expect("encode")),
        Ok(v6_host)
    );
}

#[test]
fn probe_svcb_and_nsec_malformed_wire_guards() {
    // 1. SVCB duplicate / out-of-order keys on encode and decode
    let dup_key = SvcbData {
        priority: 1,
        target_name: DnsName::root(),
        params: vec![
            SvcbParam::Alpn(vec!["h3".to_owned()]),
            SvcbParam::Unknown(1, vec![1, b'x']),
        ],
    };
    assert!(matches!(
        dup_key.encode(RecordType::SVCB),
        Err(WireError::InvalidRData {
            rtype: RecordType::SVCB,
            ..
        })
    ));

    // Out-of-order wire keys: key 4 followed by key 3
    let unordered_wire = [
        0x00, 0x01, // priority = 1
        0x00, // target = "."
        0x00, 0x04, 0x00, 0x04, 192, 0, 2, 1, // ipv4hint
        0x00, 0x03, 0x00, 0x02, 0x01, 0xBB, // port
    ];
    assert!(matches!(
        SvcbData::decode(&unordered_wire, RecordType::SVCB),
        Err(WireError::InvalidRData {
            rtype: RecordType::SVCB,
            ..
        })
    ));

    // Compressed TargetName inside SVCB wire must be rejected
    let compressed_target = [0x00, 0x01, 0xC0, 0x0C];
    assert!(matches!(
        SvcbData::decode(&compressed_target, RecordType::HTTPS),
        Err(WireError::InvalidCompressionPointer { .. })
    ));

    // Malformed SVCB param payloads
    assert!(
        SvcbData {
            priority: 1,
            target_name: DnsName::root(),
            params: vec![SvcbParam::Mandatory(vec![0])],
        }
        .encode(RecordType::HTTPS)
        .is_err()
    );
    assert!(
        SvcbData {
            priority: 1,
            target_name: DnsName::root(),
            params: vec![SvcbParam::Mandatory(vec![1, 1])],
        }
        .encode(RecordType::HTTPS)
        .is_err()
    );
    // NoDefaultAlpn with non-empty payload on wire
    assert!(
        SvcbData::decode(
            &[0x00, 0x01, 0x00, 0x00, 0x02, 0x00, 0x01, 0xFF],
            RecordType::HTTPS
        )
        .is_err()
    );

    // 2. NSEC malformed bitmaps: zero-length window, >32 length, trailing zeros, out-of-order windows
    assert!(NsecTypeBitmap::decode_types(&[0x00, 0x00]).is_err());
    assert!(NsecTypeBitmap::decode_types(&[0x00, 33]).is_err());
    assert!(NsecTypeBitmap::decode_types(&[0x00, 0x02, 0x40, 0x00]).is_err());
    assert!(NsecTypeBitmap::decode_types(&[0x01, 0x01, 0x80, 0x01, 0x01, 0x40]).is_err());
    assert!(NsecTypeBitmap::decode_types(&[0x02, 0x01, 0x80, 0x00, 0x01, 0x40]).is_err());

    // RFC 4034 §4.1.2: Type Bit Maps Field = ( Window Block # | Bitmap Length | Bitmap )+
    // Probe whether NsecData::decode rejects a completely empty Type Bit Maps field.
    let nsec_empty_bitmap_wire = b"\x03www\x07example\x03com\x00";
    assert!(
        NsecData::decode(nsec_empty_bitmap_wire).is_err(),
        "RFC 4034 §4.1.2 requires at least one Type Bit Map window block in NSEC RDATA"
    );
}

#[test]
fn probe_rfc4034_canonical_ordering_boundaries() {
    // Compare `\x00`, `@` (0x40), `[` (0x5B), `_` (0x5F), `` ` `` (0x60), `a`, `A`, `z`, `Z`, `{` (0x7B), `\xff`
    assert_eq!(name("a.example.").cmp(&name("A.EXAMPLE.")), Ordering::Equal);
    assert_eq!(name("a.example."), name("A.EXAMPLE."));

    let ordered = [
        name("."),
        name("example."),
        name("\\000.example."),
        name("@.example."),
        name("[.example."),
        name("_.example."),
        name("`.example."),
        name("a.example."),
        name("a\\000.example."),
        name("aa.example."),
        name("ab.example."),
        name("b.example."),
        name("z.example."),
        name("{.example."),
        name("\\255.example."),
        name("sub.a.example."),
        name("z.a.example."),
        name("a.b.example."),
        name("a.z.example."),
        name("\\000.\\255.example."),
    ];

    // Wait: check relative order of sub.a.example. vs a\000.example.
    // Right-to-left for `sub.a.example.` vs `a\000.example.`:
    // label[-2]: `a` vs `a\000` -> `a < a\000`, so `sub.a.example.` < `a\000.example.`!
    // Let's assert exact pairwise ordering against an independent RFC 4034 reference comparator.
    fn rfc4034_ref_cmp(lhs: &DnsName, rhs: &DnsName) -> Ordering {
        let la: Vec<Vec<u8>> = lhs
            .labels()
            .map(|l| l.iter().map(u8::to_ascii_lowercase).collect())
            .collect();
        let lb: Vec<Vec<u8>> = rhs
            .labels()
            .map(|l| l.iter().map(u8::to_ascii_lowercase).collect())
            .collect();
        for (a, b) in la.iter().rev().zip(lb.iter().rev()) {
            match a.cmp(b) {
                Ordering::Equal => {}
                ord => return ord,
            }
        }
        la.len().cmp(&lb.len())
    }

    for a in &ordered {
        for b in &ordered {
            assert_eq!(
                a.cmp(b),
                rfc4034_ref_cmp(a, b),
                "canonical order mismatch between {a} and {b}"
            );
        }
    }
}

#[test]
fn probe_truncation_preserves_opt_and_tc_semantics() {
    let q = DnsQuestion::new(name("trunc.example.com."), RecordType::A);
    let mut msg = DnsMessage::new_response(&DnsMessage::new_query(0x7777, q), RCode::NoError);
    for i in 1..=20u8 {
        msg.answers.push(DnsRecord::new(
            name("trunc.example.com."),
            60,
            RData::A(Ipv4Addr::new(192, 0, 2, i)),
        ));
    }
    msg.authorities.push(DnsRecord::new(
        name("example.com."),
        300,
        RData::NS(name("ns1.example.com.")),
    ));
    msg.additionals.push(DnsRecord::new(
        name("ns1.example.com."),
        300,
        RData::A(Ipv4Addr::new(198, 51, 100, 1)),
    ));
    msg.edns = Some(Edns0Opt::new(1232, true));

    // Case 1: max_bytes just small enough to drop additionals while keeping answers+authorities+OPT -> TC=0!
    let without_add = {
        let mut c = msg.clone();
        c.additionals.clear();
        encode_message(&c, 4096).expect("encode without additionals")
    };
    let trimmed_glue = encode_message(&msg, without_add.len()).expect("trim glue");
    let dec_glue = decode_message(&trimmed_glue).expect("decode glue-trimmed");
    assert!(!dec_glue.header.tc);
    assert_eq!(dec_glue.answers.len(), 20);
    assert_eq!(dec_glue.authorities.len(), 1);
    assert!(dec_glue.additionals.is_empty());
    assert!(dec_glue.edns.is_some());

    // Case 2: Tighter limit trims answers with TC=1 while preserving OPT
    let trimmed_ans = encode_message(&msg, 200).expect("trim to 200");
    assert!(trimmed_ans.len() <= 200);
    let dec_ans = decode_message(&trimmed_ans).expect("decode trimmed answers");
    assert!(dec_ans.header.tc);
    assert!(dec_ans.answers.len() < 20);
    assert!(dec_ans.authorities.is_empty());
    assert!(dec_ans.edns.is_some());

    // Case 3: Too small for header -> MessageTooLarge
    assert!(matches!(
        encode_message(&msg, DNS_HEADER_LEN - 1),
        Err(WireError::MessageTooLarge { .. })
    ));
}
