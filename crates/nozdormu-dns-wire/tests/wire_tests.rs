//! Comprehensive tests for `nozdormu-dns-wire`.

use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::str::FromStr;

use nozdormu_dns_wire::{
    ClientSubnet, DNS_HEADER_LEN, DnsHeader, DnsKeyData, DnsMessage, DnsName, DnsQuestion,
    DnsRecord, DsData, Edns0Opt, EdnsOption, MAX_COMPRESSION_JUMPS, NsecData, NsecTypeBitmap,
    Opcode, RCode, RData, RecordClass, RecordType, RrsigData, SvcbData, SvcbParam, WireError,
    decode_message, encode_canonical_rdata, encode_message, encode_tcp_frame, try_decode_tcp_frame,
};

#[allow(clippy::expect_used)]
fn name(s: &str) -> DnsName {
    DnsName::from_str(s).expect("valid DnsName")
}

#[test]
fn dns_name_validation_and_helpers() {
    let root = DnsName::root();
    assert!(root.is_root());
    assert_eq!(root.labels_count_without_root(), 0);
    assert_eq!(root.parent(), None);
    assert!(!root.is_wildcard());
    assert_eq!(root.to_string(), ".");
    assert_eq!(root.to_zone_origin_string(), ".");
    assert_eq!(root.canonical_wire(), vec![0]);

    let www = name("WWW.Example.COM.");
    assert!(!www.is_root());
    assert_eq!(www.labels_count_without_root(), 3);
    assert!(!www.is_wildcard());
    assert_eq!(www.to_ascii_lowercase_string(), "www.example.com.");
    assert_eq!(www.to_zone_origin_string(), "www.example.com");
    assert_eq!(www.parent(), Some(name("example.com.")));
    assert_eq!(
        www.canonical_wire(),
        b"\x03www\x07example\x03com\x00".to_vec()
    );

    let wild = name("*.Example.COM");
    assert!(wild.is_wildcard());
    assert!(wild.is_subdomain_of(&name("example.com.")));
    assert!(!wild.is_subdomain_of(&name("other.com.")));

    // Case-insensitive Eq and Hash
    let mut map = HashMap::new();
    map.insert(name("API.Example.COM"), 42u32);
    assert_eq!(map.get(&name("api.example.com.")), Some(&42));

    // Label length limit (63 ok, 64 rejected)
    let max_label = vec![b'a'; 63];
    assert!(DnsName::from_labels([max_label.as_slice()]).is_ok());
    let too_long_label = vec![b'a'; 64];
    assert_eq!(
        DnsName::from_labels([too_long_label.as_slice()]),
        Err(WireError::LabelTooLong { len: 64 })
    );

    // Empty label rejected
    assert_eq!(DnsName::from_labels([&b""[..]]), Err(WireError::EmptyLabel));
    assert_eq!(DnsName::from_str("a..b.com"), Err(WireError::EmptyLabel));

    // Total wire length 255 ok, 256 rejected
    // 3 labels of 63 (3 * 64 = 192) + 1 label of 61 (62) + root (1) = 255
    let l63 = vec![b'x'; 63];
    let l61 = vec![b'y'; 61];
    let n255 = DnsName::from_labels([
        l63.as_slice(),
        l63.as_slice(),
        l63.as_slice(),
        l61.as_slice(),
    ])
    .expect("255 wire octets must succeed");
    assert_eq!(n255.as_wire().len(), 255);

    let l62 = vec![b'z'; 62];
    assert_eq!(
        DnsName::from_labels([
            l63.as_slice(),
            l63.as_slice(),
            l63.as_slice(),
            l62.as_slice(),
        ]),
        Err(WireError::NameTooLong { len: 256 })
    );
}

#[test]
fn dns_name_white_lie_zero_octets_and_rfc4034_canonical_order() {
    // Allow \x00 and \xff octets in labels (RFC 4470/9824)
    let nul_name = name("\\000.example.com.");
    assert_eq!(
        nul_name.canonical_wire(),
        b"\x01\x00\x07example\x03com\x00".to_vec()
    );
    assert_eq!(nul_name.to_string(), "\\000.example.com.");
    assert_eq!(name(&nul_name.to_string()), nul_name);

    let prepended = name("example.com.")
        .prepend_label(&[0x00])
        .expect("prepend NUL label");
    assert_eq!(prepended, nul_name);

    // RFC 4034 §6.1 canonical ordering example (+ root '.')
    let expected_order = [
        name("."),
        name("example"),
        name("a.example"),
        name("yljkjljk.a.example"),
        name("Z.a.example"),
        name("zABC.a.EXAMPLE"),
        name("z.example"),
        name("\\001.z.example"),
        name("*.z.example"),
        name("\\200.z.example"),
    ];

    let mut shuffled = vec![
        expected_order[9].clone(),
        expected_order[4].clone(),
        expected_order[0].clone(),
        expected_order[7].clone(),
        expected_order[2].clone(),
        expected_order[8].clone(),
        expected_order[5].clone(),
        expected_order[1].clone(),
        expected_order[6].clone(),
        expected_order[3].clone(),
    ];
    shuffled.sort();
    assert_eq!(shuffled, expected_order);
}

#[test]
fn header_flags_and_length_roundtrip() {
    let hdr = DnsHeader {
        id: 0xABCD,
        qr: true,
        opcode: Opcode::Notify,
        aa: true,
        tc: false,
        rd: true,
        ra: false,
        z: false,
        ad: true,
        cd: true,
        rcode: RCode::NxDomain,
        qd_count: 1,
        an_count: 2,
        ns_count: 3,
        ar_count: 4,
    };
    let mut buf = Vec::new();
    hdr.encode_into(&mut buf);
    assert_eq!(buf.len(), DNS_HEADER_LEN);
    assert_eq!(DnsHeader::decode(&buf), Ok(hdr));
    assert_eq!(DnsHeader::decode(&buf[..11]), Err(WireError::UnexpectedEof));
}

#[test]
#[allow(clippy::too_many_lines)]
fn all_record_types_roundtrip_with_compression() {
    let q = DnsQuestion::new(name("www.example.com."), RecordType::ANY);
    let mut msg = DnsMessage::new_query(0x1337, q);
    msg.header.qr = true;
    msg.header.aa = true;
    msg.header.ad = true;

    let svcb_target = name("svc.example.com.");
    let long_txt = "x".repeat(310);

    msg.answers = vec![
        DnsRecord::new(
            name("www.example.com."),
            60,
            RData::A(Ipv4Addr::new(192, 0, 2, 1)),
        ),
        DnsRecord::new(
            name("www.example.com."),
            60,
            RData::AAAA(Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 1)),
        ),
        DnsRecord::new(
            name("alias.example.com."),
            120,
            RData::CNAME(name("www.example.com.")),
        ),
        DnsRecord::new(
            name("example.com."),
            300,
            RData::NS(name("ns1.example.com.")),
        ),
        DnsRecord::new(
            name("1.2.0.192.in-addr.arpa."),
            300,
            RData::PTR(name("www.example.com.")),
        ),
        DnsRecord::new(
            name("example.com."),
            300,
            RData::MX {
                preference: 10,
                exchange: name("mail.example.com."),
            },
        ),
        DnsRecord::new(name("txt.example.com."), 60, RData::txt_from_str(&long_txt)),
        DnsRecord::new(
            name("_https._tcp.example.com."),
            60,
            RData::SRV {
                priority: 1,
                weight: 10,
                port: 443,
                target: name("srv.example.com."),
            },
        ),
        DnsRecord::new(
            name("example.com."),
            300,
            RData::caa_str(0, "issue", "letsencrypt.org"),
        ),
        DnsRecord::new(
            name("www.example.com."),
            60,
            RData::HTTPS(SvcbData {
                priority: 1,
                target_name: name("www.example.com."),
                params: vec![
                    SvcbParam::Ipv6Hint(vec![Ipv6Addr::LOCALHOST]),
                    SvcbParam::Port(8443),
                    SvcbParam::Ipv4Hint(vec![Ipv4Addr::new(203, 0, 113, 10)]),
                    SvcbParam::Alpn(vec!["h3".to_owned(), "h2".to_owned()]),
                    SvcbParam::Mandatory(vec![1, 3]),
                ],
            }),
        ),
        DnsRecord::new(
            name("svc.example.com."),
            60,
            RData::SVCB(SvcbData {
                priority: 0,
                target_name: svcb_target,
                params: vec![],
            }),
        ),
        DnsRecord::new(
            name("example.com."),
            3600,
            RData::DNSKEY(DnsKeyData {
                flags: 257,
                protocol: 3,
                algorithm: 13,
                public_key: vec![0xAB; 64],
            }),
        ),
        DnsRecord::new(
            name("example.com."),
            3600,
            RData::DS(DsData {
                key_tag: 12345,
                algorithm: 13,
                digest_type: 2,
                digest: vec![0xCD; 32],
            }),
        ),
        DnsRecord::new(
            name("www.example.com."),
            60,
            RData::RRSIG(RrsigData {
                type_covered: RecordType::A,
                algorithm: 13,
                labels: 3,
                original_ttl: 60,
                expiration: 2_000_000_000,
                inception: 1_900_000_000,
                key_tag: 54321,
                signer_name: name("example.com."),
                signature: vec![0xEF; 64],
            }),
        ),
        DnsRecord::new(
            name("\\000.example.com."),
            60,
            RData::NSEC(NsecData {
                next_domain_name: name("www.example.com."),
                types: vec![RecordType::A, RecordType::RRSIG, RecordType::NSEC],
            }),
        ),
    ];

    msg.authorities = vec![DnsRecord::new(
        name("example.com."),
        300,
        RData::SOA {
            mname: name("ns1.example.com."),
            rname: name("hostmaster.example.com."),
            serial: 2_026_121_501,
            refresh: 3600,
            retry: 600,
            expire: 86400,
            minimum: 60,
        },
    )];

    msg.additionals = vec![DnsRecord::new(
        name("ns1.example.com."),
        300,
        RData::A(Ipv4Addr::new(198, 51, 100, 1)),
    )];

    msg.edns = Some(Edns0Opt {
        udp_payload_size: 1232,
        extended_rcode: 0,
        version: 0,
        do_bit: true,
        options: vec![EdnsOption::ClientSubnet(
            ClientSubnet::new(IpAddr::V4(Ipv4Addr::new(203, 0, 113, 99)), 24, 24)
                .expect("valid ECS"),
        )],
    });

    let wire = encode_message(&msg, 4096).expect("encode full message");
    let decoded = decode_message(&wire).expect("decode full message");

    assert_eq!(decoded.header.id, 0x1337);
    assert!(decoded.header.qr);
    assert!(decoded.header.aa);
    assert!(decoded.header.ad);
    assert!(decoded.do_bit());
    assert_eq!(
        decoded.client_subnet(),
        Some(&ClientSubnet {
            address: IpAddr::V4(Ipv4Addr::new(203, 0, 113, 0)),
            source_prefix_len: 24,
            scope_prefix_len: 24,
        })
    );
    assert_eq!(decoded.questions, msg.questions);
    assert_eq!(decoded.authorities, msg.authorities);
    assert_eq!(decoded.additionals, msg.additionals);
    assert_eq!(decoded.edns, msg.edns);
    assert_eq!(decoded.answers.len(), msg.answers.len());

    // Verify HTTPS params were sorted ascending by key
    match &decoded.answers[9].rdata {
        RData::HTTPS(svcb) => {
            let keys: Vec<u16> = svcb.params.iter().map(SvcbParam::key).collect();
            assert_eq!(keys, vec![0, 1, 3, 4, 6]);
        }
        other => panic!("expected HTTPS, got {other:?}"),
    }
}

#[test]
fn svcb_target_name_is_never_compressed_and_duplicate_keys_rejected() {
    let q = DnsQuestion::new(name("example.com."), RecordType::HTTPS);
    let mut msg = DnsMessage::new_response(&DnsMessage::new_query(1, q), RCode::NoError);
    msg.answers.push(DnsRecord::new(
        name("example.com."),
        60,
        RData::HTTPS(SvcbData {
            priority: 1,
            target_name: name("example.com."),
            params: vec![SvcbParam::Alpn(vec!["h3".to_owned()])],
        }),
    ));

    let wire = encode_message(&msg, 1232).expect("encode HTTPS");
    // Uncompressed wire of "example.com." is `\x07example\x03com\x00` (13 bytes).
    // Even though "example.com." already appeared in Question and Answer owner, HTTPS TargetName
    // must appear verbatim uncompressed inside the HTTPS RDATA!
    let target_wire = b"\x07example\x03com\x00";
    let occurrences = wire
        .windows(target_wire.len())
        .filter(|w| *w == target_wire)
        .count();
    // 1st in Question (offset 12), 2nd in HTTPS TargetName! (Answer owner uses compression pointer)
    assert_eq!(occurrences, 2);

    // Duplicate SVCB param keys must fail on encode
    let bad_svcb = SvcbData {
        priority: 1,
        target_name: DnsName::root(),
        params: vec![SvcbParam::Port(443), SvcbParam::Port(8443)],
    };
    assert!(matches!(
        bad_svcb.encode(RecordType::HTTPS),
        Err(WireError::InvalidRData {
            rtype: RecordType::HTTPS,
            ..
        })
    ));

    // Out-of-order SVCB param keys on wire must fail on decode
    let bad_wire = [
        0x00, 0x01, // priority = 1
        0x00, // target_name = "."
        0x00, 0x03, 0x00, 0x02, 0x01, 0xBB, // key 3 (port 443)
        0x00, 0x01, 0x00, 0x03, 0x02, b'h', b'3', // key 1 (alpn) out of order!
    ];
    assert!(matches!(
        SvcbData::decode(&bad_wire, RecordType::HTTPS),
        Err(WireError::InvalidRData {
            rtype: RecordType::HTTPS,
            ..
        })
    ));
}

#[test]
fn compression_pointer_security_guards() {
    // 1. Self-loop pointer at offset 12 pointing to 12 -> CompressionLoop
    let mut self_loop = vec![0u8; 16];
    self_loop[4..6].copy_from_slice(&1u16.to_be_bytes()); // qd_count = 1
    self_loop[12] = 0xC0;
    self_loop[13] = 12;
    assert_eq!(decode_message(&self_loop), Err(WireError::CompressionLoop));

    // 2. Forward pointer at offset 12 pointing to 18 -> InvalidCompressionPointer
    let mut forward = vec![0u8; 24];
    forward[4..6].copy_from_slice(&1u16.to_be_bytes());
    forward[12] = 0xC0;
    forward[13] = 18;
    forward[18] = 0x00;
    assert_eq!(
        decode_message(&forward),
        Err(WireError::InvalidCompressionPointer {
            offset: 12,
            target: 18,
        })
    );

    // 3. Pointer into DNS header (< 12) -> InvalidCompressionPointer
    let mut into_header = vec![0u8; 18];
    into_header[4..6].copy_from_slice(&1u16.to_be_bytes());
    into_header[12] = 0xC0;
    into_header[13] = 4;
    assert_eq!(
        decode_message(&into_header),
        Err(WireError::InvalidCompressionPointer {
            offset: 12,
            target: 4,
        })
    );

    // 4. Exactly MAX_COMPRESSION_JUMPS (16) backward hops succeeds; 17 hops fails with CompressionLoop.
    // Build `hops + 1` questions: Q0 is `"."`, each Qk (1 <= k < hops) is `"a.<Q_{k-1}>"` via
    // a backward pointer to Q_{k-1}, and the final question starts directly with a pointer to
    // Q_{hops - 1}, exercising `hops` sequential backward pointer jumps.
    let build_chain = |hops: usize| -> Vec<u8> {
        let mut pkt = vec![0u8; 12];
        let q_count = u16::try_from(hops + 1).expect("small qd_count");
        pkt[4..6].copy_from_slice(&q_count.to_be_bytes());

        // Q0 at offset 12: root "." + QTYPE(A) + QCLASS(IN)
        let mut prev_name_offset = 12u16;
        pkt.push(0x00);
        pkt.extend_from_slice(&1u16.to_be_bytes());
        pkt.extend_from_slice(&1u16.to_be_bytes());

        for _ in 1..hops {
            let cur_offset = u16::try_from(pkt.len()).expect("small packet");
            pkt.push(1);
            pkt.push(b'a');
            pkt.extend_from_slice(&(0xC000u16 | prev_name_offset).to_be_bytes());
            pkt.extend_from_slice(&1u16.to_be_bytes());
            pkt.extend_from_slice(&1u16.to_be_bytes());
            prev_name_offset = cur_offset;
        }

        // Final question jumps directly to `prev_name_offset`, totaling `hops` jumps.
        pkt.extend_from_slice(&(0xC000u16 | prev_name_offset).to_be_bytes());
        pkt.extend_from_slice(&1u16.to_be_bytes());
        pkt.extend_from_slice(&1u16.to_be_bytes());
        pkt
    };

    let ok_chain = build_chain(MAX_COMPRESSION_JUMPS);
    assert!(decode_message(&ok_chain).is_ok());

    let bad_chain = build_chain(MAX_COMPRESSION_JUMPS + 1);
    assert_eq!(decode_message(&bad_chain), Err(WireError::CompressionLoop));
}

#[test]
fn ecs_masking_and_validation() {
    // IPv4 /20 masks lower 12 bits and emits 3 address octets
    let ecs4 = ClientSubnet::new(IpAddr::V4(Ipv4Addr::new(203, 0, 113, 255)), 20, 0)
        .expect("valid v4 ECS");
    assert_eq!(ecs4.address, IpAddr::V4(Ipv4Addr::new(203, 0, 112, 0)));
    let wire4 = ecs4.encode().expect("encode v4 ECS");
    assert_eq!(wire4, vec![0x00, 0x01, 20, 0, 203, 0, 112]);
    assert_eq!(ClientSubnet::decode(&wire4), Ok(ecs4));

    // IPv4 /0 emits 0 address octets
    let ecs0 = ClientSubnet::new(IpAddr::V4(Ipv4Addr::new(1, 2, 3, 4)), 0, 0).expect("valid /0");
    let wire0 = ecs0.encode().expect("encode /0");
    assert_eq!(wire0, vec![0x00, 0x01, 0, 0]);
    assert_eq!(
        ClientSubnet::decode(&wire0),
        Ok(ClientSubnet {
            address: IpAddr::V4(Ipv4Addr::UNSPECIFIED),
            source_prefix_len: 0,
            scope_prefix_len: 0,
        })
    );

    // IPv6 /57 keeps 9 bits of the 4th hextet (`0xffff` -> `0xff80`) and pads remaining 8 bytes with 0 on decode
    let ecs6 = ClientSubnet::new(
        IpAddr::V6(Ipv6Addr::new(0x2001, 0x0db8, 0x1234, 0xffff, 1, 2, 3, 4)),
        57,
        48,
    )
    .expect("valid v6 ECS");
    assert_eq!(
        ecs6.address,
        IpAddr::V6(Ipv6Addr::new(0x2001, 0x0db8, 0x1234, 0xff80, 0, 0, 0, 0))
    );
    let wire6 = ecs6.encode().expect("encode v6 ECS");
    assert_eq!(wire6.len(), 4 + 8);
    assert_eq!(ClientSubnet::decode(&wire6), Ok(ecs6));

    // Prefix length bounds
    assert_eq!(
        ClientSubnet::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 33, 0),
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
}

#[test]
fn edns_extended_rcode_badvers_roundtrip() {
    let mut msg = DnsMessage::new_response(
        &DnsMessage::new_query(99, DnsQuestion::new(name("example.com."), RecordType::A)),
        RCode::BadVers,
    );
    msg.edns = Some(Edns0Opt::new(1232, false));

    let wire = encode_message(&msg, 1232).expect("encode BadVers");
    let decoded = decode_message(&wire).expect("decode BadVers");
    assert_eq!(decoded.header.rcode, RCode::BadVers);
    assert_eq!(decoded.edns.as_ref().map(|e| e.extended_rcode), Some(1));
}

#[test]
fn encode_message_truncation_policy() {
    let q = DnsQuestion::new(name("many.example.com."), RecordType::A);
    let mut msg = DnsMessage::new_response(&DnsMessage::new_query(7, q), RCode::NoError);
    msg.header.opcode = Opcode::Query;
    for last_octet in 1..=30u8 {
        msg.answers.push(DnsRecord::new(
            name("many.example.com."),
            60,
            RData::A(Ipv4Addr::new(192, 0, 2, last_octet)),
        ));
    }
    msg.additionals.push(DnsRecord::new(
        name("extra.example.com."),
        60,
        RData::A(Ipv4Addr::new(198, 51, 100, 9)),
    ));
    msg.edns = Some(Edns0Opt::new(512, true));

    // 512-byte UDP limit triggers truncation (TC=1) and trims answers while retaining OPT
    let truncated = encode_message(&msg, 512).expect("truncate to 512");
    assert!(truncated.len() <= 512);
    let decoded = decode_message(&truncated).expect("decode truncated");
    assert!(decoded.header.tc);
    assert!(decoded.answers.len() < 30);
    assert!(decoded.edns.is_some());

    // Limit smaller than header fails
    assert!(matches!(
        encode_message(&msg, 8),
        Err(WireError::MessageTooLarge { max_bytes: 8, .. })
    ));
}

#[test]
fn nsec_type_bitmap_rfc4034_vector_and_validation() {
    // RFC 4034 §4.3 example: A(1), MX(15), RRSIG(46), NSEC(47)
    let types = [
        RecordType::NSEC,
        RecordType::A,
        RecordType::RRSIG,
        RecordType::MX,
        RecordType::A, // duplicate ignored
    ];
    let encoded = NsecTypeBitmap::encode_types(&types);
    assert_eq!(
        encoded,
        vec![0x00, 0x06, 0x40, 0x01, 0x00, 0x00, 0x00, 0x03]
    );
    let decoded = NsecTypeBitmap::decode_types(&encoded).expect("decode RFC 4034 bitmap");
    assert_eq!(
        decoded,
        vec![
            RecordType::A,
            RecordType::MX,
            RecordType::RRSIG,
            RecordType::NSEC,
        ]
    );

    // Multi-window roundtrip (window 0, window 1, window 255)
    let multi = vec![
        RecordType::A,
        RecordType::HTTPS,
        RecordType::CAA,
        RecordType::Other(65534),
    ];
    let bm = NsecTypeBitmap::from_types(&multi);
    let bm_wire = bm.encode();
    let bm_decoded = NsecTypeBitmap::decode(&bm_wire).expect("decode multi-window bitmap");
    assert_eq!(bm_decoded, bm);
    assert!(bm_decoded.contains(RecordType::CAA));
    assert!(!bm_decoded.contains(RecordType::AAAA));

    // Trailing zero byte rejected
    assert!(NsecTypeBitmap::decode_types(&[0x00, 0x02, 0x40, 0x00]).is_err());
    // Non-ascending windows rejected
    assert!(NsecTypeBitmap::decode_types(&[0x01, 0x01, 0x80, 0x00, 0x01, 0x40]).is_err());
}

#[test]
fn canonical_rdata_lowercases_embedded_names_and_uncompresses() {
    let soa = RData::SOA {
        mname: name("NS1.Example.COM."),
        rname: name("Admin.Example.COM."),
        serial: 1,
        refresh: 2,
        retry: 3,
        expire: 4,
        minimum: 5,
    };
    let canon = encode_canonical_rdata(&soa);
    let mut expected = Vec::new();
    expected.extend_from_slice(b"\x03ns1\x07example\x03com\x00");
    expected.extend_from_slice(b"\x05admin\x07example\x03com\x00");
    for v in [1u32, 2, 3, 4, 5] {
        expected.extend_from_slice(&v.to_be_bytes());
    }
    assert_eq!(canon, expected);

    let mx = RData::MX {
        preference: 10,
        exchange: name("MAIL.Example.COM."),
    };
    let mut mx_expected = 10u16.to_be_bytes().to_vec();
    mx_expected.extend_from_slice(b"\x04mail\x07example\x03com\x00");
    assert_eq!(encode_canonical_rdata(&mx), mx_expected);
}

#[test]
fn tcp_framing_half_packet_and_coalesced_sticky_packets() {
    let m1 = DnsMessage::new_query(100, DnsQuestion::new(name("a.example."), RecordType::A));
    let m2 = DnsMessage::new_query(200, DnsQuestion::new(name("b.example."), RecordType::AAAA));

    let b1 = encode_message(&m1, 65535).expect("encode m1");
    let b2 = encode_message(&m2, 65535).expect("encode m2");

    let f1 = encode_tcp_frame(&b1).expect("frame m1");
    let f2 = encode_tcp_frame(&b2).expect("frame m2");

    // Half-packet cases
    assert_eq!(try_decode_tcp_frame(&[]), Ok(None));
    assert_eq!(try_decode_tcp_frame(&f1[..1]), Ok(None));
    assert_eq!(try_decode_tcp_frame(&f1[..f1.len() - 1]), Ok(None));

    // Sticky/coalesced frames in single buffer
    let mut combined = Vec::new();
    combined.extend_from_slice(&f1);
    combined.extend_from_slice(&f2);

    let (dec1, c1) = try_decode_tcp_frame(&combined)
        .expect("decode frame 1")
        .expect("complete frame 1");
    assert_eq!(dec1.header.id, 100);
    assert_eq!(c1, f1.len());

    let (dec2, c2) = try_decode_tcp_frame(&combined[c1..])
        .expect("decode frame 2")
        .expect("complete frame 2");
    assert_eq!(dec2.header.id, 200);
    assert_eq!(c1 + c2, combined.len());

    // Oversized TCP frame rejected
    let huge = vec![0u8; 65536];
    assert_eq!(
        encode_tcp_frame(&huge),
        Err(WireError::TcpFrameTooLarge {
            len: 65536,
            max_len: 65535,
        })
    );
}

#[test]
fn record_class_and_record_type_helpers() {
    assert_eq!(RecordClass::from_u16(1), RecordClass::IN);
    assert_eq!(RecordClass::from_u16(255), RecordClass::ANY);
    assert_eq!(RecordType::from_str("https"), Ok(RecordType::HTTPS));
    assert_eq!(RecordType::from_str("DNSKEY"), Ok(RecordType::DNSKEY));
    assert_eq!(
        RecordType::from_str("TYPE65000"),
        Ok(RecordType::Other(65000))
    );
}

#[test]
fn fast_query_parser_precompiled_0xc00c_parity_and_dns_cookies() {
    use nozdormu_dns_wire::{
        DnsCookie, FastPacketDisposition, encode_precompiled_fast_response,
        encode_simple_fast_response, inspect_fast_query, precompile_static_rrset_wire,
    };

    // 1. Mixed-case 0x20 query with ECS + RFC 9018 DNS Cookie
    let mixed_name = DnsName::from_str("WwW.ExAmPlE.CoM.").expect("mixed name");
    let canonical_name = mixed_name.to_canonical();
    let ecs = ClientSubnet::new("203.0.113.0".parse().expect("ip"), 24, 0).expect("ecs");
    let client_cookie = [0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88];
    let server_cookie = [0xAAu8; 16];
    let cookie = DnsCookie::with_rfc9018_server(client_cookie, server_cookie);

    let mut q_msg =
        DnsMessage::new_query(0x7A7B, DnsQuestion::new(mixed_name.clone(), RecordType::A));
    q_msg.edns = Some(Edns0Opt {
        udp_payload_size: 1232,
        extended_rcode: 0,
        version: 0,
        do_bit: false,
        options: vec![EdnsOption::ClientSubnet(ecs), EdnsOption::Cookie(cookie)],
    });
    let q_wire = encode_message(&q_msg, 1232).expect("encode query");

    let FastPacketDisposition::Fast(fast) = inspect_fast_query(&q_wire) else {
        panic!("expected FastPacketDisposition::Fast");
    };
    assert_eq!(fast.header.id, 0x7A7B);
    assert_eq!(fast.canonical_qname, canonical_name);
    assert_eq!(fast.raw_qname_wire, mixed_name.as_wire());
    assert_eq!(fast.qtype, RecordType::A);
    let fast_edns = fast.edns.expect("edns");
    assert_eq!(fast_edns.ecs, Some(ecs));
    assert_eq!(fast_edns.cookie, Some(cookie));

    // 2. Exact precompiled 0xC00C response is byte-for-byte identical to full encode_message
    let rrset = vec![
        DnsRecord::new(
            canonical_name.clone(),
            300,
            RData::A("192.0.2.10".parse().expect("ip1")),
        ),
        DnsRecord::new(
            canonical_name.clone(),
            300,
            RData::A("192.0.2.11".parse().expect("ip2")),
        ),
    ];
    let pre = precompile_static_rrset_wire(&canonical_name, false, RecordType::A, &rrset)
        .expect("precompile")
        .expect("eligible");

    let mut fast_out = [0u8; 1232];
    let fast_len = encode_precompiled_fast_response(
        &fast,
        &pre,
        2,
        1232,
        Some(ecs),
        Some(cookie),
        1232,
        &mut fast_out,
    )
    .expect("fast encode");

    let mut full_resp = DnsMessage::new_response(&q_msg, RCode::NoError);
    full_resp.header.aa = true;
    full_resp.answers = rrset;
    full_resp.edns = Some(Edns0Opt {
        udp_payload_size: 1232,
        extended_rcode: 0,
        version: 0,
        do_bit: false,
        options: vec![EdnsOption::ClientSubnet(ecs), EdnsOption::Cookie(cookie)],
    });
    let full_wire = encode_message(&full_resp, 1232).expect("full encode");
    assert_eq!(&fast_out[..fast_len], full_wire.as_slice());

    // 3. Extended RCode::BadCookie (23) roundtrip on fast simple response
    let bad_len = encode_simple_fast_response(
        &fast,
        RCode::BadCookie,
        false,
        1232,
        None,
        Some(cookie),
        1232,
        &mut fast_out,
    )
    .expect("encode badcookie");
    let decoded_bad = decode_message(&fast_out[..bad_len]).expect("decode badcookie");
    assert_eq!(decoded_bad.header.rcode, RCode::BadCookie);
    assert_eq!(decoded_bad.cookie(), Some(&cookie));

    // 4. Malformed Cookie lengths (< 8, 9..=15, > 40) are rejected
    assert!(DnsCookie::decode(&[0u8; 7]).is_err());
    assert!(DnsCookie::decode(&[0u8; 12]).is_err());
    assert!(DnsCookie::decode(&[0u8; 41]).is_err());
}
