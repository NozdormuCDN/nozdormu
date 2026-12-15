#![forbid(unsafe_code)]
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::cast_possible_truncation
)]
//! Gate 2 Orthogonal Challenger adversarial probes for `nozdormu-dns-geo`.

use std::collections::BTreeMap;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::thread;

use nozdormu_dns_geo::{
    GeoEngine, GeoError, GeoOverrideEntry, MmdbBuilder, MmdbEntry, MmdbReader, MmdbValue,
    OverrideRadixTrie,
};

const METADATA_MAGIC: &[u8; 14] = b"\xab\xcd\xefMaxMind.com";
const DATA_SEPARATOR_SIZE: usize = 16;
const MAX_METADATA_SCAN_BYTES: usize = 128 * 1024;

fn encode_type_hdr(buf: &mut Vec<u8>, raw_type: u8, size: usize) {
    let size_bits = match size {
        0..=28 => u8::try_from(size).expect("<=28"),
        29..=284 => 29,
        285..=65_820 => 30,
        _ => 31,
    };
    if raw_type >= 8 {
        buf.push(size_bits);
        buf.push(raw_type - 7);
    } else {
        buf.push((raw_type << 5) | size_bits);
    }
    match size_bits {
        29 => buf.push(u8::try_from(size - 29).expect("<=255")),
        30 => buf.extend_from_slice(&u16::try_from(size - 285).expect("<=u16").to_be_bytes()),
        31 => {
            let rem = size - 65_821;
            buf.push(u8::try_from((rem >> 16) & 0xFF).expect("byte"));
            buf.push(u8::try_from((rem >> 8) & 0xFF).expect("byte"));
            buf.push(u8::try_from(rem & 0xFF).expect("byte"));
        }
        _ => {}
    }
}

fn encode_str(buf: &mut Vec<u8>, s: &str) {
    encode_type_hdr(buf, 2, s.len());
    buf.extend_from_slice(s.as_bytes());
}

fn encode_u16(buf: &mut Vec<u8>, v: u16) {
    let b = v.to_be_bytes();
    let first = b.iter().position(|&x| x != 0).unwrap_or(2);
    encode_type_hdr(buf, 5, 2 - first);
    buf.extend_from_slice(&b[first..]);
}

fn encode_u32(buf: &mut Vec<u8>, v: u32) {
    let b = v.to_be_bytes();
    let first = b.iter().position(|&x| x != 0).unwrap_or(4);
    encode_type_hdr(buf, 6, 4 - first);
    buf.extend_from_slice(&b[first..]);
}

fn write_ptr_2b(buf: &mut Vec<u8>, offset: usize) {
    assert!(offset < 2048);
    buf.push(0x20 | u8::try_from((offset >> 8) & 0x07).expect("3 bits"));
    buf.push(u8::try_from(offset & 0xFF).expect("byte"));
}

fn build_single_node_24bit_v4(data_section: &[u8], record_size: u16, ip_version: u16) -> Vec<u8> {
    let mut out = Vec::new();
    // 1 node: left = 1 (miss), right = 1 + 16 + 0 = 17 (data offset 0)
    out.extend_from_slice(&[0x00, 0x00, 0x01, 0x00, 0x00, 17]);
    out.extend_from_slice(&[0u8; DATA_SEPARATOR_SIZE]);
    out.extend_from_slice(data_section);
    out.extend_from_slice(METADATA_MAGIC);

    // Metadata Map (5 entries)
    encode_type_hdr(&mut out, 7, 5);
    encode_str(&mut out, "binary_format_major_version");
    encode_u16(&mut out, 2);
    encode_str(&mut out, "binary_format_minor_version");
    encode_u16(&mut out, 0);
    encode_str(&mut out, "ip_version");
    encode_u16(&mut out, ip_version);
    encode_str(&mut out, "node_count");
    encode_u32(&mut out, 1);
    encode_str(&mut out, "record_size");
    encode_u16(&mut out, record_size);
    out
}

#[test]
fn probe_mmdb_magic_scan_128kib_boundary_and_invalid_metadata() {
    let mut builder = MmdbBuilder::new();
    builder
        .add_cidr("203.0.113.0/24", MmdbEntry::new().with_country("CN"))
        .expect("valid cidr");
    let valid = builder.build().expect("build");

    // 1. Append > 128 KiB of trailing bytes after valid MMDB -> magic pushed past 128 KiB window -> MissingMetadataMarker
    let mut shifted_over = valid.clone();
    shifted_over.resize(valid.len() + MAX_METADATA_SCAN_BYTES + 1, 0xAA);
    assert!(matches!(
        MmdbReader::from_bytes(Arc::from(shifted_over)),
        Err(GeoError::MissingMetadataMarker)
    ));

    // 2. Append trailing padding just within 128 KiB scan window -> still locates magic
    let magic_pos = valid
        .windows(METADATA_MAGIC.len())
        .rposition(|w| w == METADATA_MAGIC)
        .expect("magic present");
    let tail_from_magic = valid.len() - magic_pos;
    let max_safe_pad = MAX_METADATA_SCAN_BYTES - tail_from_magic;
    let mut shifted_exact = valid;
    shifted_exact.extend(std::iter::repeat_n(0x00, max_safe_pad));
    assert!(MmdbReader::from_bytes(Arc::from(shifted_exact)).is_ok());

    // 3. Invalid record_size values rejected
    for bad_rec_size in [0u16, 16, 20, 26, 31, 64] {
        let raw = build_single_node_24bit_v4(&[0xE0], bad_rec_size, 4);
        assert!(
            matches!(
                MmdbReader::from_bytes(Arc::from(raw)),
                Err(GeoError::UnsupportedRecordSize(sz)) if sz == bad_rec_size
            ),
            "record_size {bad_rec_size} must be rejected"
        );
    }

    // 4. Invalid ip_version values rejected
    for bad_ip_ver in [0u16, 3, 5, 7] {
        let raw = build_single_node_24bit_v4(&[0xE0], 24, bad_ip_ver);
        assert!(
            matches!(
                MmdbReader::from_bytes(Arc::from(raw)),
                Err(GeoError::UnsupportedIpVersion(v)) if v == bad_ip_ver
            ),
            "ip_version {bad_ip_ver} must be rejected"
        );
    }
}

#[test]
fn probe_mmdb_malformed_pointers_cycles_and_oom_guards() {
    let target_ip: IpAddr = "128.0.0.1".parse().expect("ip");

    // 1. Self-referential pointer at data offset 0 -> 0
    let mut self_loop = Vec::new();
    write_ptr_2b(&mut self_loop, 0);
    let r_self = MmdbReader::from_bytes(Arc::from(build_single_node_24bit_v4(&self_loop, 24, 4)))
        .expect("hdr");
    assert!(matches!(
        r_self.lookup_value(target_ip),
        Err(GeoError::PointerDepthExceeded)
    ));
    assert!(matches!(
        r_self.lookup(target_ip),
        Err(GeoError::PointerDepthExceeded)
    ));

    // 2. Two-node mutual pointer cycle: 0 -> 2, 2 -> 0
    let mut two_cycle = Vec::new();
    write_ptr_2b(&mut two_cycle, 2);
    write_ptr_2b(&mut two_cycle, 0);
    let r_two = MmdbReader::from_bytes(Arc::from(build_single_node_24bit_v4(&two_cycle, 24, 4)))
        .expect("hdr");
    assert!(matches!(
        r_two.lookup_value(target_ip),
        Err(GeoError::PointerDepthExceeded)
    ));

    // 3. 16-hop pointer chain succeeds; 17-hop fails with PointerDepthExceeded
    let make_chain = |hops: usize| -> Vec<u8> {
        let mut data = vec![0u8; 128];
        for hop in 0..hops {
            let mut p = Vec::new();
            let next = if hop + 1 == hops { 100 } else { (hop + 1) * 2 };
            write_ptr_2b(&mut p, next);
            data[hop * 2..hop * 2 + 2].copy_from_slice(&p);
        }
        let mut str_buf = Vec::new();
        encode_str(&mut str_buf, "ok");
        data[100..100 + str_buf.len()].copy_from_slice(&str_buf);
        data
    };
    let r16 = MmdbReader::from_bytes(Arc::from(build_single_node_24bit_v4(
        &make_chain(16),
        24,
        4,
    )))
    .expect("hdr");
    assert_eq!(
        r16.lookup_value(target_ip).expect("16 hops ok"),
        Some(MmdbValue::Utf8String("ok".to_owned()))
    );

    let r17 = MmdbReader::from_bytes(Arc::from(build_single_node_24bit_v4(
        &make_chain(17),
        24,
        4,
    )))
    .expect("hdr");
    assert!(matches!(
        r17.lookup_value(target_ip),
        Err(GeoError::PointerDepthExceeded)
    ));

    // 4. Huge Array (size = 16_000_000) and huge Map (size = 8_000_000) in tiny data section -> no OOM
    let mut huge_arr = Vec::new();
    encode_type_hdr(&mut huge_arr, 11, 16_000_000);
    let r_arr = MmdbReader::from_bytes(Arc::from(build_single_node_24bit_v4(&huge_arr, 24, 4)))
        .expect("hdr");
    assert!(matches!(
        r_arr.lookup_value(target_ip),
        Err(GeoError::TruncatedData { .. })
    ));

    let mut huge_map = Vec::new();
    encode_type_hdr(&mut huge_map, 7, 8_000_000);
    let r_map = MmdbReader::from_bytes(Arc::from(build_single_node_24bit_v4(&huge_map, 24, 4)))
        .expect("hdr");
    assert!(matches!(
        r_map.lookup_value(target_ip),
        Err(GeoError::TruncatedData { .. })
    ));
    assert!(matches!(
        r_map.lookup(target_ip),
        Err(GeoError::TruncatedData { .. })
    ));
}

#[test]
fn probe_28bit_cross_node_high_nibble_boundary() {
    // Construct a 28-bit IPv4 MMDB with 1 node where BOTH `left` and `right` require bits 24..27
    // (exceeding 24-bit range `0x00FF_FFFF` and sharing byte `node[3]`!):
    // - left  record = 0x0100_0011 = 1 + 16 + 0x0100_0000 (rel_offset = 0x0100_0000)
    // - right record = 0x0200_0000 ? Wait: let's keep data buffer ~16.8 MB:
    //   left  record = 0x0100_0011 -> rel_offset = 0x0100_0000 (16_777_216) -> "LEFT"
    //   right record = 0x0100_0021 -> Wait, we want DIFFERENT high nibbles in `node[3]`!
    //   Actually if left = 0x0100_0011 (16_777_216) and right = 0x0000_0011 (rel_offset = 0) ->
    //   `node[3]` = `(0x01 << 4) | 0x00 = 0x10`!
    //   Then flip in a second node or verify left != right in `node[3]`!
    //   Even better: 2 nodes!
    //   Node 0: bit 0 == 0 -> Node 1 (`left = 1`), bit 0 == 1 -> `right = 0x0100_0011` (`node[3] = 0x01`, lower nibble = 1)
    //   Node 1: bit 1 == 0 -> `left = 0x0100_0040` (`node[3] = 0x10`, upper nibble = 1), bit 1 == 1 -> `right = 2` (miss)
    let mut data_section = vec![0u8; 0x0100_0060];
    let mut s_right = Vec::new();
    encode_str(&mut s_right, "high-right-28");
    data_section[0..s_right.len()].copy_from_slice(&s_right);

    let mut s_left = Vec::new();
    encode_str(&mut s_left, "high-left-28");
    data_section[0x30..0x30 + s_left.len()].copy_from_slice(&s_left);

    // node_count = 2, min_data_record = 2 + 16 = 18
    // Node 0: left = 1, right = 18 + 0 = 18? Wait: we need right >= 0x0100_0000 to exercise nibble!
    // Place `s_right` at rel_offset = 0x0100_0000 (16_777_216) -> record = 18 + 0x0100_0000 = 0x0100_0012
    // Place `s_left` at rel_offset = 0x0100_0030 -> record = 18 + 0x0100_0030 = 0x0100_0042
    data_section[0x0100_0000..0x0100_0000 + s_right.len()].copy_from_slice(&s_right);
    data_section[0x0100_0030..0x0100_0030 + s_left.len()].copy_from_slice(&s_left);

    let pack_28 = |left: usize, right: usize| -> [u8; 7] {
        [
            ((left >> 16) & 0xFF) as u8,
            ((left >> 8) & 0xFF) as u8,
            (left & 0xFF) as u8,
            ((((left >> 24) & 0x0F) << 4) | ((right >> 24) & 0x0F)) as u8,
            ((right >> 16) & 0xFF) as u8,
            ((right >> 8) & 0xFF) as u8,
            (right & 0xFF) as u8,
        ]
    };

    let mut raw = Vec::new();
    // Node 0: left = 1, right = 0x0100_0012 (tests lower nibble `node[3] & 0x0F`)
    raw.extend_from_slice(&pack_28(1, 0x0100_0012));
    // Node 1: left = 0x0100_0042 (tests upper nibble `node[3] & 0xF0`), right = 2 (miss)
    raw.extend_from_slice(&pack_28(0x0100_0042, 2));
    raw.extend_from_slice(&[0u8; DATA_SEPARATOR_SIZE]);
    raw.extend_from_slice(&data_section);
    raw.extend_from_slice(METADATA_MAGIC);

    encode_type_hdr(&mut raw, 7, 5);
    encode_str(&mut raw, "binary_format_major_version");
    encode_u16(&mut raw, 2);
    encode_str(&mut raw, "binary_format_minor_version");
    encode_u16(&mut raw, 0);
    encode_str(&mut raw, "ip_version");
    encode_u16(&mut raw, 4);
    encode_str(&mut raw, "node_count");
    encode_u32(&mut raw, 2);
    encode_str(&mut raw, "record_size");
    encode_u16(&mut raw, 28);

    let reader = MmdbReader::from_bytes(Arc::from(raw)).expect("valid 28-bit mmdb");
    // 128.0.0.1 -> bit0=1 -> Node 0 right -> 0x0100_0012
    assert_eq!(
        reader
            .lookup_value(IpAddr::V4(Ipv4Addr::new(128, 0, 0, 1)))
            .expect("lookup ok"),
        Some(MmdbValue::Utf8String("high-right-28".to_owned()))
    );
    // 1.0.0.1 -> bit0=0, bit1=0 -> Node 1 left -> 0x0100_0042
    assert_eq!(
        reader
            .lookup_value(IpAddr::V4(Ipv4Addr::new(1, 0, 0, 1)))
            .expect("lookup ok"),
        Some(MmdbValue::Utf8String("high-left-28".to_owned()))
    );
    // 64.0.0.1 -> bit0=0, bit1=1 -> Node 1 right -> miss (2 == node_count)
    assert_eq!(
        reader
            .lookup_value(IpAddr::V4(Ipv4Addr::new(64, 0, 0, 1)))
            .expect("lookup ok"),
        None
    );
}

#[test]
fn probe_override_radix_trie_dual_stack_isolation_and_precedence() {
    // 1. ::/0 global IPv6 override MUST NOT shadow pure IPv4 addresses like 1.2.3.4
    let mut trie = OverrideRadixTrie::new();
    trie.insert(
        GeoOverrideEntry::new("v6-global-default", "::/0")
            .with_country("XX")
            .with_isp_tag("global-v6"),
    )
    .expect("valid ::/0");
    trie.insert(
        GeoOverrideEntry::new("v4-slash24", "1.2.3.0/24")
            .with_country("CN")
            .with_region("GD")
            .with_asn(4134),
    )
    .expect("valid /24");
    trie.insert(
        GeoOverrideEntry::new("v4-host32", "1.2.3.4/32")
            .with_region("SZ")
            .with_isp_tag("host-vip"),
    )
    .expect("valid /32");
    trie.insert_asn(
        4134,
        GeoOverrideEntry::new("asn-4134", "0.0.0.0/0")
            .with_isp_tag("ct-asn")
            .with_city("ASN-City"),
    );

    // Pure IPv4 outside /24 returns None (NOT shadowed by ::/0)
    assert!(
        trie.lookup(IpAddr::V4(Ipv4Addr::new(9, 9, 9, 9))).is_none(),
        "::/0 must not shadow pure IPv4"
    );
    // 0.0.0.0/0 must not shadow pure IPv6
    let mut v4_default_trie = OverrideRadixTrie::new();
    v4_default_trie
        .insert(GeoOverrideEntry::new("v4-default", "0.0.0.0/0").with_country("US"))
        .expect("valid 0.0.0.0/0");
    assert!(
        v4_default_trie
            .lookup(IpAddr::V6("2001:db8::1".parse::<Ipv6Addr>().expect("v6")))
            .is_none(),
        "0.0.0.0/0 must not shadow pure IPv6"
    );

    // Pure IPv6 hits ::/0
    assert_eq!(
        trie.lookup(IpAddr::V6("2001:db8::1".parse::<Ipv6Addr>().expect("v6")))
            .expect("v6 hit")
            .id,
        "v6-global-default"
    );

    // Precedence stack in GeoEngine: /32 > /24 > ASN > MMDB
    let mut builder = MmdbBuilder::new();
    builder
        .add_cidr(
            "1.2.3.0/24",
            MmdbEntry::new()
                .with_country("US")
                .with_region("CA")
                .with_city("MmdbCity")
                .with_asn(4134),
        )
        .expect("mmdb cidr");
    builder
        .add_cidr(
            "1.2.4.0/24",
            MmdbEntry::new()
                .with_country("CN")
                .with_region("ZJ")
                .with_city("Hangzhou")
                .with_asn(4134),
        )
        .expect("mmdb cidr 2");
    let mmdb = MmdbReader::from_bytes(Arc::from(builder.build().expect("build"))).expect("read");
    let engine = GeoEngine::with_state(Some(mmdb), trie);

    // 1.2.3.4 -> MMDB (US/CA/MmdbCity/4134) + ASN 4134 (isp_tag=ct-asn, city=ASN-City) + /32 (region=SZ, isp_tag=host-vip)
    let res_32 = engine.lookup(IpAddr::V4(Ipv4Addr::new(1, 2, 3, 4)));
    assert_eq!(res_32.country.as_deref(), Some("US")); // kept from MMDB since /32 & ASN didn't set country
    assert_eq!(res_32.city.as_deref(), Some("ASN-City")); // from ASN override
    assert_eq!(res_32.region.as_deref(), Some("SZ")); // /32 wins over MMDB CA
    assert_eq!(res_32.isp_tag.as_deref(), Some("host-vip")); // /32 wins over ASN ct-asn
    assert_eq!(res_32.matched_override_id.as_deref(), Some("v4-host32"));

    // 1.2.3.5 -> /24 (country=CN, region=GD, asn=4134) wins over ASN 4134 + MMDB
    let res_24 = engine.lookup(IpAddr::V4(Ipv4Addr::new(1, 2, 3, 5)));
    assert_eq!(res_24.country.as_deref(), Some("CN"));
    assert_eq!(res_24.region.as_deref(), Some("GD"));
    assert_eq!(res_24.isp_tag.as_deref(), Some("ct-asn"));
    assert_eq!(res_24.matched_override_id.as_deref(), Some("v4-slash24"));

    // 1.2.4.5 -> no CIDR match -> ASN 4134 enriches MMDB
    let res_asn = engine.lookup(IpAddr::V4(Ipv4Addr::new(1, 2, 4, 5)));
    assert_eq!(res_asn.country.as_deref(), Some("CN"));
    assert_eq!(res_asn.region.as_deref(), Some("ZJ"));
    assert_eq!(res_asn.city.as_deref(), Some("ASN-City"));
    assert_eq!(res_asn.isp_tag.as_deref(), Some("ct-asn"));

    // 8.8.8.8 -> miss everywhere (not shadowed by ::/0)
    assert!(
        engine
            .lookup(IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8)))
            .is_empty()
    );
}

#[test]
fn probe_concurrent_arcswap_no_tearing() {
    let make_mmdb = |city: &str, country: &str| -> Arc<[u8]> {
        let mut b = MmdbBuilder::new();
        b.add_cidr(
            "203.0.113.0/24",
            MmdbEntry::new()
                .with_country(country)
                .with_city(city)
                .with_asn(4134),
        )
        .expect("cidr");
        Arc::from(b.build().expect("build"))
    };

    let mmdb_a = make_mmdb("CityA", "CN");
    let mmdb_b = make_mmdb("CityB", "JP");
    let engine = Arc::new(GeoEngine::from_mmdb_bytes(Arc::clone(&mmdb_a)).expect("init"));
    engine
        .reload_override_entries(&[
            GeoOverrideEntry::new("ov-a-1", "203.0.113.0/25").with_region("REG-A"),
            GeoOverrideEntry::new("ov-a-2", "203.0.113.128/25").with_region("REG-A"),
        ])
        .expect("init ov");

    let stop = Arc::new(AtomicBool::new(false));
    let mut readers = Vec::new();
    for _ in 0..6 {
        let eng = Arc::clone(&engine);
        let st = Arc::clone(&stop);
        readers.push(thread::spawn(move || {
            let ip1 = IpAddr::V4(Ipv4Addr::new(203, 0, 113, 10));
            let ip2 = IpAddr::V4(Ipv4Addr::new(203, 0, 113, 200));
            while !st.load(Ordering::Relaxed) {
                let r1 = eng.lookup(ip1);
                let r2 = eng.lookup(ip2);
                match r1.city.as_deref() {
                    Some("CityA") => assert_eq!(r1.country.as_deref(), Some("CN")),
                    Some("CityB") => assert_eq!(r1.country.as_deref(), Some("JP")),
                    other => panic!("torn MMDB read observed: {other:?}"),
                }
                assert!(
                    matches!(r1.region.as_deref(), Some("REG-A" | "REG-B")),
                    "unexpected region1: {:?}",
                    r1.region
                );
                assert!(
                    matches!(r2.region.as_deref(), Some("REG-A" | "REG-B")),
                    "unexpected region2: {:?}",
                    r2.region
                );
            }
        }));
    }

    for iter in 0..40 {
        if iter % 2 == 0 {
            engine
                .reload_mmdb_bytes(Arc::clone(&mmdb_b))
                .expect("mmdb b");
            engine
                .reload_override_entries(&[
                    GeoOverrideEntry::new("ov-b-1", "203.0.113.0/25").with_region("REG-B"),
                    GeoOverrideEntry::new("ov-b-2", "203.0.113.128/25").with_region("REG-B"),
                ])
                .expect("ov b");
        } else {
            engine
                .reload_mmdb_bytes(Arc::clone(&mmdb_a))
                .expect("mmdb a");
            engine
                .reload_override_entries(&[
                    GeoOverrideEntry::new("ov-a-1", "203.0.113.0/25").with_region("REG-A"),
                    GeoOverrideEntry::new("ov-a-2", "203.0.113.128/25").with_region("REG-A"),
                ])
                .expect("ov a");
        }
    }

    stop.store(true, Ordering::Relaxed);
    for r in readers {
        r.join().expect("reader clean");
    }
    let _ = BTreeMap::<String, String>::new();
}
