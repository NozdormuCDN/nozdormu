use std::collections::BTreeMap;
use std::net::IpAddr;
use std::sync::Arc;

use crate::error::GeoError;
use crate::mmdb::builder::{encode_mmdb_value, write_pointer, write_type_header};
use crate::mmdb::types::{DATA_SEPARATOR_SIZE, DataType, METADATA_MAGIC};
use crate::mmdb::{MmdbBuilder, MmdbEntry, MmdbReader, MmdbValue};

fn build_synthetic_single_record_v4(data_section: &[u8]) -> Vec<u8> {
    // 1 node (node_count = 1), record_size = 24
    // left = 1 (miss), right = 1 + 16 + 0 = 17 (128.0.0.0/1 -> data offset 0)
    let mut out = Vec::new();
    // left = 1
    out.extend_from_slice(&[0x00, 0x00, 0x01]);
    // right = 17
    out.extend_from_slice(&[0x00, 0x00, 17]);
    // 16B separator
    out.extend_from_slice(&[0u8; DATA_SEPARATOR_SIZE]);
    // data section
    out.extend_from_slice(data_section);
    // metadata marker
    out.extend_from_slice(METADATA_MAGIC);

    let mut meta = BTreeMap::new();
    meta.insert(
        "binary_format_major_version".to_owned(),
        MmdbValue::Uint16(2),
    );
    meta.insert(
        "binary_format_minor_version".to_owned(),
        MmdbValue::Uint16(0),
    );
    meta.insert("build_epoch".to_owned(), MmdbValue::Uint64(1_700_000_000));
    meta.insert(
        "database_type".to_owned(),
        MmdbValue::Utf8String("Synthetic-Test".to_owned()),
    );
    meta.insert("ip_version".to_owned(), MmdbValue::Uint16(4));
    meta.insert("node_count".to_owned(), MmdbValue::Uint32(1));
    meta.insert("record_size".to_owned(), MmdbValue::Uint16(24));
    encode_mmdb_value(&mut out, &MmdbValue::Map(meta));
    out
}

#[test]
fn decodes_all_mmdb_data_types_including_booleans_and_extended() {
    let mut inner = BTreeMap::new();
    inner.insert(
        "str_short".to_owned(),
        MmdbValue::Utf8String("hello".to_owned()),
    );
    inner.insert("str_29".to_owned(), MmdbValue::Utf8String("a".repeat(35)));
    inner.insert("str_30".to_owned(), MmdbValue::Utf8String("b".repeat(310)));
    inner.insert("double".to_owned(), MmdbValue::Double(39.9042));
    inner.insert("float".to_owned(), MmdbValue::Float(12.5));
    inner.insert("bytes".to_owned(), MmdbValue::Bytes(vec![1, 2, 3, 255]));
    inner.insert("u16_zero".to_owned(), MmdbValue::Uint16(0));
    inner.insert("u16_val".to_owned(), MmdbValue::Uint16(515));
    inner.insert("u32_val".to_owned(), MmdbValue::Uint32(0xDEAD_BEEF));
    inner.insert("i32_pos".to_owned(), MmdbValue::Int32(42));
    inner.insert("i32_neg".to_owned(), MmdbValue::Int32(-123_456));
    inner.insert(
        "u64_val".to_owned(),
        MmdbValue::Uint64(0x0102_0304_0506_0708),
    );
    inner.insert(
        "u128_val".to_owned(),
        MmdbValue::Uint128(0x0011_2233_4455_6677_8899_AABB_CCDD_EEFF),
    );
    inner.insert("bool_false".to_owned(), MmdbValue::Boolean(false));
    inner.insert("bool_true".to_owned(), MmdbValue::Boolean(true));
    inner.insert(
        "arr".to_owned(),
        MmdbValue::Array(vec![
            MmdbValue::Boolean(true),
            MmdbValue::Boolean(false),
            MmdbValue::Utf8String("tail".to_owned()),
        ]),
    );

    let mut data_section = Vec::new();
    let expected = MmdbValue::Map(inner);
    encode_mmdb_value(&mut data_section, &expected);

    let raw = build_synthetic_single_record_v4(&data_section);
    let reader = MmdbReader::from_bytes(Arc::from(raw)).expect("valid synthetic mmdb");

    let hit = reader
        .lookup_value(IpAddr::from([128, 0, 0, 1]))
        .expect("lookup ok")
        .expect("record present");
    assert_eq!(hit, expected);

    let miss = reader
        .lookup_value(IpAddr::from([1, 2, 3, 4]))
        .expect("lookup ok");
    assert!(miss.is_none());
}

#[test]
fn decodes_all_four_pointer_tiers() {
    // Build a data section with targets at offsets:
    // - tier 0 (< 2048): offset 10
    // - tier 1 (2048..526_336): offset 2060
    // - tier 2 (>= 526_336): offset 526_400
    // - tier 3 (explicit 0x38 32-bit pointer): pointing to offset 2060
    let mut data = vec![0u8; 527_000];

    // Write target strings at offsets 32, 2060, 526_400
    let write_str_at = |buf: &mut Vec<u8>, off: usize, s: &str| {
        let mut tmp = Vec::new();
        write_type_header(&mut tmp, DataType::Utf8String, s.len());
        tmp.extend_from_slice(s.as_bytes());
        buf[off..off + tmp.len()].copy_from_slice(&tmp);
    };
    write_str_at(&mut data, 32, "tier0");
    write_str_at(&mut data, 2060, "tier1");
    write_str_at(&mut data, 526_400, "tier2");

    // At offset 0: Array of 4 pointers using tier 0, 1, 2, 3
    let mut arr_hdr = Vec::new();
    write_type_header(&mut arr_hdr, DataType::Array, 4);
    write_pointer(&mut arr_hdr, 32);
    write_pointer(&mut arr_hdr, 2060);
    write_pointer(&mut arr_hdr, 526_400);
    // Explicit 32-bit pointer (pointer_size = 3 => ctrl 0x38)
    arr_hdr.push(0x38);
    arr_hdr.extend_from_slice(&2060u32.to_be_bytes());
    data[0..arr_hdr.len()].copy_from_slice(&arr_hdr);

    let raw = build_synthetic_single_record_v4(&data);
    let reader = MmdbReader::from_bytes(Arc::from(raw)).expect("valid multi-tier pointers");
    let val = reader
        .lookup_value(IpAddr::from([128, 0, 0, 1]))
        .expect("lookup ok")
        .expect("record present");

    assert_eq!(
        val,
        MmdbValue::Array(vec![
            MmdbValue::Utf8String("tier0".to_owned()),
            MmdbValue::Utf8String("tier1".to_owned()),
            MmdbValue::Utf8String("tier2".to_owned()),
            MmdbValue::Utf8String("tier1".to_owned()),
        ])
    );
}

#[test]
fn pointer_depth_limit_allows_16_and_rejects_17_and_cycles() {
    // Chain of 16 pointers -> string at offset 100 (succeeds)
    let mut data_16 = vec![0u8; 128];
    for hop in 0..16usize {
        let mut p = Vec::new();
        let next = if hop == 15 { 100 } else { (hop + 1) * 2 };
        write_pointer(&mut p, next);
        data_16[hop * 2..hop * 2 + 2].copy_from_slice(&p);
    }
    let mut target = Vec::new();
    write_type_header(&mut target, DataType::Utf8String, 2);
    target.extend_from_slice(b"ok");
    data_16[100..100 + target.len()].copy_from_slice(&target);

    let reader_16 = MmdbReader::from_bytes(Arc::from(build_synthetic_single_record_v4(&data_16)))
        .expect("valid 16-hop db");
    let val = reader_16
        .lookup_value(IpAddr::from([128, 0, 0, 1]))
        .expect("16 hops should succeed")
        .expect("present");
    assert_eq!(val, MmdbValue::Utf8String("ok".to_owned()));

    // Chain of 17 pointers -> must fail with PointerDepthExceeded
    let mut data_17 = vec![0u8; 128];
    for hop in 0..17usize {
        let mut p = Vec::new();
        let next = if hop == 16 { 100 } else { (hop + 1) * 2 };
        write_pointer(&mut p, next);
        data_17[hop * 2..hop * 2 + 2].copy_from_slice(&p);
    }
    data_17[100..100 + target.len()].copy_from_slice(&target);

    let reader_17 = MmdbReader::from_bytes(Arc::from(build_synthetic_single_record_v4(&data_17)))
        .expect("header parses");
    let err = reader_17
        .lookup_value(IpAddr::from([128, 0, 0, 1]))
        .expect_err("17 hops must be rejected");
    assert!(matches!(err, GeoError::PointerDepthExceeded));

    // Direct self-referential pointer loop at offset 0 -> 0
    let mut data_cycle = Vec::new();
    write_pointer(&mut data_cycle, 0);
    data_cycle.push(0); // padding so offset 0 < end
    let reader_cycle =
        MmdbReader::from_bytes(Arc::from(build_synthetic_single_record_v4(&data_cycle)))
            .expect("header parses");
    let err_cycle = reader_cycle
        .lookup(IpAddr::from([128, 0, 0, 1]))
        .expect_err("cycle must fail");
    assert!(matches!(err_cycle, GeoError::PointerDepthExceeded));

    // Self-referential array containing pointer back to offset 0 (no stack overflow!)
    let mut data_self_arr = Vec::new();
    write_type_header(&mut data_self_arr, DataType::Array, 1);
    write_pointer(&mut data_self_arr, 0);
    let reader_self_arr =
        MmdbReader::from_bytes(Arc::from(build_synthetic_single_record_v4(&data_self_arr)))
            .expect("header parses");
    let err_arr = reader_self_arr
        .lookup_value(IpAddr::from([128, 0, 0, 1]))
        .expect_err("self-referential array must fail");
    assert!(matches!(err_arr, GeoError::PointerDepthExceeded));
}

#[test]
fn rejects_malformed_and_truncated_mmdb() {
    // Missing metadata magic
    assert!(matches!(
        MmdbReader::from_bytes(Arc::from(b"not an mmdb".to_vec())),
        Err(GeoError::MissingMetadataMarker)
    ));

    // Truncated before data_section_start
    let mut builder = MmdbBuilder::new();
    builder
        .add_cidr(
            "203.0.113.0/24",
            MmdbEntry::new().with_country("CN").with_asn(4134),
        )
        .expect("valid cidr");
    let valid = builder.build().expect("build ok");
    assert!(MmdbReader::from_bytes(Arc::from(valid[..valid.len() - 4].to_vec())).is_err());

    // Invalid record falling inside 16B separator gap (node_count < record < node_count + 16)
    let mut bad_gap = build_synthetic_single_record_v4(&[0xE0]); // empty map
    // Set right branch to node_count + 5 = 6 (inside separator gap!)
    bad_gap[5] = 6;
    let reader_gap = MmdbReader::from_bytes(Arc::from(bad_gap)).expect("metadata valid");
    let err = reader_gap
        .lookup(IpAddr::from([128, 0, 0, 1]))
        .expect_err("separator-gap record must fail");
    assert!(matches!(err, GeoError::InvalidTreeRecord { .. }));

    // Absurd array size in tiny buffer must fail immediately without OOM
    let mut absurd_arr = Vec::new();
    write_type_header(&mut absurd_arr, DataType::Array, 1_000_000);
    let reader_absurd =
        MmdbReader::from_bytes(Arc::from(build_synthetic_single_record_v4(&absurd_arr)))
            .expect("metadata valid");
    let err_absurd = reader_absurd
        .lookup_value(IpAddr::from([128, 0, 0, 1]))
        .expect_err("truncated array must fail");
    assert!(matches!(err_absurd, GeoError::TruncatedData { .. }));
}
