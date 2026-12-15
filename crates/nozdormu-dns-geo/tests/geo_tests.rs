//! Integration tests for `nozdormu-dns-geo`.

use std::net::IpAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::thread;

use nozdormu_dns_geo::{
    GeoEngine, GeoError, GeoOverrideEntry, MmdbBuilder, MmdbEntry, MmdbReader, OverrideRadixTrie,
    haversine_km,
};

fn sample_builder(ip_version: u16, record_size: u16) -> Result<MmdbBuilder, GeoError> {
    let mut b = MmdbBuilder::new()
        .with_ip_version(ip_version)?
        .with_record_size(record_size)?
        .with_database_type("Nozdormu-Test-City-ASN")
        .with_build_epoch(1_765_776_000);

    b.add_cidr(
        "203.0.113.0/24",
        MmdbEntry::new()
            .with_country("CN")
            .with_region("BJ")
            .with_city("Beijing")
            .with_coords(39.9042, 116.4074)
            .with_asn(4134)
            .with_as_org("Chinanet"),
    )?;

    // Overlapping broader prefix & sibling narrower prefix
    b.add_cidr(
        "198.51.0.0/16",
        MmdbEntry::new()
            .with_country("CN")
            .with_region("SH")
            .with_city("Shanghai")
            .with_coords(31.2304, 121.4737)
            .with_asn(4837)
            .with_as_org("China169"),
    )?;
    b.add_cidr(
        "198.51.100.0/24",
        MmdbEntry::new()
            .with_country("US")
            .with_region("VA")
            .with_city("Ashburn")
            .with_coords(39.0438, -77.4874)
            .with_asn(15169)
            .with_as_org("Google LLC"),
    )?;

    // Duplicate entry to exercise data deduplication
    b.add_cidr(
        "203.0.114.0/24",
        MmdbEntry::new()
            .with_country("CN")
            .with_region("BJ")
            .with_city("Beijing")
            .with_coords(39.9042, 116.4074)
            .with_asn(4134)
            .with_as_org("Chinanet"),
    )?;

    if ip_version == 6 {
        b.add_cidr(
            "2001:db8:1::/48",
            MmdbEntry::new()
                .with_country("DE")
                .with_region("HE")
                .with_city("Frankfurt")
                .with_coords(50.1109, 8.6821)
                .with_asn(3320)
                .with_as_org("Deutsche Telekom"),
        )?;
    }

    Ok(b)
}

#[test]
fn mmdb_builder_and_reader_roundtrip_24_28_32_bits() {
    for record_size in [24u16, 28, 32] {
        let builder = sample_builder(6, record_size).expect("builder ok");
        let bytes1 = builder.build().expect("build 1 ok");
        let bytes2 = builder.build().expect("build 2 ok");
        assert_eq!(bytes1, bytes2, "MmdbBuilder must be deterministic");

        let reader = MmdbReader::from_bytes(Arc::from(bytes1.clone())).expect("parse ok");
        assert_eq!(reader.metadata().record_size, record_size);
        assert_eq!(reader.metadata().ip_version, 6);
        assert_eq!(reader.metadata().database_type, "Nozdormu-Test-City-ASN");
        assert_eq!(reader.metadata().build_epoch, 1_765_776_000);

        // IPv4 lookup via ::/96 prescan
        let bj = reader
            .lookup("203.0.113.42".parse().expect("ip"))
            .expect("ok")
            .expect("hit");
        assert_eq!(bj.country.as_deref(), Some("CN"));
        assert_eq!(bj.region.as_deref(), Some("BJ"));
        assert_eq!(bj.city.as_deref(), Some("Beijing"));
        assert_eq!(bj.asn, Some(4134));
        assert_eq!(bj.as_org.as_deref(), Some("Chinanet"));

        // Deduplicated sibling IPv4 CIDR
        let bj2 = reader
            .lookup("203.0.114.99".parse().expect("ip"))
            .expect("ok")
            .expect("hit");
        assert_eq!(bj, bj2);

        // LPM: /24 overrides /16 while sibling stays /16
        let us = reader
            .lookup("198.51.100.7".parse().expect("ip"))
            .expect("ok")
            .expect("hit");
        assert_eq!(us.country.as_deref(), Some("US"));
        assert_eq!(us.region.as_deref(), Some("VA"));
        assert_eq!(us.asn, Some(15169));

        let sh = reader
            .lookup("198.51.101.7".parse().expect("ip"))
            .expect("ok")
            .expect("hit");
        assert_eq!(sh.country.as_deref(), Some("CN"));
        assert_eq!(sh.region.as_deref(), Some("SH"));
        assert_eq!(sh.asn, Some(4837));

        // IPv6 lookup
        let de = reader
            .lookup("2001:db8:1::1234".parse().expect("ip"))
            .expect("ok")
            .expect("hit");
        assert_eq!(de.country.as_deref(), Some("DE"));
        assert_eq!(de.city.as_deref(), Some("Frankfurt"));
        assert_eq!(de.asn, Some(3320));

        // v4-mapped IPv6 lookup
        let mapped = reader
            .lookup("::ffff:203.0.113.42".parse().expect("ip"))
            .expect("ok")
            .expect("hit");
        assert_eq!(mapped.country.as_deref(), Some("CN"));
        assert_eq!(mapped.asn, Some(4134));

        // Miss
        assert!(
            reader
                .lookup("9.9.9.9".parse().expect("ip"))
                .expect("ok")
                .is_none()
        );

        // File-based MmdbReader::open
        let tmp = tempfile::NamedTempFile::new().expect("temp file");
        std::fs::write(tmp.path(), &bytes1).expect("write mmdb");
        let file_reader = MmdbReader::open(tmp.path()).expect("open ok");
        assert_eq!(
            file_reader
                .lookup("203.0.113.1".parse().expect("ip"))
                .expect("ok"),
            Some(bj)
        );
    }
}

#[test]
fn ipv4_only_mmdb_rejects_v6_insert_and_returns_none_for_v6_lookup() {
    for record_size in [24u16, 28, 32] {
        let mut builder = sample_builder(4, record_size).expect("builder ok");
        let err = builder
            .add_cidr("2001:db8::/32", MmdbEntry::new().with_country("US"))
            .expect_err("v6 cidr must fail on v4 builder");
        assert!(matches!(err, GeoError::InvalidCidr { .. }));

        let bytes = builder.build().expect("build v4 ok");
        let reader = MmdbReader::from_bytes(Arc::from(bytes)).expect("parse v4 ok");
        assert_eq!(reader.metadata().ip_version, 4);

        let hit = reader
            .lookup("203.0.113.5".parse().expect("ip"))
            .expect("ok")
            .expect("hit");
        assert_eq!(hit.country.as_deref(), Some("CN"));

        assert!(
            reader
                .lookup("2001:db8:1::1".parse().expect("ip"))
                .expect("ok")
                .is_none()
        );
    }
}

#[test]
fn radix_override_trie_lpm_dual_stack_and_v4_mapped() {
    let mut trie = OverrideRadixTrie::new();
    trie.insert(
        GeoOverrideEntry::new("r-broad", "10.0.0.0/8")
            .with_country("CN")
            .with_isp_tag("backbone"),
    )
    .expect("valid");
    trie.insert(
        GeoOverrideEntry::new("r-mid", "10.20.0.0/16")
            .with_country("CN")
            .with_region("GD")
            .with_isp_tag("ct"),
    )
    .expect("valid");
    trie.insert(
        GeoOverrideEntry::new("r-host", "10.20.30.40/32")
            .with_region("SZ")
            .with_asn(4134),
    )
    .expect("valid");
    trie.insert(
        GeoOverrideEntry::new("r-v6", "2001:db8:abcd::/48")
            .with_country("JP")
            .with_region("13")
            .with_isp_tag("ntt"),
    )
    .expect("valid");
    trie.insert(GeoOverrideEntry::new("r-v6-default", "::/0").with_country("ZZ"))
        .expect("valid");

    assert_eq!(trie.len(), 5);

    // Exact /32 wins over /16 and /8
    let h = trie
        .lookup("10.20.30.40".parse::<IpAddr>().expect("ip"))
        .expect("hit");
    assert_eq!(h.id, "r-host");

    // Sibling in /16 hits /16
    let m = trie
        .lookup("10.20.30.41".parse::<IpAddr>().expect("ip"))
        .expect("hit");
    assert_eq!(m.id, "r-mid");

    // v4-mapped hits /16 IPv4 rule (not ::/0!)
    let mapped = trie
        .lookup("::ffff:10.20.30.41".parse::<IpAddr>().expect("ip"))
        .expect("hit");
    assert_eq!(mapped.id, "r-mid");

    // Pure IPv4 miss is NOT shadowed by IPv6 ::/0
    assert!(
        trie.lookup("8.8.8.8".parse::<IpAddr>().expect("ip"))
            .is_none()
    );

    // IPv6 specific /48 beats ::/0
    let v6 = trie
        .lookup("2001:db8:abcd::1".parse::<IpAddr>().expect("ip"))
        .expect("hit");
    assert_eq!(v6.id, "r-v6");
}

#[test]
fn geo_engine_partial_overlay_and_concurrent_arcswap_reload() {
    let mmdb_bytes_v1 = Arc::<[u8]>::from(
        sample_builder(6, 28)
            .expect("builder")
            .build()
            .expect("build ok"),
    );
    let engine = Arc::new(GeoEngine::from_mmdb_bytes(mmdb_bytes_v1).expect("engine ok"));

    let mut trie = OverrideRadixTrie::new();
    // Partial override: only overrides region + isp_tag; keeps MMDB country/city/coords/asn
    trie.insert(
        GeoOverrideEntry::new("override-bj-vip", "203.0.113.128/25")
            .with_region("BJ-VIP")
            .with_isp_tag("ct-vip"),
    )
    .expect("valid");
    // ASN-level override enrichment for ASN 4837
    trie.insert_asn(
        4837,
        GeoOverrideEntry::new("asn-4837-tag", "0.0.0.0/0").with_isp_tag("cu"),
    );
    engine.reload_overrides(trie);

    let merged = engine.lookup("203.0.113.200".parse().expect("ip"));
    assert_eq!(merged.country.as_deref(), Some("CN"));
    assert_eq!(merged.region.as_deref(), Some("BJ-VIP"));
    assert_eq!(merged.city.as_deref(), Some("Beijing"));
    assert_eq!(merged.asn, Some(4134));
    assert_eq!(merged.isp_tag.as_deref(), Some("ct-vip"));
    assert_eq!(
        merged.matched_override_id.as_deref(),
        Some("override-bj-vip")
    );

    let asn_enriched = engine.lookup("198.51.101.7".parse().expect("ip"));
    assert_eq!(asn_enriched.asn, Some(4837));
    assert_eq!(asn_enriched.isp_tag.as_deref(), Some("cu"));
    assert_eq!(
        asn_enriched.matched_override_id.as_deref(),
        Some("asn-4837-tag")
    );

    // Invalid reload leaves existing state intact
    assert!(
        engine
            .reload_mmdb_bytes(Arc::from(b"corrupt".to_vec()))
            .is_err()
    );
    assert!(engine.has_mmdb());

    // Concurrent lock-free lookups while hot-swapping MMDB & overrides
    let stop = Arc::new(AtomicBool::new(false));
    let mut readers = Vec::new();
    for _ in 0..4 {
        let eng = Arc::clone(&engine);
        let st = Arc::clone(&stop);
        readers.push(thread::spawn(move || {
            let ip: IpAddr = "203.0.113.200".parse().expect("ip");
            while !st.load(Ordering::Relaxed) {
                let res = eng.lookup(ip);
                assert_eq!(res.country.as_deref(), Some("CN"));
            }
        }));
    }

    let mut b2 = MmdbBuilder::new().with_record_size(32).expect("32");
    b2.add_cidr(
        "203.0.113.0/24",
        MmdbEntry::new()
            .with_country("CN")
            .with_region("BJ")
            .with_city("Beijing-V2")
            .with_asn(4134),
    )
    .expect("valid");
    let mmdb_bytes_v2 = Arc::<[u8]>::from(b2.build().expect("build v2"));

    for i in 0..20 {
        engine
            .reload_mmdb_bytes(Arc::clone(&mmdb_bytes_v2))
            .expect("reload ok");
        engine
            .reload_override_entries(&[GeoOverrideEntry::new(
                format!("ov-{i}"),
                "203.0.113.128/25",
            )
            .with_region("BJ-HOT")])
            .expect("reload overrides ok");
    }

    stop.store(true, Ordering::Relaxed);
    for h in readers {
        h.join().expect("reader thread clean");
    }

    let after = engine.lookup("203.0.113.200".parse().expect("ip"));
    assert_eq!(after.city.as_deref(), Some("Beijing-V2"));
    assert_eq!(after.region.as_deref(), Some("BJ-HOT"));
}

#[test]
fn haversine_distance_accuracy_and_antipodal_stability() {
    assert!((haversine_km(39.9042, 116.4074, 39.9042, 116.4074)).abs() < 1e-9);

    // Beijing -> Shanghai (~1068 km)
    let bj_sh = haversine_km(39.9042, 116.4074, 31.2304, 121.4737);
    assert!((bj_sh - 1068.0).abs() < 10.0, "bj_sh={bj_sh}");

    // Beijing -> New York (~10989 km)
    let bj_ny = haversine_km(39.9042, 116.4074, 40.7128, -74.0060);
    assert!((bj_ny - 10989.0).abs() < 30.0, "bj_ny={bj_ny}");

    // Antipodal points must not produce NaN
    let anti = haversine_km(0.0, 0.0, 0.0, 180.0);
    assert!(anti.is_finite());
    assert!((anti - std::f64::consts::PI * 6371.0).abs() < 1e-6);
}

#[test]
fn geo_lookup_ref_zero_copy_matches_owned_lookup_with_overrides() {
    let mut builder = MmdbBuilder::new().with_database_type("Nozdormu-ZeroCopy");
    builder
        .add_cidr(
            "198.51.100.0/24",
            MmdbEntry::new()
                .with_country("CN")
                .with_region("GD")
                .with_city("Shenzhen")
                .with_asn(4134)
                .with_coords(22.5431, 114.0579),
        )
        .expect("add cidr");
    let mmdb_bytes = Arc::<[u8]>::from(builder.build().expect("build"));
    let engine = GeoEngine::from_mmdb_bytes(mmdb_bytes).expect("engine");
    engine
        .reload_override_entries(&[GeoOverrideEntry::new("ovr-ct", "198.51.100.0/25")
            .with_isp_tag("ct")
            .with_region("SZ")])
        .expect("override");

    let ip: IpAddr = "198.51.100.10".parse().expect("ip");
    let owned = engine.lookup(ip);
    let guard = engine.load_state();
    let borrowed = guard.lookup_ref(ip);
    assert_eq!(borrowed.country, Some("CN"));
    assert_eq!(borrowed.region, Some("SZ"));
    assert_eq!(borrowed.city, Some("Shenzhen"));
    assert_eq!(borrowed.isp_tag, Some("ct"));
    assert_eq!(borrowed.asn, Some(4134));
    assert_eq!(borrowed.to_owned_result(), owned);
}
