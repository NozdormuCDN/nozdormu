#![allow(clippy::unwrap_used, clippy::expect_used, clippy::too_many_lines)]
//! Gate 2 Orthogonal Challenger adversarial probes for `nozdormu-dns-agent`:
//! - `NOZDNSS1` + `NOZKEMK1` single-bit tampering across every header/crypto field (`magic`,
//!   1568B `kem_ct`, 16B `hkdf_salt`, 12B `nonce`, ciphertext, `AES-GCM` tag), truncation at every
//!   boundary, wrong key file, empty files, and corrupted `DnsAgent::start` cold-boot rejection
//! - `DeltaBatch` continuity attacks (`from_rev` gap, duplicate/regressed revision, `to_rev`
//!   regression, non-contiguous event revisions, empty batch advancing rev, `DeleteDnssecKey` &
//!   `DeleteZone` cascade consistency)
//! - End-to-end `mTLS` `HTTP/2` `/hub/v1/dns-stream` `DeltaContinuity` full-resync recovery

use std::convert::Infallible;
use std::fs;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::task::{Context, Poll};
use std::time::Duration;

use bytes::{Bytes, BytesMut};
use http::{Method, Request, Response, StatusCode};
use http_body_util::BodyExt as _;
use hyper::body::{Body, Frame, Incoming};
use hyper::service::service_fn;
use hyper_util::rt::{TokioExecutor, TokioIo};
use nozdormu_dns_agent::{
    AgentError, DNS_SNAPSHOT_MAGIC_V1, DnsAgent, DnsAgentConfig, DnsSnapshotCipher,
    DnsStateApplier, KEM_KEY_V1_LEN, KEY_MAGIC_V1, NodeIdentity, NodeIdentityStore,
};
use nozdormu_dns_dnssec::{
    DNSSEC_ALG_ECDSAP256SHA256, DnssecKeyPair, compute_key_tag, dnskey_rdata_from_public_key,
};
use nozdormu_dns_geo::GeoEngine;
use nozdormu_dns_gslb::{AuthoritativeEngine, QueryContext};
use nozdormu_dns_wire::{DnsMessage, DnsName, DnsQuestion, RCode, RData, RecordType};
use nozdormu_proto::tls::cluster_mtls_provider;
use nozdormu_proto::{
    CtrlToDnsFrame, DEFAULT_MAX_FRAME_BYTES, DnsClusterSnapshot, DnsConfigDeltaOp, DnsRecordConfig,
    DnsRecordData, DnsRecordId, DnsRevisionEvent, DnsToCtrlFrame, DnsZoneConfig, DnsZoneId,
    EdgeDnssecKeyMaterial, EnrollResponse, NodeId, Revision, SecretBytes, TenantId, encode_frame,
    try_decode_frame,
};
use rcgen::{
    CertificateParams, ExtendedKeyUsagePurpose, IsCa, Issuer, KeyPair, PKCS_ML_DSA_65, SanType,
    string::Ia5String,
};
use rustls::ServerConfig;
use rustls::pki_types::pem::PemObject as _;
use rustls::pki_types::{CertificateDer, PrivateKeyDer};
use rustls::server::WebPkiClientVerifier;
use tempfile::TempDir;
use tokio::net::TcpListener;
use tokio::sync::mpsc;
use tokio_rustls::TlsAcceptor;

const KEM_CT_OFFSET: usize = 8;
const KEM_CT_LEN: usize = 1568;
const SALT_OFFSET: usize = KEM_CT_OFFSET + KEM_CT_LEN;
const SALT_LEN: usize = 16;
const NONCE_OFFSET: usize = SALT_OFFSET + SALT_LEN;
const NONCE_LEN: usize = 12;
const CIPHERTEXT_OFFSET: usize = NONCE_OFFSET + NONCE_LEN;
const GCM_TAG_LEN: usize = 16;

fn sample_zone(zone_id: &str, origin: &str, dnssec_enabled: bool) -> DnsZoneConfig {
    DnsZoneConfig {
        id: DnsZoneId::new(zone_id),
        tenant_id: TenantId::new("t-challenger"),
        origin: origin.to_owned(),
        primary_ns: format!("ns1.{origin}"),
        admin_mbox: format!("hostmaster.{origin}"),
        soa_serial: 1,
        refresh_secs: 3600,
        retry_secs: 600,
        expire_secs: 86400,
        minimum_ttl_secs: 60,
        ns_records: vec![format!("ns1.{origin}")],
        dnssec_enabled,
        enabled: true,
    }
}

fn sample_record(rec_id: &str, zone_id: &str, name: &str, ip: Ipv4Addr) -> DnsRecordConfig {
    DnsRecordConfig {
        id: DnsRecordId::new(rec_id),
        zone_id: DnsZoneId::new(zone_id),
        tenant_id: TenantId::new("t-challenger"),
        name: name.to_owned(),
        ttl: 60,
        geo_view: None,
        asn_filter: Vec::new(),
        enabled: true,
        data: DnsRecordData::A(ip),
    }
}

fn gen_dnssec_material(zone_id: &str, is_ksk: bool, active: bool) -> EdgeDnssecKeyMaterial {
    let pair = DnssecKeyPair::generate().unwrap();
    let flags = if is_ksk { 257 } else { 256 };
    let dnskey = dnskey_rdata_from_public_key(flags, pair.public_key_sec1()).unwrap();
    let rdata = dnskey.encode();
    let key_tag = compute_key_tag(&rdata);
    let role = if is_ksk { "ksk" } else { "zsk" };
    EdgeDnssecKeyMaterial {
        key_id: format!("{zone_id}:{role}:{key_tag}"),
        zone_id: DnsZoneId::new(zone_id),
        key_tag,
        algorithm: DNSSEC_ALG_ECDSAP256SHA256,
        is_ksk,
        active,
        dnskey_rdata: rdata,
        private_key_pkcs8_der: SecretBytes::new(pair.to_pkcs8_der().unwrap().to_vec()),
    }
}

#[test]
fn nozdnss1_and_nozkemk1_single_bit_tamper_truncation_wrong_key_and_empty_files() {
    let dir = TempDir::new().unwrap();
    let key_path = dir.path().join("dns_snapshot.key");
    let snap_path = dir.path().join("dns_snapshot.enc");

    let cipher = DnsSnapshotCipher::load_or_generate(&key_path).unwrap();
    let snapshot = DnsClusterSnapshot {
        revision: Revision::new(42),
        zones: vec![sample_zone("z1", "probe.example.test", false)],
        records: vec![sample_record(
            "r1",
            "z1",
            "www",
            Ipv4Addr::new(192, 0, 2, 10),
        )],
        gslb_pools: Vec::new(),
        dnssec_keys: Vec::new(),
        geo_overrides: Vec::new(),
        health: None,
    };
    cipher.save_snapshot(&snap_path, &snapshot).unwrap();

    let raw_enc = fs::read(&snap_path).unwrap();
    assert!(raw_enc.starts_with(DNS_SNAPSHOT_MAGIC_V1));
    assert!(raw_enc.len() > CIPHERTEXT_OFFSET + GCM_TAG_LEN);

    // 1. Single-bit flip across EVERY field:
    //    - magic [0..8]
    //    - kem_ct [8..1576] (boundaries + stride across 1568B)
    //    - hkdf_salt [1576..1592] (all 16 bytes)
    //    - nonce [1592..1604] (all 12 bytes)
    //    - ciphertext [1604..len-16]
    //    - AES-GCM tag [len-16..len] (all 16 bytes)
    let mut tamper_offsets: Vec<usize> = Vec::new();
    tamper_offsets.extend(0..8);
    tamper_offsets.extend((KEM_CT_OFFSET..SALT_OFFSET).step_by(64));
    tamper_offsets.push(SALT_OFFSET - 1);
    tamper_offsets.extend(SALT_OFFSET..NONCE_OFFSET);
    tamper_offsets.extend(NONCE_OFFSET..CIPHERTEXT_OFFSET);
    tamper_offsets.push(CIPHERTEXT_OFFSET);
    tamper_offsets.push((CIPHERTEXT_OFFSET + raw_enc.len() - GCM_TAG_LEN) / 2);
    tamper_offsets.extend((raw_enc.len() - GCM_TAG_LEN)..raw_enc.len());

    for offset in tamper_offsets {
        for bit in [0x01u8, 0x80u8] {
            let mut mutated = raw_enc.clone();
            mutated[offset] ^= bit;
            let res = cipher.open(&mutated);
            assert!(
                matches!(res, Err(AgentError::Crypto(_))),
                "single-bit flip at offset {offset} (mask {bit:#04x}) must return AgentError::Crypto, got {res:?}"
            );
        }
    }

    // 2. Truncation at every header/field/tag boundary MUST fail without panic.
    let mut trunc_lens = vec![
        0,
        1,
        7,
        8,
        9,
        KEM_CT_OFFSET + 100,
        SALT_OFFSET - 1,
        SALT_OFFSET,
        NONCE_OFFSET - 1,
        NONCE_OFFSET,
        CIPHERTEXT_OFFSET - 1,
        CIPHERTEXT_OFFSET,
        CIPHERTEXT_OFFSET + GCM_TAG_LEN - 1,
        CIPHERTEXT_OFFSET + GCM_TAG_LEN,
        raw_enc.len() - 1,
    ];
    trunc_lens.sort_unstable();
    trunc_lens.dedup();
    for len in trunc_lens {
        let res = cipher.open(&raw_enc[..len]);
        assert!(
            res.is_err(),
            "truncated NOZDNSS1 payload of len {len} must fail, got {res:?}"
        );
    }

    // 3. Wrong NOZKEMK1 key file MUST reject valid NOZDNSS1 snapshot.
    let wrong_cipher = DnsSnapshotCipher::generate().unwrap();
    let wrong_res = wrong_cipher.open(&raw_enc);
    assert!(
        matches!(wrong_res, Err(AgentError::Crypto(_))),
        "opening snapshot with wrong key must fail with Crypto, got {wrong_res:?}"
    );

    // 4. Corrupted / empty / truncated / oversized NOZKEMK1 key files MUST fail explicitly.
    let raw_key = fs::read(&key_path).unwrap();
    assert_eq!(raw_key.len(), KEM_KEY_V1_LEN);
    assert!(raw_key.starts_with(KEY_MAGIC_V1));

    // Empty key bytes
    assert!(matches!(
        DnsSnapshotCipher::from_kem_key_bytes(&[]),
        Err(AgentError::Crypto(_))
    ));
    // Truncated key bytes
    assert!(matches!(
        DnsSnapshotCipher::from_kem_key_bytes(&raw_key[..KEM_KEY_V1_LEN - 1]),
        Err(AgentError::Crypto(_))
    ));
    // Oversized key bytes
    let mut oversized_key = raw_key.clone();
    oversized_key.push(0);
    assert!(matches!(
        DnsSnapshotCipher::from_kem_key_bytes(&oversized_key),
        Err(AgentError::Crypto(_))
    ));
    // Wrong key magic
    let mut bad_key_magic = raw_key.clone();
    bad_key_magic[..8].copy_from_slice(b"NOZKEMK2");
    assert!(matches!(
        DnsSnapshotCipher::from_kem_key_bytes(&bad_key_magic),
        Err(AgentError::Crypto(_))
    ));
    // Tampered dk_PKE byte in NOZKEMK1: either key parsing rejects OR decryption fails
    let mut tampered_dk_key = raw_key;
    let dk_pke_offset = KEY_MAGIC_V1.len() + 1568 + 16;
    tampered_dk_key[dk_pke_offset] ^= 0x01;
    if let Ok(tampered_cipher) = DnsSnapshotCipher::from_kem_key_bytes(&tampered_dk_key) {
        assert!(
            matches!(tampered_cipher.open(&raw_enc), Err(AgentError::Crypto(_))),
            "tampered dk_PKE must never decrypt snapshot"
        );
    }
}

#[tokio::test]
async fn dns_agent_cold_boot_rejects_empty_and_corrupt_snapshot_or_key_files_zero_panic() {
    let valid_dir = TempDir::new().unwrap();
    let valid_cipher =
        DnsSnapshotCipher::load_or_generate(&valid_dir.path().join("dns_snapshot.key")).unwrap();
    let snap = DnsClusterSnapshot {
        revision: Revision::new(9),
        zones: vec![sample_zone("z-cold", "cold.example.test", false)],
        records: vec![sample_record(
            "r-cold",
            "z-cold",
            "www",
            Ipv4Addr::new(198, 51, 100, 9),
        )],
        gslb_pools: Vec::new(),
        dnssec_keys: Vec::new(),
        geo_overrides: Vec::new(),
        health: None,
    };
    valid_cipher
        .save_snapshot(&valid_dir.path().join("dns_snapshot.enc"), &snap)
        .unwrap();
    let valid_key_bytes = fs::read(valid_dir.path().join("dns_snapshot.key")).unwrap();
    let valid_enc_bytes = fs::read(valid_dir.path().join("dns_snapshot.enc")).unwrap();

    // Unreachable port (closed immediately) to ensure cold-boot never succeeds via network
    let closed_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let dead_addr = closed_listener.local_addr().unwrap();
    drop(closed_listener);
    let dead_url = format!("https://127.0.0.1:{}", dead_addr.port());

    // Case 1: Empty dns_snapshot.key (0 bytes)
    {
        let dir = TempDir::new().unwrap();
        fs::write(dir.path().join("dns_snapshot.key"), b"").unwrap();
        fs::write(dir.path().join("dns_snapshot.enc"), &valid_enc_bytes).unwrap();
        let engine = Arc::new(AuthoritativeEngine::new(Arc::new(GeoEngine::new())));
        let cfg = DnsAgentConfig::new(
            NodeId::new("dns-cold-1"),
            dir.path().to_path_buf(),
            &dead_url,
            &dead_url,
        );
        let err = DnsAgent::start(cfg, engine).await.unwrap_err();
        assert!(matches!(err, AgentError::Crypto(_)), "got {err:?}");
    }

    // Case 2: Empty dns_snapshot.enc (0 bytes)
    {
        let dir = TempDir::new().unwrap();
        fs::write(dir.path().join("dns_snapshot.key"), &valid_key_bytes).unwrap();
        fs::write(dir.path().join("dns_snapshot.enc"), b"").unwrap();
        let engine = Arc::new(AuthoritativeEngine::new(Arc::new(GeoEngine::new())));
        let cfg = DnsAgentConfig::new(
            NodeId::new("dns-cold-2"),
            dir.path().to_path_buf(),
            &dead_url,
            &dead_url,
        );
        let err = DnsAgent::start(cfg, engine).await.unwrap_err();
        assert!(matches!(err, AgentError::Crypto(_)), "got {err:?}");
    }

    // Case 3: Wrong dns_snapshot.key for valid dns_snapshot.enc
    {
        let dir = TempDir::new().unwrap();
        let _ = DnsSnapshotCipher::load_or_generate(&dir.path().join("dns_snapshot.key")).unwrap();
        fs::write(dir.path().join("dns_snapshot.enc"), &valid_enc_bytes).unwrap();
        let engine = Arc::new(AuthoritativeEngine::new(Arc::new(GeoEngine::new())));
        let cfg = DnsAgentConfig::new(
            NodeId::new("dns-cold-3"),
            dir.path().to_path_buf(),
            &dead_url,
            &dead_url,
        );
        let err = DnsAgent::start(cfg, engine).await.unwrap_err();
        assert!(matches!(err, AgentError::Crypto(_)), "got {err:?}");
    }

    // Case 4: Valid offline key + snapshot boots autonomously even when control plane is unreachable
    // and no node_cert.pem exists yet.
    {
        let dir = TempDir::new().unwrap();
        fs::write(dir.path().join("dns_snapshot.key"), &valid_key_bytes).unwrap();
        fs::write(dir.path().join("dns_snapshot.enc"), &valid_enc_bytes).unwrap();
        let engine = Arc::new(AuthoritativeEngine::new(Arc::new(GeoEngine::new())));
        let cfg = DnsAgentConfig::new(
            NodeId::new("dns-cold-ok"),
            dir.path().to_path_buf(),
            &dead_url,
            &dead_url,
        );
        let handle = DnsAgent::start(cfg, Arc::clone(&engine)).await.unwrap();
        assert_eq!(handle.applied_rev(), Revision::new(9));
        assert!(!handle.is_connected());

        let qname: DnsName = "www.cold.example.test.".parse().unwrap();
        let query = DnsMessage::new_query(1, DnsQuestion::new(qname, RecordType::A));
        let resp = engine.resolve(&query, QueryContext::new(IpAddr::V4(Ipv4Addr::LOCALHOST)));
        assert_eq!(resp.header.rcode, RCode::NoError);
        assert_eq!(
            resp.answers[0].rdata,
            RData::A(Ipv4Addr::new(198, 51, 100, 9))
        );
        handle.shutdown().await;
    }
}

#[tokio::test]
async fn delta_batch_continuity_attacks_and_delete_dnssec_zone_cascade_consistency() {
    let dir = TempDir::new().unwrap();
    let key_path = dir.path().join("dns_snapshot.key");
    let snap_path = dir.path().join("dns_snapshot.enc");
    let cipher = Arc::new(DnsSnapshotCipher::load_or_generate(&key_path).unwrap());

    let geo = Arc::new(GeoEngine::new());
    let engine = Arc::new(AuthoritativeEngine::new(Arc::clone(&geo)));
    let applier = DnsStateApplier::new(Arc::clone(&engine), Arc::clone(&cipher), snap_path.clone());

    let ksk = gen_dnssec_material("z-sec", true, true);
    let zsk = gen_dnssec_material("z-sec", false, true);
    let standby_zsk = gen_dnssec_material("z-sec", false, false);

    let snap1 = DnsClusterSnapshot {
        revision: Revision::new(5),
        zones: vec![sample_zone("z-sec", "sec.example.test", true)],
        records: vec![sample_record(
            "r-sec-www",
            "z-sec",
            "www",
            Ipv4Addr::new(203, 0, 113, 55),
        )],
        gslb_pools: Vec::new(),
        dnssec_keys: vec![ksk.clone(), zsk.clone(), standby_zsk.clone()],
        geo_overrides: Vec::new(),
        health: None,
    };
    assert_eq!(
        applier.apply_full_snapshot(snap1).await.unwrap(),
        Revision::new(5)
    );

    // Continuity attacks that MUST ALL fail with DeltaContinuity and NOT mutate revision/state:
    // 1) from_rev jump gap (from_rev = 7 != 5)
    let err = applier
        .apply_delta_batch(
            Revision::new(7),
            Revision::new(8),
            vec![DnsRevisionEvent {
                revision: Revision::new(8),
                timestamp_ms: 1,
                op: DnsConfigDeltaOp::DeleteRecord(DnsRecordId::new("r-sec-www")),
            }],
        )
        .await
        .unwrap_err();
    assert!(matches!(err, AgentError::DeltaContinuity(_)));

    // 2) Duplicate / regressed old revision (from_rev = 4 < 5)
    let err = applier
        .apply_delta_batch(
            Revision::new(4),
            Revision::new(5),
            vec![DnsRevisionEvent {
                revision: Revision::new(5),
                timestamp_ms: 2,
                op: DnsConfigDeltaOp::DeleteRecord(DnsRecordId::new("r-sec-www")),
            }],
        )
        .await
        .unwrap_err();
    assert!(matches!(err, AgentError::DeltaContinuity(_)));

    // 3) to_rev < from_rev
    let err = applier
        .apply_delta_batch(Revision::new(5), Revision::new(4), Vec::new())
        .await
        .unwrap_err();
    assert!(matches!(err, AgentError::DeltaContinuity(_)));

    // 4) Non-contiguous event sequence inside batch (6, 8)
    let err = applier
        .apply_delta_batch(
            Revision::new(5),
            Revision::new(8),
            vec![
                DnsRevisionEvent {
                    revision: Revision::new(6),
                    timestamp_ms: 3,
                    op: DnsConfigDeltaOp::DeleteDnssecKey(standby_zsk.key_id.clone()),
                },
                DnsRevisionEvent {
                    revision: Revision::new(8),
                    timestamp_ms: 4,
                    op: DnsConfigDeltaOp::DeleteRecord(DnsRecordId::new("r-sec-www")),
                },
            ],
        )
        .await
        .unwrap_err();
    assert!(matches!(err, AgentError::DeltaContinuity(_)));

    // 5) to_rev mismatches last event revision
    let err = applier
        .apply_delta_batch(
            Revision::new(5),
            Revision::new(7),
            vec![DnsRevisionEvent {
                revision: Revision::new(6),
                timestamp_ms: 5,
                op: DnsConfigDeltaOp::DeleteDnssecKey(standby_zsk.key_id.clone()),
            }],
        )
        .await
        .unwrap_err();
    assert!(matches!(err, AgentError::DeltaContinuity(_)));

    // 6) Empty events advancing revision
    let err = applier
        .apply_delta_batch(Revision::new(5), Revision::new(6), Vec::new())
        .await
        .unwrap_err();
    assert!(matches!(err, AgentError::DeltaContinuity(_)));

    // Confirm state & revision remained untouched at rev 5
    assert_eq!(applier.current_revision().await, Revision::new(5));
    assert_eq!(engine.revision(), Revision::new(5));

    // Verify DO=1 returns A + RRSIG before DeleteDnssecKey
    let mut query_do = DnsMessage::new_query(
        10,
        DnsQuestion::new(
            "www.sec.example.test.".parse::<DnsName>().unwrap(),
            RecordType::A,
        ),
    );
    query_do.edns = Some(nozdormu_dns_wire::Edns0Opt::new(1232, true));
    let resp0 = engine.resolve(
        &query_do,
        QueryContext::new(IpAddr::V4(Ipv4Addr::LOCALHOST)),
    );
    assert_eq!(resp0.header.rcode, RCode::NoError);
    assert!(
        resp0
            .answers
            .iter()
            .any(|r| matches!(r.rdata, RData::RRSIG(_)))
    );

    // Delete standby ZSK (rev 5 -> 6): active KSK+ZSK still sign
    applier
        .apply_delta_batch(
            Revision::new(5),
            Revision::new(6),
            vec![DnsRevisionEvent {
                revision: Revision::new(6),
                timestamp_ms: 10,
                op: DnsConfigDeltaOp::DeleteDnssecKey(standby_zsk.key_id),
            }],
        )
        .await
        .unwrap();
    let resp1 = engine.resolve(
        &query_do,
        QueryContext::new(IpAddr::V4(Ipv4Addr::LOCALHOST)),
    );
    assert!(
        resp1
            .answers
            .iter()
            .any(|r| matches!(r.rdata, RData::RRSIG(_)))
    );

    // Delete active ZSK (rev 6 -> 7): signing stops cleanly, A record still resolves
    applier
        .apply_delta_batch(
            Revision::new(6),
            Revision::new(7),
            vec![DnsRevisionEvent {
                revision: Revision::new(7),
                timestamp_ms: 20,
                op: DnsConfigDeltaOp::DeleteDnssecKey(zsk.key_id.clone()),
            }],
        )
        .await
        .unwrap();
    let resp2 = engine.resolve(
        &query_do,
        QueryContext::new(IpAddr::V4(Ipv4Addr::LOCALHOST)),
    );
    assert_eq!(resp2.header.rcode, RCode::NoError);
    assert!(resp2.answers.iter().any(|r| matches!(r.rdata, RData::A(_))));
    assert!(
        !resp2
            .answers
            .iter()
            .any(|r| matches!(r.rdata, RData::RRSIG(_))),
        "after deleting active ZSK, RRSIG must not be emitted"
    );

    // Re-add active ZSK (rev 7 -> 8) and then cascade DeleteZone (rev 8 -> 9)
    applier
        .apply_delta_batch(
            Revision::new(7),
            Revision::new(8),
            vec![DnsRevisionEvent {
                revision: Revision::new(8),
                timestamp_ms: 30,
                op: DnsConfigDeltaOp::UpsertDnssecKey(Box::new(zsk)),
            }],
        )
        .await
        .unwrap();
    applier
        .apply_delta_batch(
            Revision::new(8),
            Revision::new(9),
            vec![DnsRevisionEvent {
                revision: Revision::new(9),
                timestamp_ms: 40,
                op: DnsConfigDeltaOp::DeleteZone(DnsZoneId::new("z-sec")),
            }],
        )
        .await
        .unwrap();
    let resp3 = engine.resolve(
        &query_do,
        QueryContext::new(IpAddr::V4(Ipv4Addr::LOCALHOST)),
    );
    assert_eq!(resp3.header.rcode, RCode::Refused);

    // Re-create zone with SAME zone_id (rev 9 -> 10) WITHOUT re-inserting records or DNSSEC keys:
    // cascaded deletion in both engine & persisted snapshot must prevent stale record/key resurrection!
    applier
        .apply_delta_batch(
            Revision::new(9),
            Revision::new(10),
            vec![DnsRevisionEvent {
                revision: Revision::new(10),
                timestamp_ms: 50,
                op: DnsConfigDeltaOp::UpsertZone(Box::new(sample_zone(
                    "z-sec",
                    "sec.example.test",
                    true,
                ))),
            }],
        )
        .await
        .unwrap();

    // Verify both live engine and cold-booted disk engine agree: www is NXDOMAIN and DNSKEY is absent
    let geo2 = Arc::new(GeoEngine::new());
    let engine2 = Arc::new(AuthoritativeEngine::new(geo2));
    let applier2 = DnsStateApplier::new(Arc::clone(&engine2), cipher, snap_path);
    assert_eq!(
        applier2.restore_from_disk().await.unwrap(),
        Some(Revision::new(10))
    );

    for eng in [&engine, &engine2] {
        let resp_www = eng.resolve(
            &query_do,
            QueryContext::new(IpAddr::V4(Ipv4Addr::LOCALHOST)),
        );
        assert_eq!(
            resp_www.header.rcode,
            RCode::NxDomain,
            "cascaded deleted record must not resurrect on UpsertZone"
        );
        let q_dnskey = DnsMessage::new_query(
            11,
            DnsQuestion::new(
                "sec.example.test.".parse::<DnsName>().unwrap(),
                RecordType::DNSKEY,
            ),
        );
        let resp_dk = eng.resolve(
            &q_dnskey,
            QueryContext::new(IpAddr::V4(Ipv4Addr::LOCALHOST)),
        );
        assert!(
            resp_dk.answers.is_empty(),
            "cascaded deleted DNSSEC keys must not resurrect on UpsertZone"
        );
    }
}

struct StubOutboundBody {
    rx: mpsc::Receiver<Bytes>,
}

impl Body for StubOutboundBody {
    type Data = Bytes;
    type Error = Infallible;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Self::Data>, Self::Error>>> {
        match self.rx.poll_recv(cx) {
            Poll::Ready(Some(b)) => Poll::Ready(Some(Ok(Frame::data(b)))),
            Poll::Ready(None) => Poll::Ready(None),
            Poll::Pending => Poll::Pending,
        }
    }
}

#[tokio::test]
async fn dns_agent_recovers_via_full_resync_when_hub_sends_gapped_delta_batch() {
    let dir = TempDir::new().unwrap();
    let state_dir = dir.path().join("agent-state");
    fs::create_dir_all(&state_dir).unwrap();

    // Build self-contained PQC ML-DSA-65 CA, server cert, and node-dns-resync client cert
    let ca_key = KeyPair::generate_for(&PKCS_ML_DSA_65).unwrap();
    let mut ca_params = CertificateParams::default();
    ca_params.is_ca = IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
    let ca_cert = ca_params.self_signed(&ca_key).unwrap();
    let ca_pem = ca_cert.pem();
    let issuer = Issuer::from_ca_cert_pem(&ca_pem, ca_key).unwrap();

    let srv_key = KeyPair::generate_for(&PKCS_ML_DSA_65).unwrap();
    let mut srv_params = CertificateParams::new(vec!["localhost".to_owned()]).unwrap();
    srv_params
        .subject_alt_names
        .push(SanType::IpAddress(IpAddr::V4(Ipv4Addr::LOCALHOST)));
    let srv_cert = srv_params.signed_by(&srv_key, &issuer).unwrap();

    let node_key = KeyPair::generate_for(&PKCS_ML_DSA_65).unwrap();
    let mut node_params = CertificateParams::default();
    node_params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ClientAuth];
    node_params.subject_alt_names = vec![SanType::URI(
        Ia5String::try_from("urn:nozdormu:node:dns-resync-1").unwrap(),
    )];
    let node_cert = node_params.signed_by(&node_key, &issuer).unwrap();

    let id_store = NodeIdentityStore::new(state_dir.clone());
    id_store
        .save_enrolled(&EnrollResponse {
            cluster_ca_pem: ca_pem.clone(),
            node_cert_pem: node_cert.pem(),
            node_key_pem: node_key.serialize_pem(),
        })
        .unwrap();
    let _loaded: NodeIdentity = id_store.load().unwrap().unwrap();

    // Build PQC mTLS H2 server
    let mut root_store = rustls::RootCertStore::empty();
    for c in CertificateDer::pem_slice_iter(ca_pem.as_bytes()) {
        root_store.add(c.unwrap()).unwrap();
    }
    let verifier =
        WebPkiClientVerifier::builder_with_provider(Arc::new(root_store), cluster_mtls_provider())
            .build()
            .unwrap();
    let srv_certs: Vec<CertificateDer<'static>> =
        CertificateDer::pem_slice_iter(srv_cert.pem().as_bytes())
            .map(|c| c.unwrap())
            .collect();
    let srv_key_der = PrivateKeyDer::from_pem_slice(srv_key.serialize_pem().as_bytes()).unwrap();
    let mut srv_cfg = ServerConfig::builder_with_provider(cluster_mtls_provider())
        .with_protocol_versions(&[&rustls::version::TLS13])
        .unwrap()
        .with_client_cert_verifier(verifier)
        .with_single_cert(srv_certs, srv_key_der)
        .unwrap();
    srv_cfg.alpn_protocols = vec![b"h2".to_vec()];
    let acceptor = TlsAcceptor::from(Arc::new(srv_cfg));

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr: SocketAddr = listener.local_addr().unwrap();

    let conn_seq = Arc::new(AtomicUsize::new(0));
    let observed_hellos = Arc::new(std::sync::Mutex::new(Vec::<Revision>::new()));

    let conn_seq_srv = Arc::clone(&conn_seq);
    let hellos_srv = Arc::clone(&observed_hellos);
    let srv_task = tokio::spawn(async move {
        while let Ok((tcp, _)) = listener.accept().await {
            let acceptor = acceptor.clone();
            let seq_arc = Arc::clone(&conn_seq_srv);
            let hellos_arc = Arc::clone(&hellos_srv);
            tokio::spawn(async move {
                let Ok(tls) = acceptor.accept(tcp).await else {
                    return;
                };
                let svc = service_fn(move |req: Request<Incoming>| {
                    let seq_arc = Arc::clone(&seq_arc);
                    let hellos_arc = Arc::clone(&hellos_arc);
                    async move {
                        assert_eq!(req.method(), Method::POST);
                        assert_eq!(req.uri().path(), "/hub/v1/dns-stream");
                        let (tx, rx) = mpsc::channel::<Bytes>(16);
                        let mut in_body = req.into_body();
                        tokio::spawn(async move {
                            let mut buf = BytesMut::new();
                            while let Some(Ok(frame)) = in_body.frame().await {
                                if let Ok(data) = frame.into_data() {
                                    buf.extend_from_slice(&data);
                                    if let Ok(Some(DnsToCtrlFrame::Hello {
                                        last_seen_rev, ..
                                    })) = try_decode_frame::<DnsToCtrlFrame>(
                                        &mut buf,
                                        DEFAULT_MAX_FRAME_BYTES,
                                    ) {
                                        hellos_arc.lock().unwrap().push(last_seen_rev);
                                        let idx = seq_arc.fetch_add(1, Ordering::SeqCst);
                                        if idx == 0 {
                                            // Send rev 1, then immediately send gapped DeltaBatch from_rev=50!
                                            let f1 =
                                                CtrlToDnsFrame::FullSnapshot(DnsClusterSnapshot {
                                                    revision: Revision::new(1),
                                                    zones: vec![sample_zone(
                                                        "z-1",
                                                        "resync.example.test",
                                                        false,
                                                    )],
                                                    records: Vec::new(),
                                                    gslb_pools: Vec::new(),
                                                    dnssec_keys: Vec::new(),
                                                    geo_overrides: Vec::new(),
                                                    health: None,
                                                });
                                            let _ = tx
                                                .send(Bytes::from(encode_frame(&f1).unwrap()))
                                                .await;
                                            let gap = CtrlToDnsFrame::DeltaBatch {
                                                from_rev: Revision::new(50),
                                                to_rev: Revision::new(51),
                                                events: vec![DnsRevisionEvent {
                                                    revision: Revision::new(51),
                                                    timestamp_ms: 100,
                                                    op: DnsConfigDeltaOp::UpsertRecord(Box::new(
                                                        sample_record(
                                                            "r-gap",
                                                            "z-1",
                                                            "gap",
                                                            Ipv4Addr::new(192, 0, 2, 51),
                                                        ),
                                                    )),
                                                }],
                                            };
                                            let _ = tx
                                                .send(Bytes::from(encode_frame(&gap).unwrap()))
                                                .await;
                                        } else {
                                            // On resync reconnect, send authoritative FullSnapshot(rev 51)
                                            let f_resync =
                                                CtrlToDnsFrame::FullSnapshot(DnsClusterSnapshot {
                                                    revision: Revision::new(51),
                                                    zones: vec![sample_zone(
                                                        "z-1",
                                                        "resync.example.test",
                                                        false,
                                                    )],
                                                    records: vec![sample_record(
                                                        "r-resync",
                                                        "z-1",
                                                        "ok",
                                                        Ipv4Addr::new(198, 51, 100, 51),
                                                    )],
                                                    gslb_pools: Vec::new(),
                                                    dnssec_keys: Vec::new(),
                                                    geo_overrides: Vec::new(),
                                                    health: None,
                                                });
                                            let _ = tx
                                                .send(Bytes::from(encode_frame(&f_resync).unwrap()))
                                                .await;
                                        }
                                        break;
                                    }
                                }
                            }
                            // Keep outbound channel open until client drops or disconnects
                            tokio::time::sleep(Duration::from_secs(5)).await;
                            drop(tx);
                        });
                        let resp = Response::builder()
                            .status(StatusCode::OK)
                            .header("content-type", nozdormu_proto::framing::WATCH_CONTENT_TYPE)
                            .body(StubOutboundBody { rx })
                            .unwrap();
                        Ok::<_, Infallible>(resp)
                    }
                });
                let _ = hyper::server::conn::http2::Builder::new(TokioExecutor::new())
                    .serve_connection(TokioIo::new(tls), svc)
                    .await;
            });
        }
    });

    let url = format!("https://127.0.0.1:{}", addr.port());
    let mut cfg = DnsAgentConfig::new(NodeId::new("dns-resync-1"), state_dir.clone(), &url, &url);
    cfg.reconnect_base_delay = Duration::from_millis(50);
    cfg.reconnect_max_delay = Duration::from_millis(100);
    cfg.heartbeat_interval = Duration::from_secs(5);

    let engine = Arc::new(AuthoritativeEngine::new(Arc::new(GeoEngine::new())));
    let handle = DnsAgent::start(cfg, Arc::clone(&engine)).await.unwrap();

    // Wait for resync to rev 51
    let mut synced = false;
    for _ in 0..40 {
        if handle.applied_rev() == Revision::new(51) {
            synced = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    assert!(
        synced,
        "agent should recover from gapped DeltaBatch via force_full_resync to rev 51, current={}",
        handle.applied_rev().as_u64()
    );

    let hellos = observed_hellos.lock().unwrap().clone();
    assert!(
        hellos.len() >= 2,
        "expected initial Hello + resync Hello, got {hellos:?}"
    );
    assert_eq!(hellos[0], Revision::ZERO);
    assert_eq!(
        hellos[1],
        Revision::ZERO,
        "DeltaContinuity must force Hello with last_seen_rev=0"
    );

    // Verify resolved record + persisted NOZDNSS1 snapshot on disk both reflect rev 51
    let qname: DnsName = "ok.resync.example.test.".parse().unwrap();
    let resp = engine.resolve(
        &DnsMessage::new_query(1, DnsQuestion::new(qname, RecordType::A)),
        QueryContext::new(IpAddr::V4(Ipv4Addr::LOCALHOST)),
    );
    assert_eq!(resp.header.rcode, RCode::NoError);
    assert_eq!(
        resp.answers[0].rdata,
        RData::A(Ipv4Addr::new(198, 51, 100, 51))
    );

    let disk_cipher =
        DnsSnapshotCipher::load_or_generate(&state_dir.join("dns_snapshot.key")).unwrap();
    let disk_snap = disk_cipher
        .load_snapshot(&state_dir.join("dns_snapshot.enc"))
        .unwrap()
        .unwrap();
    assert_eq!(disk_snap.revision, Revision::new(51));

    handle.shutdown().await;
    srv_task.abort();
}
