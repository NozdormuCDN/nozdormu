#![allow(clippy::unwrap_used, clippy::expect_used)]
//! Unit and integration tests for `nozdormu-dns-agent`.

use std::fs;
use std::net::{IpAddr, Ipv4Addr};
use std::sync::Arc;

use nozdormu_dns_agent::{
    AgentError, DNS_SNAPSHOT_MAGIC_V1, DnsSnapshotCipher, DnsStateApplier, KEM_KEY_V1_LEN,
    KEY_MAGIC_V1,
};
use nozdormu_dns_geo::GeoEngine;
use nozdormu_dns_gslb::{AuthoritativeEngine, QueryContext};
use nozdormu_dns_wire::{DnsMessage, DnsName, DnsQuestion, RCode, RData, RecordType};
use nozdormu_proto::{
    DnsClusterSnapshot, DnsConfigDeltaOp, DnsRecordConfig, DnsRecordData, DnsRecordId,
    DnsRevisionEvent, DnsZoneConfig, DnsZoneId, GeoOverrideRule, GslbHealthSnapshot, Revision,
    TenantId,
};
use tempfile::TempDir;

fn sample_snapshot(rev: u64) -> DnsClusterSnapshot {
    let zone_id = DnsZoneId::new("zone-1");
    let tenant_id = TenantId::new("t1");
    DnsClusterSnapshot {
        revision: Revision::new(rev),
        zones: vec![DnsZoneConfig {
            id: zone_id.clone(),
            tenant_id: tenant_id.clone(),
            origin: "agent.example.test".to_owned(),
            primary_ns: "ns1.agent.example.test".to_owned(),
            admin_mbox: "hostmaster.agent.example.test".to_owned(),
            soa_serial: 1,
            refresh_secs: 3600,
            retry_secs: 600,
            expire_secs: 86400,
            minimum_ttl_secs: 60,
            ns_records: vec!["ns1.agent.example.test".to_owned()],
            dnssec_enabled: false,
            enabled: true,
        }],
        records: vec![DnsRecordConfig {
            id: DnsRecordId::new("rec-1"),
            zone_id,
            tenant_id,
            name: "www".to_owned(),
            ttl: 60,
            geo_view: None,
            asn_filter: Vec::new(),
            enabled: true,
            data: DnsRecordData::A(Ipv4Addr::new(192, 0, 2, 10)),
        }],
        gslb_pools: Vec::new(),
        dnssec_keys: Vec::new(),
        geo_overrides: vec![GeoOverrideRule {
            id: "ov-1".to_owned(),
            cidr: "203.0.113.0/24".to_owned(),
            country: Some("CN".to_owned()),
            region: Some("BJ".to_owned()),
            asn: Some(4134),
            isp_tag: Some("ct".to_owned()),
            lat_e7: Some(399_042_000),
            lon_e7: Some(1_164_074_000),
        }],
        health: None,
    }
}

#[test]
fn nozkemk1_and_nozdnss1_seal_open_permissions_and_tamper_rejection() {
    let dir = TempDir::new().unwrap();
    let key_path = dir.path().join("dns_snapshot.key");
    let snap_path = dir.path().join("dns_snapshot.enc");

    let cipher = DnsSnapshotCipher::load_or_generate(&key_path).unwrap();
    let key_bytes = fs::read(&key_path).unwrap();
    assert_eq!(key_bytes.len(), KEM_KEY_V1_LEN);
    assert_eq!(key_bytes.len(), 4744);
    assert!(key_bytes.starts_with(KEY_MAGIC_V1));
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        let mode = fs::metadata(&key_path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600);
    }

    let snap = sample_snapshot(7);
    cipher.save_snapshot(&snap_path, &snap).unwrap();
    let raw_enc = fs::read(&snap_path).unwrap();
    assert!(raw_enc.starts_with(DNS_SNAPSHOT_MAGIC_V1));
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        let mode = fs::metadata(&snap_path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600);
    }

    // Re-open cipher from disk and verify snapshot decrypts cleanly.
    let cipher2 = DnsSnapshotCipher::load_or_generate(&key_path).unwrap();
    let loaded = cipher2.load_snapshot(&snap_path).unwrap().unwrap();
    assert_eq!(loaded, snap);

    // Wrong magic header rejected.
    let mut bad_magic = raw_enc.clone();
    bad_magic[..8].copy_from_slice(b"NOZSNAP2");
    assert!(matches!(
        cipher2.open(&bad_magic),
        Err(AgentError::Crypto(_))
    ));

    // Truncated payload rejected.
    assert!(matches!(
        cipher2.open(&raw_enc[..20]),
        Err(AgentError::Crypto(_))
    ));
    assert!(matches!(
        cipher2.open(&raw_enc[..1600]),
        Err(AgentError::Crypto(_))
    ));

    // Tampered AAD (salt byte flipped) rejected.
    let mut tampered_aad = raw_enc.clone();
    tampered_aad[8 + 1568] ^= 0x01;
    assert!(matches!(
        cipher2.open(&tampered_aad),
        Err(AgentError::Crypto(_))
    ));

    // Tampered ciphertext byte rejected.
    let mut tampered_ct = raw_enc;
    let last = tampered_ct.len() - 1;
    tampered_ct[last] ^= 0x80;
    assert!(matches!(
        cipher2.open(&tampered_ct),
        Err(AgentError::Crypto(_))
    ));
}

#[tokio::test]
async fn applier_delta_continuity_and_cold_disk_restore() {
    let dir = TempDir::new().unwrap();
    let key_path = dir.path().join("dns_snapshot.key");
    let snap_path = dir.path().join("dns_snapshot.enc");
    let cipher = Arc::new(DnsSnapshotCipher::load_or_generate(&key_path).unwrap());

    let geo = Arc::new(GeoEngine::new());
    let engine = Arc::new(AuthoritativeEngine::new(Arc::clone(&geo)));
    let applier = DnsStateApplier::new(Arc::clone(&engine), Arc::clone(&cipher), snap_path.clone());

    let rev = applier
        .apply_full_snapshot(sample_snapshot(1))
        .await
        .unwrap();
    assert_eq!(rev, Revision::new(1));
    assert_eq!(geo.override_count(), 1);

    // Gap in from_rev triggers DeltaContinuity.
    let gap_err = applier
        .apply_delta_batch(
            Revision::new(3),
            Revision::new(4),
            vec![DnsRevisionEvent {
                revision: Revision::new(4),
                timestamp_ms: 10,
                op: DnsConfigDeltaOp::DeleteRecord(DnsRecordId::new("rec-1")),
            }],
        )
        .await
        .unwrap_err();
    assert!(matches!(gap_err, AgentError::DeltaContinuity(_)));

    // Valid contiguous delta advances revision and persists updated snapshot.
    let rev2 = applier
        .apply_delta_batch(
            Revision::new(1),
            Revision::new(2),
            vec![DnsRevisionEvent {
                revision: Revision::new(2),
                timestamp_ms: 20,
                op: DnsConfigDeltaOp::UpsertRecord(Box::new(DnsRecordConfig {
                    id: DnsRecordId::new("rec-2"),
                    zone_id: DnsZoneId::new("zone-1"),
                    tenant_id: TenantId::new("t1"),
                    name: "api".to_owned(),
                    ttl: 30,
                    geo_view: None,
                    asn_filter: Vec::new(),
                    enabled: true,
                    data: DnsRecordData::A(Ipv4Addr::new(198, 51, 100, 22)),
                })),
            }],
        )
        .await
        .unwrap();
    assert_eq!(rev2, Revision::new(2));

    // Cold-boot a fresh engine + applier strictly from disk (offline autonomy).
    let geo2 = Arc::new(GeoEngine::new());
    let engine2 = Arc::new(AuthoritativeEngine::new(Arc::clone(&geo2)));
    let cipher2 = Arc::new(DnsSnapshotCipher::load_or_generate(&key_path).unwrap());
    let applier2 = DnsStateApplier::new(Arc::clone(&engine2), cipher2, snap_path);
    let restored_rev = applier2.restore_from_disk().await.unwrap();
    assert_eq!(restored_rev, Some(Revision::new(2)));
    assert_eq!(engine2.revision(), Revision::new(2));
    assert_eq!(geo2.override_count(), 1);

    let qname: DnsName = "api.agent.example.test.".parse().unwrap();
    let query = DnsMessage::new_query(1, DnsQuestion::new(qname, RecordType::A));
    let resp = engine2.resolve(&query, QueryContext::new(IpAddr::V4(Ipv4Addr::LOCALHOST)));
    assert_eq!(resp.header.rcode, RCode::NoError);
    assert_eq!(resp.answers.len(), 1);
    assert_eq!(
        resp.answers[0].rdata,
        RData::A(Ipv4Addr::new(198, 51, 100, 22))
    );
}

fn assert_answer(engine: &AuthoritativeEngine, revision: Revision, address: Ipv4Addr) {
    let name = "www.agent.example.test.".parse().unwrap();
    let query = DnsMessage::new_query(1, DnsQuestion::new(name, RecordType::A));
    let response = engine.resolve(&query, QueryContext::new(Ipv4Addr::LOCALHOST.into()));
    assert_eq!(response.header.rcode, RCode::NoError);
    assert_eq!(response.answers.len(), 1);
    assert_eq!(
        (engine.revision(), &response.answers[0].rdata),
        (revision, &RData::A(address))
    );
}

async fn assert_cold_restore(dir: &TempDir, expected: &DnsClusterSnapshot, address: Ipv4Addr) {
    let cipher = DnsSnapshotCipher::load_or_generate(&dir.path().join("dns_snapshot.key")).unwrap();
    let path = dir.path().join("dns_snapshot.enc");
    assert_eq!(
        cipher.load_snapshot(&path).unwrap().as_ref(),
        Some(expected)
    );
    let engine = Arc::new(AuthoritativeEngine::new(Arc::new(GeoEngine::new())));
    let cold = DnsStateApplier::new(Arc::clone(&engine), Arc::new(cipher), path);
    assert_eq!(
        cold.restore_from_disk().await.unwrap(),
        Some(expected.revision)
    );
    assert_eq!(cold.current_revision().await, expected.revision);
    assert_answer(&engine, expected.revision, address);
}

#[tokio::test]
async fn full_snapshot_rename_failure_keeps_confirmed_answer_until_retry() {
    check_rename_failure(true).await;
}

#[tokio::test]
async fn delta_batch_rename_failure_keeps_confirmed_answer_until_retry() {
    check_rename_failure(false).await;
}

async fn check_rename_failure(full: bool) {
    let dir = TempDir::new().unwrap();
    let path = dir.path().join("dns_snapshot.enc");
    let key = dir.path().join("dns_snapshot.key");
    let cipher = Arc::new(DnsSnapshotCipher::load_or_generate(&key).unwrap());
    let geo = Arc::new(GeoEngine::new());
    let engine = Arc::new(AuthoritativeEngine::new(Arc::clone(&geo)));
    let applier = DnsStateApplier::new(Arc::clone(&engine), cipher, path.clone());
    let old = sample_snapshot(1);
    let old_ip = Ipv4Addr::new(192, 0, 2, 10);
    let new_ip = Ipv4Addr::new(192, 0, 2, 20);
    applier.apply_full_snapshot(old.clone()).await.unwrap();
    let mut next = sample_snapshot(3);
    next.records[0].data = DnsRecordData::A(new_ip);
    next.geo_overrides.clear();
    // Separate health frames update live state without rewriting the confirmed file.
    applier
        .apply_health_snapshot(GslbHealthSnapshot {
            timestamp_ms: 11,
            endpoints: vec![],
        })
        .await;
    let next_health = if full { 12 } else { 11 };
    next.health = Some(GslbHealthSnapshot {
        timestamp_ms: next_health,
        endpoints: vec![],
    });
    let apply = || async {
        if full {
            applier.apply_full_snapshot(next.clone()).await
        } else {
            applier
                .apply_delta_batch(
                    old.revision,
                    next.revision,
                    vec![
                        DnsRevisionEvent {
                            revision: Revision::new(2),
                            timestamp_ms: 2,
                            op: DnsConfigDeltaOp::UpsertRecord(Box::new(next.records[0].clone())),
                        },
                        DnsRevisionEvent {
                            revision: Revision::new(3),
                            timestamp_ms: 3,
                            op: DnsConfigDeltaOp::DeleteGeoOverride("ov-1".to_owned()),
                        },
                    ],
                )
                .await
        }
    };

    // Force rename failure after the real temp file has been written and synced.
    let saved = dir.path().join("confirmed.enc");
    fs::rename(&path, &saved).unwrap();
    fs::create_dir(&path).unwrap();
    assert!(
        matches!(apply().await, Err(AgentError::IoPath { path: failed, .. }) if failed == path)
    );
    fs::remove_dir(&path).unwrap();
    fs::rename(&saved, &path).unwrap();
    assert_eq!(applier.current_revision().await, old.revision);
    assert_cold_restore(&dir, &old, old_ip).await;
    assert_answer(&engine, old.revision, old_ip);
    assert_eq!(geo.override_count(), 1);
    assert_eq!(engine.health_snapshot().timestamp_ms, 11);
    assert_eq!(fs::read_dir(dir.path()).unwrap().count(), 2);

    assert_eq!(apply().await.unwrap(), next.revision);
    assert_eq!(applier.current_revision().await, next.revision);
    assert_answer(&engine, next.revision, new_ip);
    assert_eq!(geo.override_count(), 0);
    assert_eq!(engine.health_snapshot().timestamp_ms, next_health);
    assert_cold_restore(&dir, &next, new_ip).await;
}

#[tokio::test]
async fn interrupted_save_and_invalid_candidates_preserve_last_snapshot() {
    let dir = TempDir::new().unwrap();
    let path = dir.path().join("dns_snapshot.enc");
    let key = dir.path().join("dns_snapshot.key");
    let cipher = Arc::new(DnsSnapshotCipher::load_or_generate(&key).unwrap());
    let engine = Arc::new(AuthoritativeEngine::new(Arc::new(GeoEngine::new())));
    let applier = DnsStateApplier::new(Arc::clone(&engine), Arc::clone(&cipher), path.clone());
    let old = sample_snapshot(5);
    let old_ip = Ipv4Addr::new(192, 0, 2, 10);
    applier.apply_full_snapshot(old.clone()).await.unwrap();
    let bytes = fs::read(&path).unwrap();
    let mut next = sample_snapshot(6);
    let partial = cipher.seal(&next).unwrap();
    fs::write(
        dir.path().join(".dns_snapshot.enc.tmp.0000000000000001"),
        &partial[..partial.len() / 2],
    )
    .unwrap();
    assert_cold_restore(&dir, &old, old_ip).await;
    let other = DnsSnapshotCipher::load_or_generate(&dir.path().join("other.key")).unwrap();
    assert!(matches!(
        other.load_snapshot(&path),
        Err(AgentError::Crypto(_))
    ));
    next.geo_overrides[0].cidr = "invalid".to_owned();
    assert!(matches!(
        applier.apply_full_snapshot(next.clone()).await,
        Err(AgentError::Gslb(_))
    ));
    let event = DnsRevisionEvent {
        revision: next.revision,
        timestamp_ms: 6,
        op: DnsConfigDeltaOp::UpsertGeoOverride(next.geo_overrides.remove(0)),
    };
    assert!(matches!(
        applier
            .apply_delta_batch(old.revision, next.revision, vec![event])
            .await,
        Err(AgentError::Gslb(_))
    ));
    assert_eq!(
        applier
            .apply_delta_batch(old.revision, old.revision, vec![])
            .await
            .unwrap(),
        old.revision
    );
    assert_eq!(fs::read(&path).unwrap(), bytes);
    assert_eq!(applier.current_revision().await, old.revision);
    assert_answer(&engine, old.revision, old_ip);
    assert_cold_restore(&dir, &old, old_ip).await;
}
