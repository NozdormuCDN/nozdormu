#![allow(clippy::unwrap_used, clippy::expect_used, clippy::too_many_lines)]
//! Type 2 isolated tests for `nozdormu-dns-agent`:
//! - 5-cutpoint 2-phase key-ring & snapshot persistence recovery (5/5)
//! - 64 MiB limit & `oversize_isolated` recovery
//! - `D3` compat-mode (`NOZDNSS1`) vs post-`migration_committed` (`NOZDNSS2`).

use std::fs;
use std::net::Ipv4Addr;
use std::sync::Arc;

use nozdormu_dns_agent::{
    AgentError, DNS_SNAPSHOT_MAGIC_V1, DNS_SNAPSHOT_MAGIC_V2, DnsSnapshotCipher, DnsStateApplier,
    PersistCutpoint,
};
use nozdormu_dns_geo::GeoEngine;
use nozdormu_dns_gslb::AuthoritativeEngine;
use nozdormu_proto::{
    DnsClusterSnapshot, DnsClusterSnapshotV2, DnsRecordConfig, DnsRecordData, DnsRecordId,
    DnsZoneConfig, DnsZoneId, MAX_AGENT_ENC_FILE_BYTES, Revision, TenantId,
};
use tempfile::TempDir;

fn make_dns_snapshot(rev: u64, suffix: &str) -> DnsClusterSnapshot {
    let zid = DnsZoneId::new("z1");
    let tid = TenantId::new("t1");
    DnsClusterSnapshot {
        revision: Revision::new(rev),
        zones: vec![DnsZoneConfig {
            id: zid.clone(),
            tenant_id: tid.clone(),
            origin: "d2.example.test".to_owned(),
            primary_ns: "ns1.d2.example.test".to_owned(),
            admin_mbox: "hostmaster.d2.example.test".to_owned(),
            soa_serial: u32::try_from(rev).unwrap_or(1),
            refresh_secs: 3600,
            retry_secs: 600,
            expire_secs: 86400,
            minimum_ttl_secs: 60,
            ns_records: vec!["ns1.d2.example.test".to_owned()],
            dnssec_enabled: false,
            enabled: true,
        }],
        records: vec![DnsRecordConfig {
            id: DnsRecordId::new("rec-1"),
            zone_id: zid,
            tenant_id: tid,
            name: format!("www-{suffix}"),
            ttl: 60,
            geo_view: None,
            asn_filter: Vec::new(),
            enabled: true,
            data: DnsRecordData::A(Ipv4Addr::new(
                198,
                51,
                100,
                u8::try_from(rev % 250 + 1).unwrap(),
            )),
        }],
        gslb_pools: Vec::new(),
        dnssec_keys: Vec::new(),
        geo_overrides: Vec::new(),
        health: None,
    }
}

#[tokio::test]
async fn d2_dns_5_cutpoint_keyring_and_snapshot_persistence_recovery() {
    let dir = TempDir::new().unwrap();
    let key_path = dir.path().join("dns_snapshot.key");
    let snap_path = dir.path().join("dns_snapshot.enc");

    let cipher = Arc::new(DnsSnapshotCipher::load_or_generate(&key_path).unwrap());
    cipher.set_compat_mode(false);
    cipher.set_active_epoch(1);

    let snap1 = make_dns_snapshot(1, "v1");
    cipher.save_snapshot(&snap_path, &snap1).unwrap();
    let key_v1 = cipher.active_key_id();

    // Cutpoint 1: AfterKeyRingBeforeRename (old key retained, old snapshot still readable)
    cipher.set_cutpoint_hook(Some(|cp| {
        if cp == PersistCutpoint::AfterKeyRingBeforeRename {
            Err(AgentError::Config("cutpoint-1".to_owned()))
        } else {
            Ok(())
        }
    }));
    let snap2 = make_dns_snapshot(2, "v2");
    assert!(
        cipher
            .rotate_key_and_save_snapshot(&snap_path, &snap2)
            .is_err()
    );
    let reopened1 = DnsSnapshotCipher::load_or_generate(&key_path).unwrap();
    assert_eq!(
        reopened1
            .load_snapshot(&snap_path)
            .unwrap()
            .unwrap()
            .revision
            .as_u64(),
        1
    );
    assert!(reopened1.retained_key_ids().contains(&key_v1));

    // Cutpoint 2: AfterRenameBeforeDirSync -> snapshot succeeds/recovers cleanly across reload
    cipher.set_cutpoint_hook(Some(|cp| {
        if cp == PersistCutpoint::AfterRenameBeforeDirSync {
            Err(AgentError::Config("cutpoint-2".to_owned()))
        } else {
            Ok(())
        }
    }));
    let snap3 = make_dns_snapshot(3, "v3");
    assert!(
        cipher
            .rotate_key_and_save_snapshot(&snap_path, &snap3)
            .is_err()
    );
    let reopened2 = DnsSnapshotCipher::load_or_generate(&key_path).unwrap();
    assert!(reopened2.retained_key_ids().contains(&key_v1));
    assert_eq!(
        reopened2
            .load_snapshot(&snap_path)
            .unwrap()
            .unwrap()
            .revision
            .as_u64(),
        3
    );

    // Cutpoint 3: AfterDirSyncBeforePublish inside DnsStateApplier reloads authoritative disk state!
    let engine = Arc::new(AuthoritativeEngine::new(Arc::new(GeoEngine::new())));
    let applier = DnsStateApplier::new(engine, Arc::clone(&cipher), snap_path.clone());
    applier.set_compat_mode(false);
    cipher.set_cutpoint_hook::<fn(PersistCutpoint) -> Result<(), AgentError>>(None);
    applier.apply_full_snapshot(snap1.clone()).await.unwrap();

    cipher.set_cutpoint_hook(Some(|cp| {
        if cp == PersistCutpoint::AfterDirSyncBeforePublish {
            Err(AgentError::Config("cutpoint-3".to_owned()))
        } else {
            Ok(())
        }
    }));
    let res_cp3 = applier.apply_full_snapshot(snap3.clone()).await;
    assert!(res_cp3.is_err());
    // Disk snapshot MUST have been reloaded cleanly into applier/current revision
    assert_eq!(applier.current_revision().await, Revision::new(3));

    // Cutpoint 4: AfterPublishBeforeAck -> disk & memory ALREADY published at rev 4 before ACK fails;
    // clearing cutpoint and retrying ACK / reconnect completes idempotently!
    cipher.set_cutpoint_hook(Some(|cp| {
        if cp == PersistCutpoint::AfterPublishBeforeAck {
            Err(AgentError::Config("cutpoint-4".to_owned()))
        } else {
            Ok(())
        }
    }));
    let snap4 = make_dns_snapshot(4, "v4");
    let key_v4 = cipher
        .rotate_key_and_save_snapshot(&snap_path, &snap4)
        .unwrap();
    assert_ne!(key_v4, key_v1);
    assert_eq!(
        applier.apply_full_snapshot(snap4.clone()).await.unwrap(),
        Revision::new(4)
    );
    assert_eq!(applier.current_revision().await, Revision::new(4));
    assert!(applier.confirm_published_before_ack().is_err());
    // Disk & in-memory state are already consistent at rev 4!
    assert_eq!(
        DnsSnapshotCipher::load_or_generate(&key_path)
            .unwrap()
            .load_snapshot(&snap_path)
            .unwrap()
            .unwrap()
            .revision
            .as_u64(),
        4
    );
    cipher.set_cutpoint_hook::<fn(PersistCutpoint) -> Result<(), AgentError>>(None);
    applier.confirm_published_before_ack().unwrap();
    // Idempotent reconnect at rev 4 succeeds with zero duplicate side effects
    assert_eq!(
        applier.apply_full_snapshot(snap4).await.unwrap(),
        Revision::new(4)
    );

    // Cutpoint 5: DuringKeyGcReplace retains rollback-referenced key_v1 while failing GC safely
    cipher.set_cutpoint_hook(Some(|cp| {
        if cp == PersistCutpoint::DuringKeyGcReplace {
            Err(AgentError::Config("cutpoint-5".to_owned()))
        } else {
            Ok(())
        }
    }));
    assert!(cipher.gc_old_keys(&snap_path, &[key_v1]).is_err());
    assert!(cipher.retained_key_ids().contains(&key_v1));
    assert!(cipher.retained_key_ids().contains(&key_v4));
    cipher.set_cutpoint_hook::<fn(PersistCutpoint) -> Result<(), AgentError>>(None);
    let _ = cipher.gc_old_keys(&snap_path, &[key_v1]).unwrap();
    assert!(cipher.retained_key_ids().contains(&key_v1));
}

#[tokio::test]
async fn d2_d3_dns_64mib_oversize_isolation_and_compat_mode_gate() {
    let dir = TempDir::new().unwrap();
    let key_path = dir.path().join("dns_snapshot.key");
    let snap_path = dir.path().join("dns_snapshot.enc");
    let cipher = Arc::new(DnsSnapshotCipher::load_or_generate(&key_path).unwrap());
    let engine = Arc::new(AuthoritativeEngine::new(Arc::new(GeoEngine::new())));
    let applier = DnsStateApplier::new(engine, Arc::clone(&cipher), snap_path.clone());

    // D3 compat_mode == true writes NOZDNSS1 (O format)
    applier.set_compat_mode(true);
    applier
        .apply_full_snapshot(make_dns_snapshot(1, "o"))
        .await
        .unwrap();
    let raw_v1 = fs::read(&snap_path).unwrap();
    assert!(raw_v1.starts_with(DNS_SNAPSHOT_MAGIC_V1));

    // D3 post-migration_committed writes NOZDNSS2 with cache_epoch
    applier
        .apply_full_snapshot_v2(DnsClusterSnapshotV2 {
            snapshot: make_dns_snapshot(2, "v2"),
            cache_epoch: 5,
        })
        .await
        .unwrap();
    let raw_v2 = fs::read(&snap_path).unwrap();
    assert!(raw_v2.starts_with(DNS_SNAPSHOT_MAGIC_V2));
    assert_eq!(applier.current_epoch(), 5);

    // Oversize valid snapshot (> 64 MiB): valid DNS zone + 17,000 geo_overrides (~68 MiB) -> triggers oversize_isolated
    let mut huge = make_dns_snapshot(3, "huge");
    const { assert!(17_000 * 4096 > MAX_AGENT_ENC_FILE_BYTES) };
    huge.geo_overrides = (0..17_000u32)
        .map(|i| nozdormu_proto::GeoOverrideRule {
            id: format!("ov-{i}"),
            cidr: format!("10.{}.{}.{}/32", (i >> 16) & 255, (i >> 8) & 255, i & 255),
            country: Some("US".to_owned()),
            region: Some("r".repeat(4096)),
            asn: Some(i),
            isp_tag: None,
            lat_e7: None,
            lon_e7: None,
        })
        .collect();
    let err = applier.apply_full_snapshot(huge).await.unwrap_err();
    assert!(
        matches!(err, AgentError::Config(_) | AgentError::Proto(_)),
        "got {err:?}"
    );
    assert!(applier.is_oversize_isolated());
    assert!(!applier.is_data_plane_ready());

    // Compacted snapshot clears oversize_isolated & restores readiness cleanly
    applier
        .apply_full_snapshot_v2(DnsClusterSnapshotV2 {
            snapshot: make_dns_snapshot(4, "compacted"),
            cache_epoch: 6,
        })
        .await
        .unwrap();
    assert!(!applier.is_oversize_isolated());
    assert!(applier.is_data_plane_ready());
    assert_eq!(applier.current_revision().await, Revision::new(4));
}
