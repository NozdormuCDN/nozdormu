#![allow(clippy::unwrap_used, clippy::expect_used, clippy::too_many_lines)]
//! Gate 2 Challenger empirical probes for `nozdormu-edge-agent`:
//! - Crash-safety / offline-reboot probe: legacy 32B `snapshot.key` + `NOZSNAP1` `snapshot.enc`
//!   across multiple restarts before any write, followed by write (`NOZSNAP2` + `NOZKEMK1`),
//!   followed by subsequent restarts reading `NOZSNAP2` cleanly
//! - Corrupt `NOZKEMK1` (wrong magic, wrong length, swapped `ek`/`dk`, mismatched `ek`/`dk`) and
//!   exhaustive truncated `NOZSNAP2` / `NOZSNAP1` boundary probes

use std::sync::Arc;

use aws_lc_rs::kem::{DecapsulationKey, ML_KEM_1024};
use nozdormu_edge_agent::{AgentError, ClusterStateApplier, SnapshotCipher};
use nozdormu_edge_cache::{CacheConfig, CacheEngine};
use nozdormu_edge_proxy::ProxyPipeline;
use nozdormu_edge_tls::{SniCertRouter, TlsIngressState};
use nozdormu_edge_upstream::UpstreamPoolManager;
use nozdormu_edge_waf::WafProfilePool;
use nozdormu_proto::{
    CachePolicyConfig, CompressionConfig, EdgeClusterSnapshot, EdgeConfigDeltaOp,
    EdgeRevisionEvent, EdgeSiteConfig, EdgeUpstreamPoolConfig, HealthCheckConfig, IpAclConfig,
    LbPolicy, PurgeKind, PurgeMode, PurgeRequest, Revision, SiteId, SiteWafBinding, TenantId,
    UpstreamEndpoint, UpstreamPoolId,
};
use tempfile::TempDir;

fn sample_snapshot(rev: u64) -> EdgeClusterSnapshot {
    EdgeClusterSnapshot {
        revision: Revision::new(rev),
        sites: vec![EdgeSiteConfig {
            id: SiteId::new("site-offline"),
            tenant_id: TenantId::new("t1"),
            hosts: vec!["offline.example.com".to_owned()],
            upstream_pool: UpstreamPoolId::new("pool-1"),
            origin_shield: None,
            cache_policy: CachePolicyConfig::default(),
            rules: Vec::new(),
            acl: IpAclConfig::default(),
            rate_limit: None,
            url_auth: None,
            compression: CompressionConfig::default(),
            waf: SiteWafBinding::default(),
            h3_alt_svc: false,
        }],
        upstreams: vec![EdgeUpstreamPoolConfig {
            id: UpstreamPoolId::new("pool-1"),
            endpoints: vec![UpstreamEndpoint {
                addr: "127.0.0.1:8080".to_owned(),
                weight: 1,
                tls: false,
            }],
            lb_policy: LbPolicy::P2cEwma,
            health_check: HealthCheckConfig::default(),
            origin_sni: None,
            origin_mtls: None,
            pqc_strict: false,
        }],
        waf_profiles: Vec::new(),
        certificates: Vec::new(),
        purge_watermarks: Vec::new(),
        node_auth_epoch: 4,
    }
}

fn make_applier(
    cipher: Arc<SnapshotCipher>,
    enc_path: std::path::PathBuf,
) -> (
    ClusterStateApplier,
    Arc<TlsIngressState>,
    Arc<ProxyPipeline>,
) {
    let tls_state = Arc::new(TlsIngressState::new(Arc::new(SniCertRouter::new())).unwrap());
    let upstreams = Arc::new(UpstreamPoolManager::new());
    let waf_pool = Arc::new(WafProfilePool::new());
    let cache = Arc::new(CacheEngine::open(CacheConfig::default()).unwrap());
    let pipeline = Arc::new(
        ProxyPipeline::new(Arc::clone(&upstreams), tls_state.http01_responder().clone())
            .with_cache(Arc::clone(&cache))
            .with_waf_pool(Arc::clone(&waf_pool)),
    );
    let applier = ClusterStateApplier::new(
        Arc::clone(&tls_state),
        upstreams,
        Arc::clone(&pipeline),
        waf_pool,
        cache,
        None,
        cipher,
        enc_path,
    );
    (applier, tls_state, pipeline)
}

#[tokio::test]
async fn offline_restarts_preserve_legacy_key_and_nozsnap1_until_write_then_upgrade_to_nozsnap2() {
    let dir = TempDir::new().unwrap();
    let key_path = dir.path().join("snapshot.key");
    let enc_path = dir.path().join("snapshot.enc");

    let legacy_raw_key = [0x7Eu8; 32];
    let legacy_cipher = SnapshotCipher::from_raw_key(&legacy_raw_key).unwrap();
    let snap_v1 = sample_snapshot(10);
    let legacy_blob = legacy_cipher.seal(&snap_v1).unwrap();
    assert_eq!(&legacy_blob[..8], b"NOZSNAP1");

    std::fs::write(&key_path, legacy_raw_key).unwrap();
    std::fs::write(&enc_path, &legacy_blob).unwrap();

    // Multiple offline restarts BEFORE any write: must NOT overwrite 32B key or NOZSNAP1 snapshot
    for restart in 0..3 {
        let cipher = Arc::new(
            SnapshotCipher::load_or_generate_for_snapshot(&key_path, &enc_path)
                .unwrap_or_else(|e| panic!("boot {restart} failed: {e}")),
        );
        assert_eq!(
            std::fs::read(&key_path).unwrap(),
            legacy_raw_key,
            "restart {restart} must keep legacy 32B snapshot.key intact"
        );
        assert_eq!(
            std::fs::read(&enc_path).unwrap(),
            legacy_blob,
            "restart {restart} must keep NOZSNAP1 snapshot.enc intact"
        );

        let (applier, tls_state, pipeline) = make_applier(cipher, enc_path.clone());
        let restored_rev = applier.restore_from_disk().await.unwrap();
        assert_eq!(restored_rev, Some(Revision::new(10)));
        assert!(
            pipeline
                .sites_snapshot()
                .resolve("offline.example.com")
                .is_some()
        );
        tls_state.shutdown().await;
    }

    // Boot #4: restore NOZSNAP1, then write a DeltaBatch -> upgrades snapshot.enc (NOZSNAP2) + snapshot.key (NOZKEMK1)
    let cipher_w =
        Arc::new(SnapshotCipher::load_or_generate_for_snapshot(&key_path, &enc_path).unwrap());
    let (applier_w, tls_state_w, _) = make_applier(cipher_w, enc_path.clone());
    assert_eq!(
        applier_w.restore_from_disk().await.unwrap(),
        Some(Revision::new(10))
    );
    let new_rev = applier_w
        .apply_delta_batch(
            Revision::new(10),
            Revision::new(11),
            vec![EdgeRevisionEvent {
                revision: Revision::new(11),
                timestamp_ms: 42_000,
                op: EdgeConfigDeltaOp::Purge(PurgeRequest {
                    id: 99,
                    site_id: SiteId::new("site-offline"),
                    kind: PurgeKind::EntireSite,
                    mode: PurgeMode::Delete,
                    issued_at_ms: 42_000,
                }),
            }],
        )
        .await
        .unwrap();
    assert_eq!(new_rev, Revision::new(11));
    tls_state_w.shutdown().await;

    let key_after_write = std::fs::read(&key_path).unwrap();
    assert_eq!(key_after_write.len(), 4744);
    assert_eq!(&key_after_write[..8], b"NOZKEMK1");
    let enc_after_write = std::fs::read(&enc_path).unwrap();
    assert_eq!(&enc_after_write[..8], b"NOZSNAP2");

    // Subsequent restarts read NOZKEMK1 + NOZSNAP2 idempotently without regenerating key
    for restart in 0..2 {
        let cipher =
            Arc::new(SnapshotCipher::load_or_generate_for_snapshot(&key_path, &enc_path).unwrap());
        assert_eq!(
            std::fs::read(&key_path).unwrap(),
            key_after_write,
            "restart {restart} after upgrade must not overwrite NOZKEMK1 key"
        );
        let loaded = cipher.load_snapshot(&enc_path).unwrap().unwrap();
        assert_eq!(loaded.revision, Revision::new(11));
        assert_eq!(loaded.purge_watermarks.len(), 1);

        let (applier, tls_state, pipeline) = make_applier(Arc::clone(&cipher), enc_path.clone());
        assert_eq!(
            applier.restore_from_disk().await.unwrap(),
            Some(Revision::new(11))
        );
        assert!(
            pipeline
                .sites_snapshot()
                .resolve("offline.example.com")
                .is_some()
        );
        // Once upgraded to NOZKEMK1, legacy NOZSNAP1 blobs must cleanly fail with AgentError::Crypto
        assert!(matches!(
            cipher.open(&legacy_blob),
            Err(AgentError::Crypto(_))
        ));
        tls_state.shutdown().await;
    }
}

#[test]
fn corrupt_nozkemk1_and_truncated_nozsnap2_boundaries() {
    let dir = TempDir::new().unwrap();
    let key_path = dir.path().join("snapshot.key");
    let cipher = SnapshotCipher::load_or_generate(&key_path).unwrap();
    let valid_key = std::fs::read(&key_path).unwrap();
    assert_eq!(valid_key.len(), 4744);

    let snap = sample_snapshot(77);
    let sealed = cipher.seal(&snap).unwrap();
    assert_eq!(&sealed[..8], b"NOZSNAP2");

    // 1. Corrupt NOZKEMK1: wrong magic with exact 4744B length
    for bad_magic in [*b"NOZKEMK2", *b"NOZKEMK0", *b"BADMAGIC"] {
        let mut raw = valid_key.clone();
        raw[..8].copy_from_slice(&bad_magic);
        let p = dir.path().join("bad_magic.key");
        std::fs::write(&p, &raw).unwrap();
        assert!(
            matches!(
                SnapshotCipher::load_or_generate(&p),
                Err(AgentError::Crypto(_))
            ),
            "expected Crypto error for wrong magic {bad_magic:?}"
        );
    }

    // 2. Corrupt NOZKEMK1: wrong lengths around header, ek, and total 4744B boundary
    for len in [0usize, 1, 8, 9, 31, 33, 1575, 1576, 1577, 4743] {
        let p = dir.path().join(format!("short_{len}.key"));
        std::fs::write(&p, &valid_key[..len]).unwrap();
        assert!(
            matches!(
                SnapshotCipher::load_or_generate(&p),
                Err(AgentError::Crypto(_))
            ),
            "expected Crypto error for truncated key len {len}"
        );
    }
    let mut overlong = valid_key.clone();
    overlong.push(0xAA);
    let p_long = dir.path().join("long_4745.key");
    std::fs::write(&p_long, &overlong).unwrap();
    assert!(matches!(
        SnapshotCipher::load_or_generate(&p_long),
        Err(AgentError::Crypto(_))
    ));

    // 3. Corrupt NOZKEMK1: swapped ek/dk (NOZKEMK1 || dk[3168] || ek[1568]) -> 4744 bytes
    let ek_bytes = &valid_key[8..1576];
    let dk_bytes = &valid_key[1576..4744];
    let mut swapped_full = Vec::with_capacity(4744);
    swapped_full.extend_from_slice(b"NOZKEMK1");
    swapped_full.extend_from_slice(dk_bytes);
    swapped_full.extend_from_slice(ek_bytes);
    assert_eq!(swapped_full.len(), 4744);
    let p_swap = dir.path().join("swapped_ek_dk.key");
    std::fs::write(&p_swap, &swapped_full).unwrap();
    match SnapshotCipher::load_or_generate(&p_swap) {
        Err(AgentError::Crypto(_)) => {}
        Ok(bad_cipher) => {
            // Even if aws-lc-rs accepts arbitrary bytes as raw key struct, seal+open MUST fail cleanly
            let bad_sealed = bad_cipher.seal(&snap).unwrap();
            assert!(
                matches!(bad_cipher.open(&bad_sealed), Err(AgentError::Crypto(_))),
                "swapped ek/dk must never roundtrip"
            );
        }
        Err(other) => panic!("unexpected error variant: {other:?}"),
    }

    // 4. Corrupt NOZKEMK1: mismatched ek (keypair A) + dk (keypair B) -> 4744 bytes
    let dk_b = DecapsulationKey::generate(&ML_KEM_1024).unwrap();
    let dk_b_bytes = dk_b.key_bytes().unwrap();
    let mut mismatched = Vec::with_capacity(4744);
    mismatched.extend_from_slice(b"NOZKEMK1");
    mismatched.extend_from_slice(ek_bytes);
    mismatched.extend_from_slice(dk_b_bytes.as_ref());
    assert_eq!(mismatched.len(), 4744);
    let p_mismatch = dir.path().join("mismatched_ek_dk.key");
    std::fs::write(&p_mismatch, &mismatched).unwrap();
    match SnapshotCipher::load_or_generate(&p_mismatch) {
        Err(AgentError::Crypto(_)) => {}
        Ok(mismatch_cipher) => {
            let s = mismatch_cipher.seal(&snap).unwrap();
            assert!(
                matches!(mismatch_cipher.open(&s), Err(AgentError::Crypto(_))),
                "mismatched ek_A + dk_B must fail authentication"
            );
        }
        Err(other) => panic!("unexpected error variant: {other:?}"),
    }

    // 5. Truncated NOZSNAP2 boundaries (magic=8, kem_ct=1568, salt=16, nonce=12, tag=16)
    for trunc_len in [
        0usize,
        1,
        7,
        8,
        9,
        100,
        1575,
        1576,
        1591,
        1592,
        1603,
        1604,
        1605,
        1619,
        1620,
        sealed.len() - 1,
    ] {
        assert!(
            matches!(
                cipher.open(&sealed[..trunc_len]),
                Err(AgentError::Crypto(_))
            ),
            "expected Crypto error for NOZSNAP2 truncated to {trunc_len} bytes"
        );
    }

    // 6. Truncated NOZSNAP1 boundaries
    let legacy_cipher = SnapshotCipher::from_raw_key(&[0x33u8; 32]).unwrap();
    let legacy_sealed = legacy_cipher.seal(&snap).unwrap();
    for trunc_len in [0usize, 7, 8, 19, 20, 35, legacy_sealed.len() - 1] {
        assert!(
            matches!(
                legacy_cipher.open(&legacy_sealed[..trunc_len]),
                Err(AgentError::Crypto(_))
            ),
            "expected Crypto error for NOZSNAP1 truncated to {trunc_len} bytes"
        );
    }
}
