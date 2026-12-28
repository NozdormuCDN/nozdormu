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
    CachePolicyConfig, CertId, CertSource, CompressionConfig, EdgeCertificateBundle,
    EdgeClusterSnapshot, EdgeConfigDeltaOp, EdgeRevisionEvent, EdgeSiteConfig,
    EdgeUpstreamPoolConfig, HealthCheckConfig, IpAclConfig, LbPolicy, PrefetchRequest, PurgeKind,
    PurgeMode, PurgeRequest, Revision, SecretText, SiteId, SiteWafBinding, TenantId,
    UpstreamEndpoint, UpstreamPoolId, WafProfileConfig, WafProfileId,
};
use tempfile::TempDir;

fn sample_snapshot(rev: u64) -> EdgeClusterSnapshot {
    EdgeClusterSnapshot {
        revision: Revision::new(rev),
        sites: vec![EdgeSiteConfig {
            automatic_https: std::collections::BTreeMap::new(),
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
async fn delta_revision_rejects_gaps_and_retries_from_last_saved_base() {
    let dir = TempDir::new().unwrap();
    let cipher = Arc::new(SnapshotCipher::load_or_generate(&dir.path().join("test.key")).unwrap());
    let path = dir.path().join("snapshot.enc");
    let (applier, _, pipeline) = make_applier(Arc::clone(&cipher), path.clone());
    let base = applier
        .apply_full_snapshot(sample_snapshot(5))
        .await
        .unwrap();
    let event = |rev| EdgeRevisionEvent {
        revision: Revision::new(rev),
        timestamp_ms: 1000,
        op: EdgeConfigDeltaOp::DeleteSite(SiteId::new("site-offline")),
    };
    assert_eq!(
        applier.apply_delta_batch(base, base, vec![]).await.unwrap(),
        base
    );
    for (from, to, revisions) in [
        (4, 5, vec![5]),
        (5, 6, vec![]),
        (5, 7, vec![7]),
        (5, 7, vec![6, 6]),
        (5, 7, vec![7, 6]),
        (5, 7, vec![6]),
    ] {
        let events = revisions.into_iter().map(event).collect();
        assert!(
            applier
                .apply_delta_batch(Revision::new(from), Revision::new(to), events)
                .await
                .is_err()
        );
    }
    assert!(
        applier
            .apply_full_snapshot(sample_snapshot(4))
            .await
            .is_err()
    );
    assert!(
        pipeline
            .sites_snapshot()
            .resolve("offline.example.com")
            .is_some()
    );
    assert_eq!(applier.current_revision().await, base);
    // A directory at the destination prevents atomic file replacement, even as root.
    let saved = dir.path().join("saved");
    std::fs::rename(&path, &saved).unwrap();
    std::fs::create_dir(&path).unwrap();
    let next = Revision::new(6);
    assert!(
        applier
            .apply_delta_batch(base, next, vec![event(6)])
            .await
            .is_err()
    );
    assert_eq!(applier.current_revision().await, base);
    assert_eq!(
        cipher.load_snapshot(&saved).unwrap().unwrap().revision,
        base
    );
    assert!(
        pipeline
            .sites_snapshot()
            .resolve("offline.example.com")
            .is_some()
    );
    std::fs::rename(&path, dir.path().join("obstruction")).unwrap();
    std::fs::rename(&saved, &path).unwrap();
    assert_eq!(
        applier
            .apply_delta_batch(base, next, vec![event(6)])
            .await
            .unwrap(),
        next
    );
    let restored = cipher.load_snapshot(&path).unwrap().unwrap();
    assert_eq!(restored.revision, next);
    assert_eq!(restored.sites, []);
    assert!(
        pipeline
            .sites_snapshot()
            .resolve("offline.example.com")
            .is_none()
    );
}

#[tokio::test]
async fn mixed_delta_publishes_only_after_save_and_can_retry() {
    let dir = TempDir::new().unwrap();
    let cipher = Arc::new(SnapshotCipher::load_or_generate(&dir.path().join("test.key")).unwrap());
    let path = dir.path().join("snapshot.enc");
    let (applier, tls, pipeline) = make_applier(Arc::clone(&cipher), path.clone());
    let mut snapshot = sample_snapshot(5);
    let host = "offline.example.com";
    let cert = rcgen::generate_simple_self_signed(vec![host.to_owned()]).unwrap();
    let cert_id = CertId::new("test-cert");
    snapshot.certificates.push(EdgeCertificateBundle {
        delivery: None,
        id: cert_id.clone(),
        tenant_id: TenantId::new("t1"),
        subjects: vec![host.to_owned()],
        chain_pem: cert.cert.pem(),
        key_pem: SecretText::new(cert.signing_key.serialize_pem()),
        not_after_unix: 2_000_000_000,
        source: CertSource::Custom,
    });
    let profile = WafProfileId::new("test");
    snapshot.waf_profiles.push(WafProfileConfig {
        id: profile.clone(),
        tenant_id: None,
        content_sha256: [0; 32],
        directives_bundle: vec![("test.conf".into(), b"SecRuleEngine Off\n".to_vec())],
    });
    let base = applier.apply_full_snapshot(snapshot).await.unwrap();
    let pool = UpstreamPoolId::new("pool-1");
    let site = SiteId::new("site-offline");
    let purge = PurgeRequest {
        id: 1,
        site_id: site.clone(),
        kind: PurgeKind::EntireSite,
        mode: PurgeMode::Delete,
        issued_at_ms: 1000,
    };
    let prefetch = PrefetchRequest {
        id: 2,
        site_id: site.clone(),
        urls: vec!["/item".into()],
    };
    let events: Vec<_> = (6..)
        .zip([
            EdgeConfigDeltaOp::Purge(purge.clone()),
            EdgeConfigDeltaOp::Prefetch(prefetch.clone()),
            EdgeConfigDeltaOp::DeleteSite(site),
            EdgeConfigDeltaOp::DeleteUpstream(pool.clone()),
            EdgeConfigDeltaOp::DeleteWafProfile(profile.clone()),
            EdgeConfigDeltaOp::DeleteCert(cert_id),
        ])
        .map(|(rev, op)| EdgeRevisionEvent {
            revision: Revision::new(rev),
            timestamp_ms: 1000,
            op,
        })
        .collect();
    let end = Revision::new(11);
    let cache = pipeline.cache().unwrap();
    let before = cache.next_seq();
    let saved = dir.path().join("saved");
    std::fs::rename(&path, &saved).unwrap();
    std::fs::create_dir(&path).unwrap();
    assert!(
        applier
            .apply_delta_batch(base, end, events.clone())
            .await
            .is_err()
    );
    assert_eq!(applier.current_revision().await, base);
    assert!(tls.sni_router().resolve_host(host).is_some());
    assert!(pipeline.upstreams().get(&pool).is_some());
    assert!(pipeline.waf_pool().unwrap().get(&profile).is_some());
    assert_eq!(cache.next_seq(), before + 1);
    assert_eq!(cache.enqueue_prefetch(&prefetch), 1);
    std::fs::remove_dir(&path).unwrap();
    std::fs::rename(&saved, &path).unwrap();
    assert_eq!(
        applier.apply_delta_batch(base, end, events).await.unwrap(),
        end
    );
    assert!(tls.sni_router().resolve_host(host).is_none());
    assert!(pipeline.upstreams().get(&pool).is_none());
    assert!(pipeline.waf_pool().unwrap().get(&profile).is_none());
    assert_eq!(cache.next_seq(), before + 3);
    let disk = cipher.load_snapshot(&path).unwrap().unwrap();
    assert_eq!(disk.revision, end);
    assert_eq!(disk.purge_watermarks, vec![purge]);
    assert_eq!(disk.certificates, []);
    assert!(disk.sites.is_empty() && disk.upstreams.is_empty() && disk.waf_profiles.is_empty());
    tls.shutdown().await;
}

#[tokio::test]
async fn failed_full_snapshot_keeps_routes_until_retry_and_forward_rollback() {
    let dir = TempDir::new().unwrap();
    let cipher = Arc::new(SnapshotCipher::load_or_generate(&dir.path().join("test.key")).unwrap());
    let path = dir.path().join("snapshot.enc");
    let (applier, tls, pipeline) = make_applier(Arc::clone(&cipher), path.clone());
    let routed = || {
        pipeline
            .sites_snapshot()
            .resolve("offline.example.com")
            .is_some()
    };
    let base = applier
        .apply_full_snapshot(sample_snapshot(5))
        .await
        .unwrap();
    let mut removed = sample_snapshot(8);
    removed.sites.clear();
    removed.upstreams.clear();
    let saved = dir.path().join("saved");
    std::fs::rename(&path, &saved).unwrap();
    std::fs::create_dir(&path).unwrap();
    assert!(applier.apply_full_snapshot(removed.clone()).await.is_err());
    assert!(routed());
    assert!(
        pipeline
            .upstreams()
            .get(&UpstreamPoolId::new("pool-1"))
            .is_some()
    );
    assert_eq!(applier.current_revision().await, base);
    assert_eq!(
        applier.apply_delta_batch(base, base, vec![]).await.unwrap(),
        base
    );
    std::fs::remove_dir(&path).unwrap();
    std::fs::rename(&saved, &path).unwrap();
    let next = applier.apply_full_snapshot(removed).await.unwrap();
    assert!(!routed());
    assert!(
        applier
            .apply_full_snapshot(sample_snapshot(5))
            .await
            .is_err()
    );
    assert!(!routed());
    let mut original = sample_snapshot(5);
    let events = vec![
        EdgeRevisionEvent {
            revision: Revision::new(9),
            timestamp_ms: 1000,
            op: EdgeConfigDeltaOp::UpsertUpstream(Box::new(original.upstreams.remove(0))),
        },
        EdgeRevisionEvent {
            revision: Revision::new(10),
            timestamp_ms: 1001,
            op: EdgeConfigDeltaOp::UpsertSite(Box::new(original.sites.remove(0))),
        },
    ];
    let end = Revision::new(10);
    assert_eq!(
        applier.apply_delta_batch(next, end, events).await.unwrap(),
        end
    );
    assert!(routed());
    let disk = cipher.load_snapshot(&path).unwrap().unwrap();
    assert_eq!(disk.revision, end);
    assert_eq!(disk.sites.len(), 1);
    assert!(
        pipeline
            .upstreams()
            .get(&disk.sites[0].upstream_pool)
            .is_some()
    );
    tls.shutdown().await;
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

#[tokio::test]
async fn unversioned_snapshot_requires_a_full_resync_before_serving() {
    use aws_lc_rs::aead::{AES_256_GCM, Aad, LessSafeKey, Nonce, UnboundKey};
    let dir = TempDir::new().unwrap();
    let path = dir.path().join("snapshot.enc");
    let key = [0x13; 32];
    let cipher = Arc::new(SnapshotCipher::from_raw_key(&key).unwrap());
    let aead = LessSafeKey::new(UnboundKey::new(&AES_256_GCM, &key).unwrap());
    let mut unversioned = postcard::to_stdvec(&sample_snapshot(2)).unwrap();
    let nonce = [0x42; 12];
    aead.seal_in_place_append_tag(
        Nonce::assume_unique_for_key(nonce),
        Aad::from(b"nozdormu-edge-snapshot-v1"),
        &mut unversioned,
    )
    .unwrap();
    let encrypted = [b"NOZSNAP1".as_slice(), &nonce, &unversioned].concat();
    std::fs::write(&path, &encrypted).unwrap();
    let (applier, _, pipeline) = make_applier(cipher, path.clone());
    assert_eq!(applier.restore_from_disk().await.unwrap(), None);
    assert!(!pipeline.is_data_plane_ready());
    assert_eq!(std::fs::read(&path).unwrap(), encrypted);
    applier
        .apply_full_snapshot(sample_snapshot(3))
        .await
        .unwrap();
    assert!(pipeline.is_data_plane_ready());
    assert_eq!(
        applier.restore_from_disk().await.unwrap(),
        Some(Revision::new(3))
    );
}
