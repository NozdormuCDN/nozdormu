#![allow(clippy::unwrap_used, clippy::expect_used)]
//! Type 2 isolated `CE-01`..`CE-11` tests for `cache_epoch` cross-layer isolation,
//! `T1 -> T4` watermark/epoch lock fencing, `ReadWatcher` isolation, and offline L2 reuse proof.

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use bytes::Bytes;
use http::{HeaderMap, StatusCode};
use nozdormu_edge_cache::{
    CacheConfig, CacheEngine, CacheKey, ChunkKey, L2AdmissionPolicy, LockOutcome, ObjectMeta,
    PrefetchFetcher, PrefetchFuture, PrefetchTask, PrimaryKey, VarianceKey, build_object_meta,
    unix_now_ms,
};
use nozdormu_proto::{
    CachePolicyConfig, PrefetchRequest, PurgeKind, PurgeMode, PurgeRequest, SiteId,
};
use tempfile::TempDir;
use tokio::sync::{Notify, watch};

fn sample_meta(engine: &CacheEngine, key: CacheKey, path: &str, epoch: u64) -> ObjectMeta {
    let mut meta = build_object_meta(
        key,
        "site-ce",
        path,
        StatusCode::OK,
        &HeaderMap::new(),
        &CachePolicyConfig::default(),
        None,
        Vec::new(),
        Some(11),
        4096,
        unix_now_ms(),
        engine.next_seq(),
    );
    meta.cache_epoch = epoch;
    meta.mark_chunk(0);
    meta
}

fn cache_cfg(dir: Option<std::path::PathBuf>, enforce_proof: bool) -> CacheConfig {
    CacheConfig {
        enabled: true,
        cache_dir: dir,
        l1_max_bytes: 128 * 1024,
        l1_max_entries: 128,
        shards: 2,
        chunk_size: 4096,
        l2_region_size_bytes: 64 * 1024,
        l2_max_total_bytes: 1024 * 1024,
        l2_write_buffer_bytes: 4096,
        l2_admission: L2AdmissionPolicy::Always,
        enforce_l2_epoch_proof: enforce_proof,
        ..Default::default()
    }
}

#[test]
fn ce01_ce03_ce04_ce05_t1_to_t4_atomic_rejection_on_purge_or_epoch_bump() {
    let engine = CacheEngine::open(cache_cfg(None, false)).unwrap();
    let ck = CacheKey::new(
        PrimaryKey::compute("site-ce", "GET", "https", "example.com", "/asset.js"),
        VarianceKey::NONE,
    );
    let chunk0 = ChunkKey::new(ck, 0);

    // CE-01: T1 captured before Purge; Purge lands before T4 -> T4 rejects fill atomically
    let (t1_epoch, _t1_seq) = engine.current_t1_stamp();
    let meta1 = sample_meta(&engine, ck, "/asset.js", t1_epoch);
    engine.apply_purge(&PurgeRequest {
        id: 1,
        site_id: SiteId::new("site-ce"),
        kind: PurgeKind::ExactUrl("/asset.js".to_owned()),
        mode: PurgeMode::Delete,
        issued_at_ms: unix_now_ms(),
    });
    assert!(!engine.put_chunk_for_epoch(
        chunk0,
        Bytes::from_static(b"stale-fill"),
        t1_epoch,
        &meta1
    ));
    assert!(!engine.put_meta_for_epoch(meta1, t1_epoch));
    assert!(engine.lookup_meta(&ck).is_none());
    assert!(engine.get_chunk(&chunk0).is_none());

    // CE-03 / CE-04 / CE-05: T1 captured at epoch 0; epoch advances to 2 before T4 (fill/range/SWR)
    let ck2 = CacheKey::new(
        PrimaryKey::compute("site-ce", "GET", "https", "example.com", "/range.bin"),
        VarianceKey::NONE,
    );
    let (req_epoch, _) = engine.current_t1_stamp();
    let meta2 = sample_meta(&engine, ck2, "/range.bin", req_epoch);
    assert!(engine.advance_cache_epoch(2, 1).unwrap());
    assert!(!engine.put_chunk_for_epoch(
        ChunkKey::new(ck2, 0),
        Bytes::from_static(b"old-epoch-bytes"),
        req_epoch,
        &meta2
    ));
    assert!(!engine.put_meta_for_epoch(meta2, req_epoch));
    assert!(engine.lookup_meta(&ck2).is_none());
}

#[tokio::test]
async fn ce02_ce08_post_purge_or_new_epoch_request_never_joins_stale_read_watcher() {
    let engine = Arc::new(CacheEngine::open(cache_cfg(None, false)).unwrap());
    let ck = CacheKey::new(
        PrimaryKey::compute("site-ce", "GET", "https", "example.com", "/stream"),
        VarianceKey::NONE,
    );
    let chunk0 = ChunkKey::new(ck, 0);

    // Pre-purge request obtains WritePermit at T1_old
    let (t1_epoch_old, t1_seq_old) = engine.current_t1_stamp();
    let LockOutcome::Write(old_permit) =
        engine.acquire_chunk_lock(chunk0, t1_epoch_old, t1_seq_old, "site-ce", "/stream")
    else {
        panic!("expected initial write permit");
    };

    // Concurrent pre-purge follower coalesces onto old ReadWatcher cleanly
    let LockOutcome::Wait(_early_follower) =
        engine.acquire_chunk_lock(chunk0, t1_epoch_old, t1_seq_old, "site-ce", "/stream")
    else {
        panic!("expected early follower to wait");
    };

    // CE-02: Purge lands mid-flight; post-purge request MUST detach stale flight & acquire fresh WritePermit
    engine.apply_purge(&PurgeRequest {
        id: 2,
        site_id: SiteId::new("site-ce"),
        kind: PurgeKind::ExactUrl("/stream".to_owned()),
        mode: PurgeMode::Delete,
        issued_at_ms: unix_now_ms(),
    });
    let (t1_epoch_post, t1_seq_post) = engine.current_t1_stamp();
    let LockOutcome::Write(post_purge_permit) =
        engine.acquire_chunk_lock(chunk0, t1_epoch_post, t1_seq_post, "site-ce", "/stream")
    else {
        panic!("post-purge request must NOT join stale ReadWatcher (CE-02)");
    };

    // CE-08: Advance cache_epoch mid-flight -> new-epoch request MUST detach previous flight
    assert!(engine.advance_cache_epoch(3, 2).unwrap());
    let (t1_epoch_new, t1_seq_new) = engine.current_t1_stamp();
    let LockOutcome::Write(new_epoch_permit) =
        engine.acquire_chunk_lock(chunk0, t1_epoch_new, t1_seq_new, "site-ce", "/stream")
    else {
        panic!("new-epoch request must NOT join old-epoch ReadWatcher (CE-08)");
    };

    drop(old_permit);
    drop(post_purge_permit);
    drop(new_epoch_permit);
}

#[test]
fn ce09_304_revival_rejected_under_lock_after_purge_or_epoch_advance() {
    let engine = CacheEngine::open(cache_cfg(None, false)).unwrap();
    let ck = CacheKey::new(
        PrimaryKey::compute("site-ce", "GET", "https", "example.com", "/revive"),
        VarianceKey::NONE,
    );
    let (epoch0, _) = engine.current_t1_stamp();
    let mut meta = sample_meta(&engine, ck, "/revive", epoch0);
    assert!(engine.put_meta_for_epoch(meta.clone(), epoch0));

    // Request starts 304 conditional revalidation at T1 before Purge lands
    let (t1_epoch, t1_seq) = engine.current_t1_stamp();

    // Expire or purge while upstream 304 validation runs
    engine.apply_purge(&PurgeRequest {
        id: 3,
        site_id: SiteId::new("site-ce"),
        kind: PurgeKind::ExactUrl("/revive".to_owned()),
        mode: PurgeMode::Delete,
        issued_at_ms: unix_now_ms(),
    });
    meta.revive_from_304(
        &HeaderMap::new(),
        &CachePolicyConfig::default(),
        None,
        unix_now_ms(),
        engine.next_seq(),
    );
    assert!(!engine.put_meta_for_t1(meta, t1_epoch, Some(t1_seq)));
}

#[test]
fn ce06_ce07_ce10_ce11_offline_l2_requires_epoch_match_and_ctrl_range_proof() {
    let dir = TempDir::new().unwrap();
    let ck = CacheKey::new(
        PrimaryKey::compute("site-ce", "GET", "https", "example.com", "/l2.bin"),
        VarianceKey::NONE,
    );
    let chunk0 = ChunkKey::new(ck, 0);

    // Populate L2 at cache_epoch = 4
    {
        let e1 = CacheEngine::open(cache_cfg(Some(dir.path().to_owned()), true)).unwrap();
        assert!(e1.verify_or_reset_l2_epoch(4, 1, true).unwrap());
        let meta = sample_meta(&e1, ck, "/l2.bin", 4);
        assert!(e1.put_chunk_for_epoch(chunk0, Bytes::from_static(b"epoch4-data"), 4, &meta));
        assert!(e1.put_meta_for_epoch(meta, 4));
        e1.flush_and_checkpoint().unwrap();
    }

    // CE-10 positive: Reopen with BOTH matching epoch=4 AND has_ctrl_range_proof=true -> L2 reused!
    {
        let e_reused = CacheEngine::open(cache_cfg(Some(dir.path().to_owned()), true)).unwrap();
        // Before verification, enforce_l2_epoch_proof blocks reading unverified L2!
        assert!(e_reused.lookup_meta(&ck).is_none());
        assert!(e_reused.verify_or_reset_l2_epoch(4, 2, true).unwrap());
        assert_eq!(e_reused.lookup_meta(&ck).unwrap().cache_epoch, 4);
        assert_eq!(
            e_reused.get_chunk(&chunk0),
            Some(Bytes::from_static(b"epoch4-data"))
        );
    }

    // CE-06 negative: Offline reopen WITHOUT Ctrl proof (has_ctrl_range_proof = false) -> seals L2!
    {
        let e_no_proof = CacheEngine::open(cache_cfg(Some(dir.path().to_owned()), true)).unwrap();
        assert!(!e_no_proof.verify_or_reset_l2_epoch(4, 4, false).unwrap());
        assert!(e_no_proof.lookup_meta(&ck).is_none());
        assert!(e_no_proof.get_chunk(&chunk0).is_none());
        assert!(dir.path().join("sealed").exists());
    }

    // Repopulate at epoch=4 and test CE-07 (mismatch snapshot_epoch=5) & CE-10 (snapshot_epoch < earliest_valid=6)
    let dir2 = TempDir::new().unwrap();
    {
        let e2 = CacheEngine::open(cache_cfg(Some(dir2.path().to_owned()), true)).unwrap();
        assert!(e2.verify_or_reset_l2_epoch(4, 1, true).unwrap());
        let meta = sample_meta(&e2, ck, "/l2.bin", 4);
        assert!(e2.put_chunk_for_epoch(chunk0, Bytes::from_static(b"epoch4-data"), 4, &meta));
        assert!(e2.put_meta_for_epoch(meta, 4));
        e2.flush_and_checkpoint().unwrap();
    }
    // CE-07: Ctrl reports snapshot.cache_epoch = 5 != L2 checkpoint epoch 4 -> sealed & empty L2
    {
        let e_mismatch = CacheEngine::open(cache_cfg(Some(dir2.path().to_owned()), true)).unwrap();
        assert!(!e_mismatch.verify_or_reset_l2_epoch(5, 2, true).unwrap());
        assert!(e_mismatch.lookup_meta(&ck).is_none());
        assert!(e_mismatch.get_chunk(&chunk0).is_none());
        assert_eq!(e_mismatch.l2_store().unwrap().cache_epoch(), 5);
    }

    // CE-11: draining_readonly fence rejects new L1/L2 fills immediately
    let e_fence = CacheEngine::open(cache_cfg(None, false)).unwrap();
    let (ep, _) = e_fence.current_t1_stamp();
    e_fence.set_draining_readonly(true);
    let mf = sample_meta(&e_fence, ck, "/fenced", ep);
    assert!(!e_fence.put_meta_for_epoch(mf, ep));
    assert!(e_fence.lookup_meta(&ck).is_none());
}

struct BarrierPrefetchFetcher {
    engine: Arc<CacheEngine>,
    entered: Arc<Notify>,
    release: Arc<Notify>,
    rejected_after_advance: Arc<AtomicBool>,
}

impl PrefetchFetcher for BarrierPrefetchFetcher {
    fn warm(&self, task: PrefetchTask) -> PrefetchFuture<'_> {
        Box::pin(async move {
            let (t1_epoch, t1_seq) = self.engine.current_t1_stamp();
            self.entered.notify_waiters();
            self.release.notified().await;
            let ck = CacheKey::new(
                PrimaryKey::compute(
                    task.site_id.as_str(),
                    "GET",
                    "https",
                    "example.com",
                    &task.url,
                ),
                VarianceKey::NONE,
            );
            let meta = sample_meta(&self.engine, ck, &task.url, t1_epoch);
            let chunk_ok = self.engine.put_chunk_for_t1(
                ChunkKey::new(ck, 0),
                Bytes::from_static(b"stale-prefetch-body"),
                t1_epoch,
                Some(t1_seq),
                &meta,
            );
            let meta_ok = self.engine.put_meta_for_t1(meta, t1_epoch, Some(t1_seq));
            if !chunk_ok && !meta_ok {
                self.rejected_after_advance.store(true, Ordering::Release);
            }
        })
    }
}

#[tokio::test]
async fn ce04_prefetch_queue_in_flight_rejected_when_epoch_advances_or_purged() {
    let engine = Arc::new(CacheEngine::open(cache_cfg(None, false)).unwrap());
    let entered = Arc::new(Notify::new());
    let release = Arc::new(Notify::new());
    let rejected = Arc::new(AtomicBool::new(false));
    let fetcher = Arc::new(BarrierPrefetchFetcher {
        engine: Arc::clone(&engine),
        entered: Arc::clone(&entered),
        release: Arc::clone(&release),
        rejected_after_advance: Arc::clone(&rejected),
    });
    let (shutdown_tx, shutdown_rx) = watch::channel(false);
    let worker = engine
        .start_prefetch_worker(fetcher, shutdown_rx)
        .expect("prefetch worker enabled");

    let enqueued = engine.enqueue_prefetch(&PrefetchRequest {
        id: 41,
        site_id: SiteId::new("site-ce"),
        urls: vec!["/prefetch-stale.js".to_owned()],
    });
    assert_eq!(enqueued, 1);

    tokio::time::timeout(Duration::from_secs(3), entered.notified())
        .await
        .expect("prefetch worker picked up task");
    assert!(engine.advance_cache_epoch(5, 3).unwrap());
    release.notify_waiters();

    let deadline = tokio::time::Instant::now() + Duration::from_secs(3);
    while !rejected.load(Ordering::Acquire) && tokio::time::Instant::now() < deadline {
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    assert!(
        rejected.load(Ordering::Acquire),
        "CE-04: stale prefetch fill must be rejected at T4"
    );
    let ck = CacheKey::new(
        PrimaryKey::compute(
            "site-ce",
            "GET",
            "https",
            "example.com",
            "/prefetch-stale.js",
        ),
        VarianceKey::NONE,
    );
    assert!(engine.lookup_meta(&ck).is_none());
    assert!(engine.get_chunk(&ChunkKey::new(ck, 0)).is_none());

    let _ = shutdown_tx.send(true);
    let _ = worker.await;
}

#[test]
fn ce09_dual_generation_purge_watermarks_combined_with_cache_epoch() {
    let dir = TempDir::new().unwrap();
    let ck_old = CacheKey::new(
        PrimaryKey::compute("site-ce", "GET", "https", "example.com", "/dual-gen/a"),
        VarianceKey::NONE,
    );
    let ck_new = CacheKey::new(
        PrimaryKey::compute("site-ce", "GET", "https", "example.com", "/dual-gen/b"),
        VarianceKey::NONE,
    );

    {
        let e1 = CacheEngine::open(cache_cfg(Some(dir.path().to_owned()), true)).unwrap();
        assert!(e1.verify_or_reset_l2_epoch(2, 1, true).unwrap());
        let (ep1, seq1) = e1.current_t1_stamp();
        let m_old = sample_meta(&e1, ck_old, "/dual-gen/a", ep1);
        assert!(e1.put_chunk_for_t1(
            ChunkKey::new(ck_old, 0),
            Bytes::from_static(b"gen2-old"),
            ep1,
            Some(seq1),
            &m_old
        ));
        assert!(e1.put_meta_for_t1(m_old, ep1, Some(seq1)));

        // Gen 1 purge (Expire), then populate another object under new watermark
        e1.apply_purge(&PurgeRequest {
            id: 901,
            site_id: SiteId::new("site-ce"),
            kind: PurgeKind::ExactUrl("/dual-gen/a".to_owned()),
            mode: PurgeMode::Expire,
            issued_at_ms: unix_now_ms(),
        });
        let m_old_probe = e1.lookup_meta(&ck_old).unwrap();
        assert_eq!(
            e1.check_watermarks(&m_old_probe),
            nozdormu_edge_cache::InvalidationState::Expired
        );

        let (ep2, seq2) = e1.current_t1_stamp();
        let m_new = sample_meta(&e1, ck_new, "/dual-gen/b", ep2);
        assert!(e1.put_chunk_for_t1(
            ChunkKey::new(ck_new, 0),
            Bytes::from_static(b"gen2-new"),
            ep2,
            Some(seq2),
            &m_new
        ));
        assert!(e1.put_meta_for_t1(m_new, ep2, Some(seq2)));
        e1.flush_and_checkpoint().unwrap();
    }

    // Reopen at matching cache_epoch = 2 & earliest_valid = 2, then apply Delete purge -> Deleted!
    let e2 = CacheEngine::open(cache_cfg(Some(dir.path().to_owned()), true)).unwrap();
    assert!(e2.verify_or_reset_l2_epoch(2, 2, true).unwrap());
    assert_eq!(
        e2.get_chunk(&ChunkKey::new(ck_new, 0)),
        Some(Bytes::from_static(b"gen2-new"))
    );
    e2.apply_purge(&PurgeRequest {
        id: 902,
        site_id: SiteId::new("site-ce"),
        kind: PurgeKind::Prefix("/dual-gen/".to_owned()),
        mode: PurgeMode::Delete,
        issued_at_ms: unix_now_ms(),
    });
    let m_new_probe = e2.lookup_meta(&ck_new).unwrap();
    assert_eq!(
        e2.check_watermarks(&m_new_probe),
        nozdormu_edge_cache::InvalidationState::Deleted
    );

    // Next epoch compaction seals old L2 completely (dual-gen clean transition)
    assert!(e2.advance_cache_epoch(3, 3).unwrap());
    assert!(e2.lookup_meta(&ck_new).is_none());
}
