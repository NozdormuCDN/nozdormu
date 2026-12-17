//! Integration tests for `nozdormu-edge-cache` exercising `CacheEngine` end-to-end.
#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use bytes::Bytes;
use http::header::{CACHE_CONTROL, ETAG, VARY};
use http::{HeaderMap, HeaderValue, StatusCode};
use nozdormu_edge_cache::{
    CACHE_TAG_HEADER, CacheConfig, CacheEngine, CacheKey, ChunkKey, HeaderWaitOutcome,
    InvalidationState, L2AdmissionPolicy, LockOutcome, PrefetchFetcher, PrefetchFuture,
    PrefetchTask, PrimaryKey, TtlState, VarianceKey, build_object_meta, unix_now_ms,
};
use nozdormu_proto::{
    CachePolicyConfig, PrefetchRequest, PurgeKind, PurgeMode, PurgeRequest, SiteId,
};
use tempfile::TempDir;
use tokio::sync::watch;

#[test]
fn l1_to_l2_promotion_checkpoint_flush_and_reopen() {
    let dir = TempDir::new().unwrap();
    let cfg = CacheConfig {
        enabled: true,
        cache_dir: Some(dir.path().to_path_buf()),
        l1_max_bytes: 64 * 1024,
        l1_max_entries: 128,
        shards: 4,
        chunk_size: 4096,
        l2_region_size_bytes: 64 * 1024,
        l2_max_total_bytes: 1024 * 1024,
        l2_write_buffer_bytes: 4096,
        l2_admission: L2AdmissionPolicy::S3FifoFilter,
        ..Default::default()
    };

    let policy = CachePolicyConfig::default();
    let pk = PrimaryKey::compute("s1", "GET", "https", "cdn.example.com", "/bundle.js");
    let ck = CacheKey::new(pk, VarianceKey::NONE);
    let chunk_key = ChunkKey::new(ck, 0);
    let payload = Bytes::from(vec![0xABu8; 2048]);

    {
        let engine = CacheEngine::open(cfg.clone()).unwrap();
        let mut hdrs = HeaderMap::new();
        hdrs.insert(ETAG, HeaderValue::from_static("\"v1\""));
        hdrs.insert(
            CACHE_CONTROL,
            HeaderValue::from_static("public, max-age=120"),
        );
        hdrs.insert(CACHE_TAG_HEADER, HeaderValue::from_static("static, js"));

        let mut meta = build_object_meta(
            ck,
            "s1",
            "/bundle.js",
            StatusCode::OK,
            &hdrs,
            &policy,
            None,
            Vec::new(),
            Some(2048),
            4096,
            unix_now_ms(),
            engine.next_seq(),
        );
        meta.mark_chunk(0);
        meta.total_chunks = Some(1);
        engine.put_meta(meta);
        engine.put_chunk(chunk_key, payload.clone());

        // Access chunk once so freq=1, then force Small->Main promotion via scan items
        assert_eq!(engine.get_chunk(&chunk_key), Some(payload.clone()));
        for i in 0u64..120 {
            let scan_pk = PrimaryKey::compute(
                "s1",
                "GET",
                "https",
                "cdn.example.com",
                &format!("/scan/{i}"),
            );
            let scan_chunk = ChunkKey::new(CacheKey::new(scan_pk, VarianceKey::NONE), 0);
            engine.put_chunk(scan_chunk, Bytes::from(vec![0xCDu8; 1024]));
        }

        engine.flush_and_checkpoint().unwrap();
    }

    // Reopen fresh engine (empty L1) -> reads ObjectMeta + chunk seamlessly from L2 NVMe!
    let reopened = CacheEngine::open(cfg).unwrap();
    let meta = reopened
        .lookup_meta(&ck)
        .expect("meta restored from L2 checkpoint");
    assert_eq!(meta.etag.as_deref(), Some("\"v1\""));
    assert_eq!(meta.cache_tags, vec!["js", "static"]);
    assert_eq!(reopened.get_chunk(&chunk_key), Some(payload));
}

#[test]
fn two_phase_vary_and_304_in_place_revival() {
    let engine = CacheEngine::open(CacheConfig::default()).unwrap();
    let policy = CachePolicyConfig::default();

    let pk = PrimaryKey::compute("site-a", "GET", "https", "app.example.com", "/data");
    let mut hdrs_br = HeaderMap::new();
    hdrs_br.insert("accept-encoding", HeaderValue::from_static("br"));
    let mut hdrs_gzip = HeaderMap::new();
    hdrs_gzip.insert("accept-encoding", HeaderValue::from_static("gzip"));

    let mut resp_hdrs = HeaderMap::new();
    resp_hdrs.insert(VARY, HeaderValue::from_static("Accept-Encoding"));
    resp_hdrs.insert(ETAG, HeaderValue::from_static("\"etag-1\""));
    resp_hdrs.insert(CACHE_CONTROL, HeaderValue::from_static("max-age=60"));

    let vary_headers = nozdormu_edge_cache::extract_vary_headers(&resp_hdrs, &policy).unwrap();
    let ck_br = CacheKey::new(pk, VarianceKey::compute(&vary_headers, &hdrs_br));
    let ck_gzip = CacheKey::new(pk, VarianceKey::compute(&vary_headers, &hdrs_gzip));
    assert_ne!(ck_br, ck_gzip);

    let mut meta_br = build_object_meta(
        ck_br,
        "site-a",
        "/data",
        StatusCode::OK,
        &resp_hdrs,
        &policy,
        None,
        vary_headers,
        Some(5),
        1_048_576,
        1_000,
        engine.next_seq(),
    );
    meta_br.mark_chunk(0);
    meta_br.total_chunks = Some(1);
    engine.put_meta(meta_br);
    engine.put_chunk(ChunkKey::new(ck_br, 0), Bytes::from_static(b"br-ok"));

    // Phase 1+2 resolution automatically routes br vs gzip to distinct CacheKeys!
    assert_eq!(engine.resolve_cache_key(pk, &hdrs_br, &policy), Some(ck_br));
    assert_eq!(
        engine.resolve_cache_key(pk, &hdrs_gzip, &policy),
        Some(ck_gzip)
    );
    assert!(engine.lookup_meta(&ck_gzip).is_none());

    // Soft-expire and revive via 304
    engine.apply_purge(&PurgeRequest {
        id: 1,
        site_id: SiteId::new("site-a"),
        kind: PurgeKind::ExactUrl("/data".to_owned()),
        mode: PurgeMode::Expire,
        issued_at_ms: 1_000,
    });
    let mut expired = engine.lookup_meta(&ck_br).unwrap();
    assert_eq!(
        engine.check_watermarks(&expired),
        InvalidationState::Expired
    );

    let mut h304 = HeaderMap::new();
    h304.insert(ETAG, HeaderValue::from_static("\"etag-2\""));
    h304.insert(CACHE_CONTROL, HeaderValue::from_static("max-age=300"));
    expired.revive_from_304(&h304, &policy, None, 2_000, engine.next_seq());
    engine.put_meta(expired.clone());

    let revived = engine.lookup_meta(&ck_br).unwrap();
    assert_eq!(engine.check_watermarks(&revived), InvalidationState::Valid);
    assert_eq!(revived.ttl_state(2_500), TtlState::Fresh);
    assert_eq!(revived.etag.as_deref(), Some("\"etag-2\""));
    assert_eq!(
        engine.get_chunk(&ChunkKey::new(ck_br, 0)),
        Some(Bytes::from_static(b"br-ok"))
    );
}

struct TestPrefetcher(Arc<AtomicUsize>);
impl PrefetchFetcher for TestPrefetcher {
    fn warm(&self, _task: PrefetchTask) -> PrefetchFuture<'_> {
        Box::pin(async move {
            self.0.fetch_add(1, Ordering::Relaxed);
        })
    }
}

#[tokio::test]
async fn concurrent_singleflight_dangling_and_prefetch_engine() {
    let engine = Arc::new(CacheEngine::open(CacheConfig::default()).unwrap());
    let warmed = Arc::new(AtomicUsize::new(0));
    let (tx, rx) = watch::channel(false);
    let worker = engine
        .start_prefetch_worker(Arc::new(TestPrefetcher(Arc::clone(&warmed))), rx)
        .unwrap();

    let queued = engine.enqueue_prefetch(&PrefetchRequest {
        id: 1,
        site_id: SiteId::new("s1"),
        urls: vec!["/p1".to_owned(), "/p1".to_owned(), "/p2".to_owned()],
    });
    assert_eq!(queued, 2);

    // Dangling lock test through CacheEngine
    let ck = CacheKey::new(
        PrimaryKey::compute("s1", "GET", "https", "h", "/d"),
        VarianceKey::NONE,
    );
    let chunk0 = ChunkKey::new(ck, 0);
    let LockOutcome::Write(permit) = engine.locks().acquire(chunk0) else {
        panic!("expected write");
    };
    let e2 = Arc::clone(&engine);
    let waiter = tokio::spawn(async move {
        let LockOutcome::Wait(mut w) = e2.locks().acquire(chunk0) else {
            panic!("expected wait");
        };
        assert!(matches!(
            w.wait_headers().await,
            HeaderWaitOutcome::Dangling
        ));
    });
    tokio::time::sleep(Duration::from_millis(15)).await;
    drop(permit);
    waiter.await.unwrap();

    tokio::time::sleep(Duration::from_millis(40)).await;
    assert_eq!(warmed.load(Ordering::Relaxed), 2);
    let _ = tx.send(true);
    worker.await.unwrap();
}

#[test]
fn swr_and_sie_windows_are_half_open_and_do_not_stack() {
    let mut headers = HeaderMap::new();
    headers.insert(
        CACHE_CONTROL,
        HeaderValue::from_static("max-age=1, stale-while-revalidate=2, stale-if-error=4"),
    );
    let meta = build_object_meta(
        CacheKey::new(
            PrimaryKey::compute("s", "GET", "http", "cache.example.com", "/ttl"),
            VarianceKey::NONE,
        ),
        "s",
        "/ttl",
        StatusCode::OK,
        &headers,
        &CachePolicyConfig::default(),
        None,
        Vec::new(),
        Some(1),
        4096,
        1000,
        1,
    );
    for (now, expected) in [
        (1999, TtlState::Fresh),
        (2000, TtlState::StaleWhileRevalidate),
        (3999, TtlState::StaleWhileRevalidate),
        (4000, TtlState::StaleIfErrorOnly),
        (5999, TtlState::StaleIfErrorOnly),
        (6000, TtlState::Expired),
    ] {
        assert_eq!(meta.ttl_state(now), expected, "t={now}");
    }
}

#[test]
fn checkpoint_reopens_all_64_mib_after_l1_eviction() {
    const MIB: usize = 1 << 20;
    let dir = TempDir::new().unwrap();
    let config = CacheConfig {
        cache_dir: Some(dir.path().to_owned()),
        shards: 1,
        l1_max_bytes: 2 * MIB,
        l2_admission: L2AdmissionPolicy::Always,
        ..Default::default()
    };
    let key = CacheKey::new(
        PrimaryKey::compute("s", "GET", "http", "cache.example.com", "/large"),
        VarianceKey::NONE,
    );
    let engine = CacheEngine::open(config.clone()).unwrap();
    let mut meta = build_object_meta(
        key,
        "s",
        "/large",
        StatusCode::OK,
        &HeaderMap::new(),
        &CachePolicyConfig::default(),
        None,
        Vec::new(),
        Some(64 * 1024 * 1024),
        1_048_576,
        unix_now_ms(),
        engine.next_seq(),
    );
    for i in 0..64 {
        engine.put_chunk(
            ChunkKey::new(key, i),
            Bytes::from(vec![u8::try_from(i).unwrap(); MIB]),
        );
        meta.mark_chunk(i);
    }
    assert!(engine.l1_stats().entries <= 2);
    engine.put_meta(meta);
    engine.flush_and_checkpoint().unwrap();
    drop(engine);
    let reopened = CacheEngine::open(config).unwrap();
    let report = reopened.l2_recovery_report().unwrap();
    assert_eq!((report.healthy_shards, report.degraded_shards), (1, 0));
    assert_eq!(reopened.l1_stats().entries, 0);
    let restored = reopened.lookup_meta(&key).unwrap();
    assert_eq!(restored.total_chunks, Some(64));
    assert!(restored.has_all_chunks());
    let mut logical_bytes = 0;
    for i in 0..64 {
        let data = reopened.get_chunk(&ChunkKey::new(key, i)).unwrap();
        assert_eq!(data.len(), MIB);
        assert!(data.iter().all(|&byte| u32::from(byte) == i));
        logical_bytes += data.len();
    }
    assert_eq!(logical_bytes, 64 * MIB);
    assert!(reopened.l1_stats().bytes_used <= 2 * MIB);
}
#[test]
fn same_ms_purge_order_survives_checkpoint_replay_and_revival() {
    let dir = TempDir::new().unwrap();
    let cfg = CacheConfig {
        cache_dir: Some(dir.path().to_owned()),
        shards: 2,
        ..Default::default()
    };
    let ms = unix_now_ms();
    let key = CacheKey::new(
        PrimaryKey::compute("s", "GET", "https", "example.com", "/file"),
        VarianceKey::NONE,
    );
    let delete = PurgeRequest {
        id: 42,
        site_id: SiteId::new("s"),
        kind: PurgeKind::Prefix("/fi".into()),
        mode: PurgeMode::Delete,
        issued_at_ms: ms,
    };
    let expire = PurgeRequest {
        id: 3,
        mode: PurgeMode::Expire,
        kind: PurgeKind::ExactUrl("/file".into()),
        ..delete.clone()
    };
    let second_delete = PurgeRequest {
        id: 1,
        ..delete.clone()
    };
    let store = |cache: &CacheEngine| {
        cache.put_meta(build_object_meta(
            key,
            "s",
            "/file",
            StatusCode::OK,
            &HeaderMap::new(),
            &CachePolicyConfig::default(),
            None,
            vec![],
            Some(1),
            4096,
            ms,
            cache.next_seq(),
        ));
    };
    let check = |cache: &CacheEngine, state| {
        let meta = cache.lookup_meta(&key).unwrap();
        assert_eq!(cache.check_watermarks(&meta), state);
    };
    {
        let cache = CacheEngine::open(cfg.clone()).unwrap();
        let _ = cache.next_seq();
        store(&cache);
        cache.apply_purge(&delete);
        check(&cache, InvalidationState::Deleted);
        cache.flush_and_checkpoint().unwrap();
    }
    {
        let cache = CacheEngine::open(cfg.clone()).unwrap();
        cache.apply_purge(&delete);
        check(&cache, InvalidationState::Deleted);
        store(&cache);
        cache.apply_purge(&delete);
        check(&cache, InvalidationState::Valid);
        cache.apply_purge(&expire);
        check(&cache, InvalidationState::Expired);
        cache.flush_and_checkpoint().unwrap();
    }
    {
        let cache = CacheEngine::open(cfg.clone()).unwrap();
        cache.apply_purge(&delete);
        cache.apply_purge(&expire);
        check(&cache, InvalidationState::Expired);
        let mut meta = cache.lookup_meta(&key).unwrap();
        meta.revive_from_304(
            &HeaderMap::new(),
            &CachePolicyConfig::default(),
            None,
            ms,
            cache.next_seq(),
        );
        cache.put_meta(meta);
        cache.flush_and_checkpoint().unwrap();
    }
    for _ in 0..2 {
        let cache = CacheEngine::open(cfg.clone()).unwrap();
        for _ in 0..2 {
            cache.apply_purge(&expire);
            cache.apply_purge(&delete);
            check(&cache, InvalidationState::Valid);
        }
        cache.apply_purge(&second_delete);
        check(&cache, InvalidationState::Deleted);
        cache.flush_and_checkpoint().unwrap();
    }
    let cache = CacheEngine::open(cfg).unwrap();
    cache.apply_purge(&second_delete);
    cache.apply_purge(&delete);
    cache.apply_purge(&expire);
    check(&cache, InvalidationState::Deleted);
}
