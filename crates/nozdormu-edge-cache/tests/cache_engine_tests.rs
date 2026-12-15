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
