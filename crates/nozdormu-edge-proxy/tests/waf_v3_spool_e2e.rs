//! End-to-end tests for Zephrys v3 3-tier adaptive WAF Phase 2 body spooling & cut-through streaming.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::too_many_lines)]

use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::task::{Context, Poll};

use bytes::Bytes;
use http::header::{CONTENT_LENGTH, CONTENT_TYPE, HOST};
use http::{Method, Request, Response, StatusCode};
use http_body_util::BodyExt as _;
use hyper::body::{Body, Frame, Incoming};
use hyper::server::conn::http1;
use hyper::service::service_fn;
use hyper_util::rt::{TokioExecutor, TokioIo};
use nozdormu_edge_proxy::waf::mock::{MOCK_FAST_SEMANTIC_PROFILE_ID, MockWafEngine};
use nozdormu_edge_proxy::{
    ConnContext, IngressProtocol, ProxyPipeline, SiteTable, WafEngine as _, WafOverflowMode,
    WafSpoolConfig,
};
use nozdormu_edge_upstream::{BoxBody, UpstreamError, UpstreamPoolManager, full_body};
use nozdormu_proto::{
    CachePolicyConfig, CompressionConfig, EdgeSiteConfig, EdgeUpstreamPoolConfig,
    HealthCheckConfig, IpAclConfig, LbPolicy, SiteId, SiteWafBinding, TenantId, UpstreamEndpoint,
    UpstreamPoolId, WafMode, WafProfileId,
};
use tokio::net::TcpListener;

struct ChunkedBytesBody {
    chunks: std::collections::VecDeque<Bytes>,
}

impl ChunkedBytesBody {
    fn from_slice(data: &[u8], chunk_size: usize) -> Self {
        let mut chunks = std::collections::VecDeque::new();
        for ch in data.chunks(chunk_size) {
            chunks.push_back(Bytes::copy_from_slice(ch));
        }
        Self { chunks }
    }

    fn repeated(prefix: &'static [u8], fill: u8, total: usize, chunk_size: usize) -> Self {
        let mut chunks = std::collections::VecDeque::new();
        let mut remaining = total;
        if !prefix.is_empty() {
            chunks.push_back(Bytes::from_static(prefix));
            remaining = remaining.saturating_sub(prefix.len());
        }
        let block = Bytes::from(vec![fill; chunk_size]);
        while remaining > 0 {
            let take = remaining.min(chunk_size);
            if take == chunk_size {
                chunks.push_back(block.clone());
            } else {
                chunks.push_back(block.slice(..take));
            }
            remaining -= take;
        }
        Self { chunks }
    }
}

impl Body for ChunkedBytesBody {
    type Data = Bytes;
    type Error = UpstreamError;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        _cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Self::Data>, Self::Error>>> {
        Poll::Ready(self.chunks.pop_front().map(|b| Ok(Frame::data(b))))
    }
}

type ReqLog = Arc<std::sync::Mutex<Vec<(String, String, Option<String>, usize, bool)>>>;

async fn spawn_origin(
    hits: Arc<AtomicUsize>,
    bytes_seen: Arc<AtomicUsize>,
    aborted: Arc<AtomicUsize>,
    req_log: ReqLog,
) -> (SocketAddr, tokio::task::JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let accept_task = tokio::spawn(async move {
        loop {
            let Ok((stream, _)) = listener.accept().await else {
                continue;
            };
            let hits = Arc::clone(&hits);
            let bytes_seen = Arc::clone(&bytes_seen);
            let aborted = Arc::clone(&aborted);
            let req_log = Arc::clone(&req_log);
            tokio::spawn(async move {
                let svc = service_fn(move |req: Request<Incoming>| {
                    let hits = Arc::clone(&hits);
                    let bytes_seen = Arc::clone(&bytes_seen);
                    let aborted = Arc::clone(&aborted);
                    let req_log = Arc::clone(&req_log);
                    async move {
                        let method = req.method().to_string();
                        let uri = req.uri().to_string();
                        let cl = req
                            .headers()
                            .get(CONTENT_LENGTH)
                            .and_then(|v| v.to_str().ok())
                            .map(str::to_owned);
                        hits.fetch_add(1, Ordering::SeqCst);
                        let mut body = req.into_body();
                        let mut n = 0usize;
                        let mut failed = false;
                        while let Some(res) = body.frame().await {
                            if let Ok(f) = res {
                                if let Ok(d) = f.into_data() {
                                    n += d.len();
                                }
                            } else {
                                failed = true;
                                break;
                            }
                        }
                        req_log.lock().unwrap().push((method, uri, cl, n, failed));
                        if failed {
                            aborted.fetch_add(1, Ordering::SeqCst);
                            return Ok::<_, hyper::Error>(
                                Response::builder()
                                    .status(StatusCode::BAD_REQUEST)
                                    .body(full_body("aborted"))
                                    .unwrap(),
                            );
                        }
                        bytes_seen.fetch_add(n, Ordering::SeqCst);
                        Ok::<_, hyper::Error>(
                            Response::builder()
                                .status(StatusCode::OK)
                                .body(full_body(format!("len={n}")))
                                .unwrap(),
                        )
                    }
                });
                let _ = http1::Builder::new()
                    .serve_connection(TokioIo::new(stream), svc)
                    .await;
            });
        }
    });
    (addr, accept_task)
}

fn build_waf_pipeline(origin: SocketAddr, spool_cfg: WafSpoolConfig) -> Arc<ProxyPipeline> {
    let pool_id = UpstreamPoolId::new("origin");
    let pools = vec![EdgeUpstreamPoolConfig {
        id: pool_id.clone(),
        endpoints: vec![UpstreamEndpoint {
            addr: origin.to_string(),
            weight: 1,
            tls: false,
        }],
        lb_policy: LbPolicy::P2cEwma,
        health_check: HealthCheckConfig {
            enabled: false,
            ..Default::default()
        },
        origin_sni: None,
        origin_mtls: None,
        pqc_strict: false,
    }];
    let upstreams = Arc::new(UpstreamPoolManager::from_configs(&pools).unwrap());
    let waf_store = MockWafEngine.create_store().unwrap();
    let pipeline = Arc::new(
        ProxyPipeline::new(upstreams, zilliax::listener::Challenges::default())
            .with_waf_store(waf_store)
            .with_waf_spool_config(spool_cfg),
    );
    let site = EdgeSiteConfig {
        automatic_https: std::collections::BTreeMap::new(),
        id: SiteId::new("site-v3"),
        tenant_id: TenantId::new("t-1"),
        hosts: vec!["example.test".to_owned()],
        upstream_pool: pool_id,
        origin_shield: None,
        cache_policy: CachePolicyConfig::default(),
        rules: Vec::new(),
        acl: IpAclConfig::default(),
        rate_limit: None,
        url_auth: None,
        compression: CompressionConfig {
            gzip: false,
            brotli: false,
            ..Default::default()
        },
        waf: SiteWafBinding {
            profile_id: Some(WafProfileId::new(MOCK_FAST_SEMANTIC_PROFILE_ID)),
            mode: WafMode::On,
            disabled_rule_ids: Vec::new(),
            disabled_rule_ranges: Vec::new(),
            disabled_tags: Vec::new(),
        },
        h3_alt_svc: false,
    };
    pipeline.reload_sites(SiteTable::from_sites(&[site]));
    pipeline
}

fn conn_ctx() -> ConnContext {
    ConnContext {
        client_addr: "127.0.0.1:45000".parse().unwrap(),
        local_addr: "127.0.0.1:8080".parse().unwrap(),
        is_tls: false,
        tls_sni: None,
        protocol: IngressProtocol::Http1,
    }
}

fn read_vm_rss_mib() -> f64 {
    let Ok(s) = std::fs::read_to_string("/proc/self/status") else {
        return 0.0;
    };
    for line in s.lines() {
        if let Some(rest) = line.strip_prefix("VmRSS:") {
            let kib: f64 = rest
                .split_whitespace()
                .next()
                .and_then(|v| v.parse().ok())
                .unwrap_or(0.0);
            return kib / 1024.0;
        }
    }
    0.0
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn tempfile_2mib_padding_blocks_tail_attack_with_zero_origin_bytes() {
    let hits = Arc::new(AtomicUsize::new(0));
    let bytes_seen = Arc::new(AtomicUsize::new(0));
    let aborted = Arc::new(AtomicUsize::new(0));
    let req_log: ReqLog = Arc::default();
    let (origin, origin_task) = spawn_origin(
        Arc::clone(&hits),
        Arc::clone(&bytes_seen),
        Arc::clone(&aborted),
        Arc::clone(&req_log),
    )
    .await;

    let tmp = tempfile::tempdir().unwrap();
    let cfg = WafSpoolConfig {
        in_memory_limit_bytes: 1024 * 1024,
        overflow_mode: WafOverflowMode::TempFile,
        spool_dir: tmp.path().to_path_buf(),
        ..WafSpoolConfig::default()
    };
    let pipeline = build_waf_pipeline(origin, cfg);

    // 2 MiB benign padding + tail XSS -> 403 and ZERO origin requests!
    let mut attack_body = b"pad=".to_vec();
    attack_body.resize(2 * 1024 * 1024, b'a');
    attack_body.extend_from_slice(b"&q=%3Cscript%3Ealert(1)%3C/script%3E");
    let req = Request::builder()
        .method(Method::POST)
        .uri("/submit")
        .header(HOST, "example.test")
        .header(CONTENT_TYPE, "application/x-www-form-urlencoded")
        .header(CONTENT_LENGTH, attack_body.len())
        .body(BoxBody::boxed(ChunkedBytesBody::from_slice(
            &attack_body,
            64 * 1024,
        )))
        .unwrap();
    let resp = pipeline.handle(req, &conn_ctx()).await;
    assert_eq!(resp.status(), StatusCode::FORBIDDEN);
    assert_eq!(hits.load(Ordering::SeqCst), 0);
    assert_eq!(bytes_seen.load(Ordering::SeqCst), 0);
    assert_eq!(pipeline.waf_spool_governor().active_bytes(), 0);

    // 2 MiB clean POST -> 200 OK and exact 2 MiB received by origin!
    let mut clean_body = b"pad=".to_vec();
    clean_body.resize(2 * 1024 * 1024, b'z');
    let req_ok = Request::builder()
        .method(Method::POST)
        .uri("/submit")
        .header(HOST, "example.test")
        .header(CONTENT_TYPE, "application/x-www-form-urlencoded")
        .header(CONTENT_LENGTH, clean_body.len())
        .body(BoxBody::boxed(ChunkedBytesBody::from_slice(
            &clean_body,
            64 * 1024,
        )))
        .unwrap();
    let resp_ok = pipeline.handle(req_ok, &conn_ctx()).await;
    assert_eq!(resp_ok.status(), StatusCode::OK);
    let body_ok = resp_ok.into_body().collect().await.unwrap().to_bytes();
    assert_eq!(
        body_ok.as_ref(),
        format!("len={}", clean_body.len()).as_bytes()
    );
    assert_eq!(
        hits.load(Ordering::SeqCst),
        1,
        "unexpected origin requests: {:?}",
        *req_log.lock().unwrap()
    );
    assert_eq!(bytes_seen.load(Ordering::SeqCst), clean_body.len());
    assert_eq!(pipeline.waf_spool_governor().active_bytes(), 0);
    nozdormu_edge_upstream::clear_thread_local_h1_pool();
    origin_task.abort();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn cut_through_2mib_aborts_upstream_on_tail_attack() {
    let hits = Arc::new(AtomicUsize::new(0));
    let bytes_seen = Arc::new(AtomicUsize::new(0));
    let aborted = Arc::new(AtomicUsize::new(0));
    let req_log: ReqLog = Arc::default();
    let (origin, origin_task) = spawn_origin(
        Arc::clone(&hits),
        Arc::clone(&bytes_seen),
        Arc::clone(&aborted),
        Arc::clone(&req_log),
    )
    .await;

    let tmp = tempfile::tempdir().unwrap();
    let cfg = WafSpoolConfig {
        in_memory_limit_bytes: 1024 * 1024,
        overflow_mode: WafOverflowMode::CutThrough,
        spool_dir: tmp.path().to_path_buf(),
        ..WafSpoolConfig::default()
    };
    let pipeline = build_waf_pipeline(origin, cfg);

    let mut attack_body = b"pad=".to_vec();
    attack_body.resize(1536 * 1024, b'a');
    attack_body.extend_from_slice(b"&id=1%27%20UNION%20SELECT%201,2,3--");
    let req = Request::builder()
        .method(Method::POST)
        .uri("/cut")
        .header(HOST, "example.test")
        .header(CONTENT_TYPE, "application/x-www-form-urlencoded")
        .body(BoxBody::boxed(ChunkedBytesBody::from_slice(
            &attack_body,
            64 * 1024,
        )))
        .unwrap();
    let resp = pipeline.handle(req, &conn_ctx()).await;
    // Upstream request stream must be aborted (never completing with full 200 OK body).
    assert_ne!(resp.status(), StatusCode::OK);
    assert_eq!(bytes_seen.load(Ordering::SeqCst), 0);
    let _ = TokioExecutor::new();
    nozdormu_edge_upstream::clear_thread_local_h1_pool();
    origin_task.abort();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 8)]
async fn tempfile_64x10mib_concurrent_bounded_rss_and_quota_release() {
    let hits = Arc::new(AtomicUsize::new(0));
    let bytes_seen = Arc::new(AtomicUsize::new(0));
    let aborted = Arc::new(AtomicUsize::new(0));
    let req_log: ReqLog = Arc::default();
    let (origin, origin_task) = spawn_origin(
        Arc::clone(&hits),
        Arc::clone(&bytes_seen),
        Arc::clone(&aborted),
        Arc::clone(&req_log),
    )
    .await;

    let tmp = tempfile::tempdir().unwrap();
    let cfg = WafSpoolConfig {
        in_memory_limit_bytes: 1024 * 1024,
        overflow_mode: WafOverflowMode::TempFile,
        spool_dir: tmp.path().to_path_buf(),
        max_concurrent_spools: 256,
        max_total_spool_bytes: 4 * 1024 * 1024 * 1024,
    };
    let pipeline = build_waf_pipeline(origin, cfg);
    let ten_mib = 10 * 1024 * 1024usize;
    let completed = Arc::new(AtomicUsize::new(0));
    let mut handles = Vec::with_capacity(64);
    for _ in 0..64 {
        let p = Arc::clone(&pipeline);
        let completed = Arc::clone(&completed);
        handles.push(tokio::spawn(async move {
            let req = Request::builder()
                .method(Method::POST)
                .uri("/upload")
                .header(HOST, "example.test")
                .header(CONTENT_TYPE, "application/x-www-form-urlencoded")
                .header(CONTENT_LENGTH, ten_mib)
                .body(BoxBody::boxed(ChunkedBytesBody::repeated(
                    b"blob=",
                    b'x',
                    ten_mib,
                    64 * 1024,
                )))
                .unwrap();
            let resp = p.handle(req, &conn_ctx()).await;
            let status = resp.status();
            let _ = resp.into_body().collect().await.unwrap();
            completed.fetch_add(1, Ordering::SeqCst);
            status
        }));
    }
    let join_all = tokio::time::timeout(std::time::Duration::from_secs(120), async {
        for h in &mut handles {
            assert_eq!(h.await.unwrap(), StatusCode::OK);
        }
    })
    .await;
    if join_all.is_err() {
        for h in &handles {
            h.abort();
        }
        origin_task.abort();
    }
    assert!(
        join_all.is_ok(),
        "tempfile_64x10mib timed out after 120s (completed={}/64, origin_hits={}, active_bytes={})",
        completed.load(Ordering::SeqCst),
        hits.load(Ordering::SeqCst),
        pipeline.waf_spool_governor().active_bytes()
    );
    let rss_mib = read_vm_rss_mib();
    let (log_total, sample_non_10m) = {
        let guard = req_log.lock().unwrap();
        let sample: Vec<_> = guard
            .iter()
            .filter(|r| r.3 != ten_mib || r.4)
            .cloned()
            .collect();
        (guard.len(), sample)
    };
    assert_eq!(
        hits.load(Ordering::SeqCst),
        64,
        "unexpected origin requests (total={log_total}, sample_non_10m={sample_non_10m:?})",
    );
    assert_eq!(bytes_seen.load(Ordering::SeqCst), 64 * ten_mib);
    assert_eq!(pipeline.waf_spool_governor().active_bytes(), 0);
    nozdormu_edge_upstream::clear_thread_local_h1_pool();
    origin_task.abort();
    assert!(
        rss_mib <= 280.0,
        "expected VmRSS <= 280 MiB after 64x10 MiB concurrent spools, got {rss_mib:.2} MiB"
    );
}
