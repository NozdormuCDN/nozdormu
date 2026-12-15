//! Regression tests for `nozdormu-edge-proxy` cache FSM:
//! 1. Coalesced concurrent followers on `> 1 MiB` chunked responses without `Content-Length`.
//! 2. Wildcard site (`*.example.com`) multi-chunk follower preserving actual request `Host`.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::too_many_lines)]

use std::convert::Infallible;
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::task::{Context, Poll};
use std::time::Duration;

use bytes::Bytes;
use http::header::{CACHE_CONTROL, CONTENT_RANGE, HOST, RANGE};
use http::{Request, Response, StatusCode};
use http_body_util::BodyExt as _;
use hyper::body::{Body, Frame, Incoming};
use hyper::service::service_fn;
use hyper_util::rt::{TokioExecutor, TokioIo};
use hyper_util::server::conn::auto;
use lers_solver::Http01Responder;
use nozdormu_edge_cache::{
    CacheConfig, CacheEngine, RangeParseResult, X_CACHE_HEADER, parse_byte_range,
};
use nozdormu_edge_proxy::{ConnContext, IngressProtocol, ProxyPipeline, SiteTable};
use nozdormu_edge_upstream::{UpstreamError, UpstreamPoolManager, empty_body};
use nozdormu_proto::{
    CachePolicyConfig, CompressionConfig, EdgeSiteConfig, EdgeUpstreamPoolConfig,
    HealthCheckConfig, IpAclConfig, LbPolicy, SiteId, SiteWafBinding, TenantId, UpstreamEndpoint,
    UpstreamPoolId,
};
use tokio::net::TcpListener;
use tokio::sync::mpsc;

struct ChannelBody(mpsc::Receiver<Result<Frame<Bytes>, Infallible>>);

impl Body for ChannelBody {
    type Data = Bytes;
    type Error = Infallible;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Self::Data>, Self::Error>>> {
        self.0.poll_recv(cx)
    }
}

fn make_pipeline(
    origin_addr: SocketAddr,
    hosts: Vec<String>,
    cache_cfg: CacheConfig,
) -> Arc<ProxyPipeline> {
    let pool_id = UpstreamPoolId::new("origin");
    let upstreams = Arc::new(
        UpstreamPoolManager::from_configs(&[EdgeUpstreamPoolConfig {
            id: pool_id.clone(),
            endpoints: vec![UpstreamEndpoint {
                addr: origin_addr.to_string(),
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
        }])
        .unwrap(),
    );
    let cache = Arc::new(CacheEngine::open(cache_cfg).unwrap());
    let pipeline =
        Arc::new(ProxyPipeline::new(upstreams, Http01Responder::new()).with_cache(cache));
    let site = EdgeSiteConfig {
        id: SiteId::new("site-1"),
        tenant_id: TenantId::new("t-1"),
        hosts,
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
        waf: SiteWafBinding::default(),
        h3_alt_svc: false,
    };
    pipeline.reload_sites(SiteTable::from_sites(&[site]));
    pipeline
}

fn conn_ctx(addr: SocketAddr) -> ConnContext {
    ConnContext {
        client_addr: addr,
        local_addr: addr,
        is_tls: false,
        tls_sni: None,
        protocol: IngressProtocol::Http1,
    }
}

#[tokio::test]
async fn coalesced_followers_stream_all_chunks_of_chunked_gt_1mib_response() {
    // 2.3 MiB deterministic payload delivered without Content-Length (Transfer-Encoding: chunked)
    let total_len = 2 * 1024 * 1024 + 300 * 1024;
    let payload: Bytes = Bytes::from(
        (0..total_len)
            .map(|i| u8::try_from((i * 17 + 3) % 251).unwrap())
            .collect::<Vec<u8>>(),
    );
    let payload_srv = payload.clone();
    let origin_hits = Arc::new(AtomicUsize::new(0));
    let origin_hits_srv = Arc::clone(&origin_hits);

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let origin_addr = listener.local_addr().unwrap();

    tokio::spawn(async move {
        let server = auto::Builder::new(TokioExecutor::new());
        while let Ok((stream, _)) = listener.accept().await {
            let data = payload_srv.clone();
            let hits = Arc::clone(&origin_hits_srv);
            let server = server.clone();
            tokio::spawn(async move {
                let svc = service_fn(move |_req: Request<Incoming>| {
                    let data = data.clone();
                    let hits = Arc::clone(&hits);
                    async move {
                        hits.fetch_add(1, Ordering::SeqCst);
                        let (tx, rx) = mpsc::channel(8);
                        tokio::spawn(async move {
                            // Stream in 256 KiB pieces with small pauses so followers coalesce mid-flight
                            for chunk in data.chunks(256 * 1024) {
                                tokio::time::sleep(Duration::from_millis(12)).await;
                                if tx
                                    .send(Ok(Frame::data(Bytes::copy_from_slice(chunk))))
                                    .await
                                    .is_err()
                                {
                                    break;
                                }
                            }
                        });
                        // Deliberately omit Content-Length -> HTTP/1.1 Transfer-Encoding: chunked
                        Ok::<_, Infallible>(
                            Response::builder()
                                .status(StatusCode::OK)
                                .header(CACHE_CONTROL, "public, max-age=60")
                                .body(ChannelBody(rx))
                                .unwrap(),
                        )
                    }
                });
                let _ = server.serve_connection(TokioIo::new(stream), svc).await;
            });
        }
    });

    let pipeline = make_pipeline(
        origin_addr,
        vec!["chunked.example.com".to_owned()],
        CacheConfig::default(),
    );
    let ctx = conn_ctx("127.0.0.1:40000".parse().unwrap());

    // Launch leader first, let it acquire WritePermit & receive headers, then launch 4 followers
    let p_leader = Arc::clone(&pipeline);
    let ctx_leader = ctx.clone();
    let leader_task = tokio::spawn(async move {
        let req = Request::builder()
            .uri("/big-chunked.bin")
            .header(HOST, "chunked.example.com")
            .body(empty_body())
            .unwrap();
        let resp = p_leader.handle(req, &ctx_leader).await;
        let xcache = resp
            .headers()
            .get(X_CACHE_HEADER)
            .unwrap()
            .to_str()
            .unwrap()
            .to_owned();
        let body = resp.into_body().collect().await.unwrap().to_bytes();
        (xcache, body)
    });

    tokio::time::sleep(Duration::from_millis(25)).await;

    let mut follower_tasks = Vec::new();
    for _ in 0..4 {
        let p = Arc::clone(&pipeline);
        let c = ctx.clone();
        follower_tasks.push(tokio::spawn(async move {
            let req = Request::builder()
                .uri("/big-chunked.bin")
                .header(HOST, "chunked.example.com")
                .body(empty_body())
                .unwrap();
            let resp = p.handle(req, &c).await;
            let xcache = resp
                .headers()
                .get(X_CACHE_HEADER)
                .unwrap()
                .to_str()
                .unwrap()
                .to_owned();
            let body = resp.into_body().collect().await.unwrap().to_bytes();
            (xcache, body)
        }));
    }

    let (leader_xcache, leader_body) = leader_task.await.unwrap();
    assert_eq!(leader_xcache, "MISS");
    assert_eq!(leader_body.len(), total_len);
    assert_eq!(leader_body, payload);

    for f in follower_tasks {
        let (f_xcache, f_body) = f.await.unwrap();
        assert_eq!(f_xcache, "HIT");
        assert_eq!(
            f_body.len(),
            total_len,
            "coalesced follower truncated chunked >1 MiB response"
        );
        assert_eq!(f_body, payload);
    }
    assert_eq!(
        origin_hits.load(Ordering::SeqCst),
        1,
        "all 5 callers must coalesce into 1 upstream request"
    );
}

#[tokio::test]
async fn wildcard_site_multi_chunk_follower_preserves_actual_request_host() {
    // Use 3 x 1 MiB chunks with a tiny L1 budget (1.2 MiB, 1 shard) so chunk 0 & chunk 1 get
    // evicted while chunk 2 is written, forcing the slow follower's `stream_from_watcher` to
    // call `fetch_chunk_with_permit` against origin and verify `Host: media.example.com`!
    let total_len = 2 * 1024 * 1024 + 256 * 1024;
    let payload: Bytes = Bytes::from(
        (0..total_len)
            .map(|i| u8::try_from((i * 11 + 5) % 251).unwrap())
            .collect::<Vec<u8>>(),
    );
    let payload_srv = payload.clone();
    let seen_bad_host = Arc::new(AtomicUsize::new(0));
    let range_hits = Arc::new(AtomicUsize::new(0));
    let seen_bad_host_srv = Arc::clone(&seen_bad_host);
    let range_hits_srv = Arc::clone(&range_hits);

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let origin_addr = listener.local_addr().unwrap();

    tokio::spawn(async move {
        let server = auto::Builder::new(TokioExecutor::new());
        while let Ok((stream, _)) = listener.accept().await {
            let data = payload_srv.clone();
            let bad_host = Arc::clone(&seen_bad_host_srv);
            let r_hits = Arc::clone(&range_hits_srv);
            let server = server.clone();
            tokio::spawn(async move {
                let svc = service_fn(move |req: Request<Incoming>| {
                    let data = data.clone();
                    let bad_host = Arc::clone(&bad_host);
                    let r_hits = Arc::clone(&r_hits);
                    async move {
                        let host_hdr = req
                            .headers()
                            .get(HOST)
                            .and_then(|v| v.to_str().ok())
                            .unwrap_or("");
                        if host_hdr != "media.example.com" {
                            bad_host.fetch_add(1, Ordering::SeqCst);
                            return Ok::<_, Infallible>(
                                Response::builder()
                                    .status(StatusCode::BAD_REQUEST)
                                    .body(ChannelBody({
                                        let (tx, rx) = mpsc::channel(1);
                                        let _ = tx.try_send(Ok(Frame::data(Bytes::from_static(
                                            b"wrong host",
                                        ))));
                                        rx
                                    }))
                                    .unwrap(),
                            );
                        }

                        let len_u64 = u64::try_from(data.len()).unwrap();
                        if let Some(raw_range) =
                            req.headers().get(RANGE).and_then(|v| v.to_str().ok())
                            && let RangeParseResult::Satisfiable(br) =
                                parse_byte_range(raw_range, len_u64)
                        {
                            r_hits.fetch_add(1, Ordering::SeqCst);
                            let s = usize::try_from(br.start).unwrap();
                            let e = usize::try_from(br.end + 1).unwrap();
                            let slice = data.slice(s..e);
                            let (tx, rx) = mpsc::channel(2);
                            let _ = tx.try_send(Ok(Frame::data(slice)));
                            return Ok::<_, Infallible>(
                                Response::builder()
                                    .status(StatusCode::PARTIAL_CONTENT)
                                    .header(CACHE_CONTROL, "max-age=60")
                                    .header(
                                        CONTENT_RANGE,
                                        format!("bytes {}-{}/{len_u64}", br.start, br.end),
                                    )
                                    .body(ChannelBody(rx))
                                    .unwrap(),
                            );
                        }

                        let (tx, rx) = mpsc::channel(8);
                        tokio::spawn(async move {
                            for chunk in data.chunks(512 * 1024) {
                                tokio::time::sleep(Duration::from_millis(15)).await;
                                if tx
                                    .send(Ok(Frame::data(Bytes::copy_from_slice(chunk))))
                                    .await
                                    .is_err()
                                {
                                    break;
                                }
                            }
                        });
                        Ok::<_, Infallible>(
                            Response::builder()
                                .status(StatusCode::OK)
                                .header(CACHE_CONTROL, "max-age=60")
                                .body(ChannelBody(rx))
                                .unwrap(),
                        )
                    }
                });
                let _ = server.serve_connection(TokioIo::new(stream), svc).await;
            });
        }
    });

    let pipeline = make_pipeline(
        origin_addr,
        vec!["*.example.com".to_owned()],
        CacheConfig {
            shards: 1,
            l1_max_bytes: 1_200_000,
            l1_max_entries: 16,
            ..Default::default()
        },
    );
    let ctx = conn_ctx("127.0.0.1:40001".parse().unwrap());

    // Leader starts streaming first
    let p_leader = Arc::clone(&pipeline);
    let ctx_leader = ctx.clone();
    let leader_task = tokio::spawn(async move {
        let req = Request::builder()
            .uri("/asset.bin")
            .header(HOST, "media.example.com")
            .body(empty_body())
            .unwrap();
        let resp = p_leader.handle(req, &ctx_leader).await;
        resp.into_body().collect().await.unwrap().to_bytes()
    });

    // Give leader time to publish headers, then attach slow follower that pauses on chunk 0
    tokio::time::sleep(Duration::from_millis(20)).await;
    let req_follower = Request::builder()
        .uri("/asset.bin")
        .header(HOST, "media.example.com")
        .body(empty_body())
        .unwrap();
    let follower_resp = pipeline.handle(req_follower, &ctx).await;
    assert_eq!(follower_resp.status(), StatusCode::OK);

    // Wait for leader to finish streaming all 3 chunks (evicting chunk 1 from tiny L1!)
    let leader_bytes = leader_task.await.unwrap();
    assert_eq!(leader_bytes, payload);

    // Now drain slow follower -> must re-fetch evicted chunk(s) using `Host: media.example.com`!
    let mut follower_out = Vec::new();
    let mut follower_body = follower_resp.into_body();
    while let Some(frame_res) = follower_body.frame().await {
        let frame = frame_res.expect("follower stream must not fail");
        if let Some(data) = frame.data_ref() {
            follower_out.extend_from_slice(data);
        }
    }
    assert_eq!(Bytes::from(follower_out), payload);
    assert_eq!(
        seen_bad_host.load(Ordering::SeqCst),
        0,
        "wildcard site must send actual request Host, never `*.example.com`"
    );
    assert!(
        range_hits.load(Ordering::SeqCst) >= 1,
        "expected evicted chunk re-fetch via fetch_chunk_with_permit"
    );
}

#[tokio::test]
async fn cold_out_of_bounds_range_when_origin_ignores_range_returns_416_and_caches_body() {
    let payload = Bytes::from(vec![b'R'; 100]);
    let payload_srv = payload.clone();
    let origin_hits = Arc::new(AtomicUsize::new(0));
    let origin_hits_srv = Arc::clone(&origin_hits);

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let origin_addr = listener.local_addr().unwrap();

    tokio::spawn(async move {
        let server = auto::Builder::new(TokioExecutor::new());
        while let Ok((stream, _)) = listener.accept().await {
            let data = payload_srv.clone();
            let hits = Arc::clone(&origin_hits_srv);
            let server = server.clone();
            tokio::spawn(async move {
                let svc = service_fn(move |_req: Request<Incoming>| {
                    let data = data.clone();
                    let hits = Arc::clone(&hits);
                    async move {
                        hits.fetch_add(1, Ordering::SeqCst);
                        // Origin ignores `Range` and always returns 200 OK with 100 bytes
                        let (tx, rx) = mpsc::channel(2);
                        let _ = tx.try_send(Ok(Frame::data(data.clone())));
                        Ok::<_, Infallible>(
                            Response::builder()
                                .status(StatusCode::OK)
                                .header(CACHE_CONTROL, "public, max-age=60")
                                .body(ChannelBody(rx))
                                .unwrap(),
                        )
                    }
                });
                let _ = server.serve_connection(TokioIo::new(stream), svc).await;
            });
        }
    });

    let pipeline = make_pipeline(
        origin_addr,
        vec!["range416.example.com".to_owned()],
        CacheConfig::default(),
    );
    let ctx = conn_ctx("127.0.0.1:40002".parse().unwrap());

    // 1. Cold miss with out-of-bounds Range: bytes=9999999- -> 416 Range Not Satisfiable
    let req_416 = Request::builder()
        .uri("/small.txt")
        .header(HOST, "range416.example.com")
        .header(RANGE, "bytes=9999999-")
        .body(empty_body())
        .unwrap();
    let resp_416 = pipeline.handle(req_416, &ctx).await;
    assert_eq!(resp_416.status(), StatusCode::RANGE_NOT_SATISFIABLE);
    assert_eq!(
        resp_416
            .headers()
            .get(CONTENT_RANGE)
            .and_then(|v| v.to_str().ok()),
        Some("bytes */100")
    );
    assert_eq!(origin_hits.load(Ordering::SeqCst), 1);

    // 2. Subsequent full GET hits cache with 200 OK and zero additional origin requests!
    let req_full = Request::builder()
        .uri("/small.txt")
        .header(HOST, "range416.example.com")
        .body(empty_body())
        .unwrap();
    let resp_full = pipeline.handle(req_full, &ctx).await;
    assert_eq!(resp_full.status(), StatusCode::OK);
    assert_eq!(
        resp_full
            .headers()
            .get(X_CACHE_HEADER)
            .and_then(|v| v.to_str().ok()),
        Some("HIT")
    );
    let body_full = resp_full.into_body().collect().await.unwrap().to_bytes();
    assert_eq!(body_full, payload);
    assert_eq!(origin_hits.load(Ordering::SeqCst), 1);
}

// Reference `UpstreamError` to verify error type compatibility in test assertions.
const _: fn() = || {
    let _ = std::mem::size_of::<UpstreamError>();
};
