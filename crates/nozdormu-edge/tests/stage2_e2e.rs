//! Stage 2 end-to-end cache integration tests for `nozdormu-edge`.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::too_many_lines,
    clippy::similar_names
)]

use std::convert::Infallible;
use std::fs;
use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::time::Duration;

use bytes::Bytes;
use http::header::{
    ACCEPT_ENCODING, CACHE_CONTROL, CONTENT_LENGTH, CONTENT_RANGE, COOKIE, ETAG, HOST,
    IF_NONE_MATCH, RANGE, SET_COOKIE, VARY,
};
use http::{Request, Response, StatusCode};
use http_body_util::{BodyExt as _, Empty, Full, StreamBody};
use hyper::body::{Frame, Incoming};
use hyper::client::conn::http1;
use hyper::service::service_fn;
use hyper_util::rt::{TokioExecutor, TokioIo};
use hyper_util::server::conn::auto;
use nozdormu_edge::{
    EdgeConfig, EdgeMode, EdgeRuntime, ListenersConfig, StandaloneCacheConfig,
    StandaloneHealthCheckConfig, StandaloneLbPolicy, StandaloneSiteCachePolicy,
    StandaloneSiteConfig, StandaloneUpstreamConfig, UpstreamEndpointConfig,
};
use nozdormu_edge_cache::{CACHE_TAG_HEADER, RangeParseResult, X_CACHE_HEADER, parse_byte_range};
use nozdormu_proto::{PrefetchRequest, PurgeKind, PurgeMode, PurgeRequest, SiteId};
use tempfile::TempDir;
use tokio::io::AsyncReadExt;
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{Notify, mpsc};

async fn send_h1(
    addr: SocketAddr,
    req: Request<Empty<Bytes>>,
) -> (StatusCode, http::HeaderMap, Bytes) {
    let tcp = TcpStream::connect(addr).await.unwrap();
    let (mut sender, conn) = http1::handshake(TokioIo::new(tcp)).await.unwrap();
    tokio::spawn(async move {
        let _ = conn.await;
    });
    let resp = sender.send_request(req).await.unwrap();
    let status = resp.status();
    let headers = resp.headers().clone();
    let body = resp.into_body().collect().await.unwrap().to_bytes();
    (status, headers, body)
}

fn base_edge_config(
    origin_addr: SocketAddr,
    cache_cfg: StandaloneCacheConfig,
    site_policy: StandaloneSiteCachePolicy,
) -> EdgeConfig {
    EdgeConfig {
        mode: EdgeMode::Standalone,
        workers: Some(2),
        drain_timeout_secs: 5,
        reuse_port: true,
        listeners_per_addr: 1,
        log_level: "warn".to_owned(),
        listeners: ListenersConfig {
            http: vec!["127.0.0.1:0".parse().unwrap()],
            https: vec![],
        },
        cache: cache_cfg,
        upstreams: vec![StandaloneUpstreamConfig {
            id: "origin".to_owned(),
            endpoints: vec![UpstreamEndpointConfig {
                addr: origin_addr.to_string(),
                weight: 1,
                tls: false,
            }],
            lb_policy: StandaloneLbPolicy::P2cEwma,
            health_check: StandaloneHealthCheckConfig {
                enabled: false,
                ..Default::default()
            },
            origin_sni: None,
            origin_mtls: None,
            pqc_strict: false,
        }],
        sites: vec![StandaloneSiteConfig {
            id: "cache-site".to_owned(),
            hosts: vec!["cache.example.com".to_owned()],
            upstream_pool: "origin".to_owned(),
            origin_shield: None,
            h3_alt_svc: false,
            cache_policy: Some(site_policy),
        }],
        ..Default::default()
    }
}

#[tokio::test]
async fn twenty_concurrent_readers_singleflight_and_dangling_recovery() {
    let hits = Arc::new(AtomicUsize::new(0));
    let hits_srv = Arc::clone(&hits);
    let slow_started = Arc::new(Notify::new());
    let slow_started_srv = Arc::clone(&slow_started);

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let origin_addr = listener.local_addr().unwrap();

    tokio::spawn(async move {
        let server = auto::Builder::new(TokioExecutor::new());
        while let Ok((stream, _)) = listener.accept().await {
            let hits = Arc::clone(&hits_srv);
            let slow_started = Arc::clone(&slow_started_srv);
            let server = server.clone();
            tokio::spawn(async move {
                let svc = service_fn(move |req: Request<Incoming>| {
                    let hits = Arc::clone(&hits);
                    let slow_started = Arc::clone(&slow_started);
                    async move {
                        let count = hits.fetch_add(1, Ordering::SeqCst) + 1;
                        if req.uri().path() == "/singleflight" {
                            tokio::time::sleep(Duration::from_millis(80)).await;
                            let body = Bytes::from(format!("payload-{count}"));
                            return Ok::<_, Infallible>(
                                Response::builder()
                                    .status(StatusCode::OK)
                                    .header(CACHE_CONTROL, "public, max-age=60")
                                    .header(CONTENT_LENGTH, body.len())
                                    .body(Full::new(body).map_err(|never| match never {}).boxed())
                                    .unwrap(),
                            );
                        }

                        // /dangling-stream: send part 1 immediately, pause before part 2
                        let (tx, rx) = mpsc::channel::<Result<Frame<Bytes>, Infallible>>(4);
                        slow_started.notify_one();
                        tokio::spawn(async move {
                            let _ = tx
                                .send(Ok(Frame::data(Bytes::from_static(b"chunk-a-"))))
                                .await;
                            tokio::time::sleep(Duration::from_millis(80)).await;
                            let _ = tx
                                .send(Ok(Frame::data(Bytes::from(format!("chunk-b-{count}")))))
                                .await;
                        });
                        let stream_body = StreamBody::new(tokio_stream_like(rx)).boxed();
                        Ok::<_, Infallible>(
                            Response::builder()
                                .status(StatusCode::OK)
                                .header(CACHE_CONTROL, "public, max-age=60")
                                .body(stream_body)
                                .unwrap(),
                        )
                    }
                });
                let _ = server.serve_connection(TokioIo::new(stream), svc).await;
            });
        }
    });

    let cfg = base_edge_config(
        origin_addr,
        StandaloneCacheConfig::default(),
        StandaloneSiteCachePolicy::default(),
    );
    let handle = EdgeRuntime::start(&cfg).unwrap();
    let edge_addr = handle.http_addrs()[0];

    // 1. 20 concurrent readers hit cold /singleflight -> only 1 origin request!
    let mut tasks = Vec::with_capacity(20);
    for _ in 0..20 {
        tasks.push(tokio::spawn(async move {
            let req = Request::builder()
                .uri("/singleflight")
                .header(HOST, "cache.example.com")
                .body(Empty::<Bytes>::new())
                .unwrap();
            send_h1(edge_addr, req).await
        }));
    }

    let mut miss_count = 0usize;
    let mut hit_count = 0usize;
    for t in tasks {
        let (status, hdrs, body) = t.await.unwrap();
        assert_eq!(status, StatusCode::OK);
        assert_eq!(body.as_ref(), b"payload-1");
        match hdrs.get(X_CACHE_HEADER).and_then(|v| v.to_str().ok()) {
            Some("MISS") => miss_count += 1,
            Some("HIT") => hit_count += 1,
            other => panic!("unexpected X-Cache: {other:?}"),
        }
    }
    assert_eq!(
        hits.load(Ordering::SeqCst),
        1,
        "20 concurrent readers must coalesce to 1 origin request"
    );
    assert_eq!(miss_count, 1);
    assert_eq!(hit_count, 19);

    // Subsequent 21st request also hits cache without contacting origin
    let (status, hdrs, body) = send_h1(
        edge_addr,
        Request::builder()
            .uri("/singleflight")
            .header(HOST, "cache.example.com")
            .body(Empty::<Bytes>::new())
            .unwrap(),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body.as_ref(), b"payload-1");
    assert_eq!(hdrs.get(X_CACHE_HEADER).unwrap(), "HIT");
    assert_eq!(hits.load(Ordering::SeqCst), 1);

    // 2. Dangling self-healing: leader disconnects mid-stream while waiter recovers
    hits.store(0, Ordering::SeqCst);
    let mut leader_tcp = TcpStream::connect(edge_addr).await.unwrap();
    let req_bytes =
        b"GET /dangling-stream HTTP/1.1\r\nHost: cache.example.com\r\nConnection: close\r\n\r\n";
    tokio::io::AsyncWriteExt::write_all(&mut leader_tcp, req_bytes)
        .await
        .unwrap();

    // Wait until origin begins streaming to leader, read partial bytes, then drop leader TCP!
    slow_started.notified().await;
    let mut buf = [0u8; 256];
    let _ = leader_tcp.read(&mut buf).await;

    // Launch follower right before dropping leader TCP
    let follower = tokio::spawn(async move {
        let req = Request::builder()
            .uri("/dangling-stream")
            .header(HOST, "cache.example.com")
            .body(Empty::<Bytes>::new())
            .unwrap();
        send_h1(edge_addr, req).await
    });
    tokio::time::sleep(Duration::from_millis(15)).await;
    drop(leader_tcp);

    let (status, _hdrs, body) = follower.await.unwrap();
    assert_eq!(status, StatusCode::OK);
    let text = String::from_utf8(body.to_vec()).unwrap();
    assert!(
        text.starts_with("chunk-a-chunk-b-"),
        "unexpected body: {text}"
    );

    handle.shutdown().await;
}

/// Minimal `futures::Stream` adapter over `tokio::sync::mpsc::Receiver` for origin streaming test.
struct ReceiverStream<T>(mpsc::Receiver<T>);

fn tokio_stream_like<T>(rx: mpsc::Receiver<T>) -> ReceiverStream<T> {
    ReceiverStream(rx)
}

impl<T> futures_util::Stream for ReceiverStream<T> {
    type Item = T;

    fn poll_next(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<Option<Self::Item>> {
        self.0.poll_recv(cx)
    }
}

#[tokio::test]
async fn vary_uncacheable_predictor_and_bypass_cookies_e2e() {
    let hits = Arc::new(AtomicUsize::new(0));
    let hits_srv = Arc::clone(&hits);
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let origin_addr = listener.local_addr().unwrap();

    tokio::spawn(async move {
        let server = auto::Builder::new(TokioExecutor::new());
        while let Ok((stream, _)) = listener.accept().await {
            let hits = Arc::clone(&hits_srv);
            let server = server.clone();
            tokio::spawn(async move {
                let svc = service_fn(move |req: Request<Incoming>| {
                    let hits = Arc::clone(&hits);
                    async move {
                        let c = hits.fetch_add(1, Ordering::SeqCst) + 1;
                        match req.uri().path() {
                            "/vary" => {
                                let enc = req
                                    .headers()
                                    .get(ACCEPT_ENCODING)
                                    .and_then(|v| v.to_str().ok())
                                    .unwrap_or("identity")
                                    .to_owned();
                                Ok::<_, Infallible>(
                                    Response::builder()
                                        .status(StatusCode::OK)
                                        .header(VARY, "Accept-Encoding")
                                        .header(CACHE_CONTROL, "max-age=60")
                                        .body(Full::new(Bytes::from(format!("enc={enc}|hit={c}"))))
                                        .unwrap(),
                                )
                            }
                            "/dynamic" => Ok::<_, Infallible>(
                                Response::builder()
                                    .status(StatusCode::OK)
                                    .header(CACHE_CONTROL, "no-store")
                                    .header(SET_COOKIE, "sid=123; Path=/")
                                    .body(Full::new(Bytes::from(format!("dyn={c}"))))
                                    .unwrap(),
                            ),
                            _ => Ok::<_, Infallible>(
                                Response::builder()
                                    .status(StatusCode::OK)
                                    .header(CACHE_CONTROL, "max-age=60")
                                    .body(Full::new(Bytes::from(format!("ok={c}"))))
                                    .unwrap(),
                            ),
                        }
                    }
                });
                let _ = server.serve_connection(TokioIo::new(stream), svc).await;
            });
        }
    });

    let cfg = base_edge_config(
        origin_addr,
        StandaloneCacheConfig::default(),
        StandaloneSiteCachePolicy {
            bypass_cookies: vec!["session".to_owned()],
            ..Default::default()
        },
    );
    let handle = EdgeRuntime::start(&cfg).unwrap();
    let edge_addr = handle.http_addrs()[0];

    // 1. Two-phase Vary: br vs gzip
    let (st, hdrs, body) = send_h1(
        edge_addr,
        Request::builder()
            .uri("/vary")
            .header(HOST, "cache.example.com")
            .header(ACCEPT_ENCODING, "br")
            .body(Empty::<Bytes>::new())
            .unwrap(),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(hdrs.get(X_CACHE_HEADER).unwrap(), "MISS");
    assert_eq!(body.as_ref(), b"enc=br|hit=1");

    let (st, hdrs, body) = send_h1(
        edge_addr,
        Request::builder()
            .uri("/vary")
            .header(HOST, "cache.example.com")
            .header(ACCEPT_ENCODING, "gzip")
            .body(Empty::<Bytes>::new())
            .unwrap(),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(hdrs.get(X_CACHE_HEADER).unwrap(), "MISS");
    assert_eq!(body.as_ref(), b"enc=gzip|hit=2");

    // Both variants now hit independently!
    let (_st, hdrs, body) = send_h1(
        edge_addr,
        Request::builder()
            .uri("/vary")
            .header(HOST, "cache.example.com")
            .header(ACCEPT_ENCODING, "br")
            .body(Empty::<Bytes>::new())
            .unwrap(),
    )
    .await;
    assert_eq!(hdrs.get(X_CACHE_HEADER).unwrap(), "HIT");
    assert_eq!(body.as_ref(), b"enc=br|hit=1");

    // 2. UncacheablePredictor: first request learns no-store/Set-Cookie -> second bypasses lock
    let (_st, hdrs, body) = send_h1(
        edge_addr,
        Request::builder()
            .uri("/dynamic")
            .header(HOST, "cache.example.com")
            .body(Empty::<Bytes>::new())
            .unwrap(),
    )
    .await;
    assert_eq!(hdrs.get(X_CACHE_HEADER).unwrap(), "BYPASS");
    assert_eq!(body.as_ref(), b"dyn=3");

    let (_st, hdrs, body) = send_h1(
        edge_addr,
        Request::builder()
            .uri("/dynamic")
            .header(HOST, "cache.example.com")
            .body(Empty::<Bytes>::new())
            .unwrap(),
    )
    .await;
    assert_eq!(hdrs.get(X_CACHE_HEADER).unwrap(), "BYPASS");
    assert_eq!(body.as_ref(), b"dyn=4");

    // 3. bypass_cookies
    let (_st, hdrs, _) = send_h1(
        edge_addr,
        Request::builder()
            .uri("/static")
            .header(HOST, "cache.example.com")
            .header(COOKIE, "session=xyz")
            .body(Empty::<Bytes>::new())
            .unwrap(),
    )
    .await;
    assert_eq!(hdrs.get(X_CACHE_HEADER).unwrap(), "BYPASS");

    handle.shutdown().await;
}

#[tokio::test]
async fn aligned_206_range_fetch_and_multi_chunk_assembly_e2e() {
    // Build a deterministic 2.5 MiB payload so it spans 3 x 1 MiB chunks!
    let total_len = 2 * 1024 * 1024 + 512 * 1024;
    let payload: Bytes = Bytes::from(
        (0..total_len)
            .map(|i| u8::try_from((i * 13 + 7) % 251).unwrap())
            .collect::<Vec<u8>>(),
    );
    let payload_srv = payload.clone();
    let origin_range_requests = Arc::new(AtomicUsize::new(0));
    let origin_req_srv = Arc::clone(&origin_range_requests);

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let origin_addr = listener.local_addr().unwrap();

    tokio::spawn(async move {
        let server = auto::Builder::new(TokioExecutor::new());
        while let Ok((stream, _)) = listener.accept().await {
            let data = payload_srv.clone();
            let req_cnt = Arc::clone(&origin_req_srv);
            let server = server.clone();
            tokio::spawn(async move {
                let svc = service_fn(move |req: Request<Incoming>| {
                    let data = data.clone();
                    let req_cnt = Arc::clone(&req_cnt);
                    async move {
                        req_cnt.fetch_add(1, Ordering::SeqCst);
                        let len_u64 = u64::try_from(data.len()).unwrap();
                        if let Some(raw_range) =
                            req.headers().get(RANGE).and_then(|v| v.to_str().ok())
                        {
                            match parse_byte_range(raw_range, len_u64) {
                                RangeParseResult::Satisfiable(br) => {
                                    let s = usize::try_from(br.start).unwrap();
                                    let e = usize::try_from(br.end + 1).unwrap();
                                    let slice = data.slice(s..e);
                                    return Ok::<_, Infallible>(
                                        Response::builder()
                                            .status(StatusCode::PARTIAL_CONTENT)
                                            .header(CACHE_CONTROL, "max-age=60")
                                            .header(
                                                CONTENT_RANGE,
                                                format!("bytes {}-{}/{len_u64}", br.start, br.end),
                                            )
                                            .header(CONTENT_LENGTH, slice.len())
                                            .body(Full::new(slice))
                                            .unwrap(),
                                    );
                                }
                                RangeParseResult::Unsatisfiable => {
                                    return Ok::<_, Infallible>(
                                        Response::builder()
                                            .status(StatusCode::RANGE_NOT_SATISFIABLE)
                                            .header(CONTENT_RANGE, format!("bytes */{len_u64}"))
                                            .body(Full::new(Bytes::new()))
                                            .unwrap(),
                                    );
                                }
                                RangeParseResult::None => {}
                            }
                        }
                        Ok::<_, Infallible>(
                            Response::builder()
                                .status(StatusCode::OK)
                                .header(CACHE_CONTROL, "max-age=60")
                                .header(CONTENT_LENGTH, data.len())
                                .body(Full::new(data))
                                .unwrap(),
                        )
                    }
                });
                let _ = server.serve_connection(TokioIo::new(stream), svc).await;
            });
        }
    });

    let cfg = base_edge_config(
        origin_addr,
        StandaloneCacheConfig::default(),
        StandaloneSiteCachePolicy::default(),
    );
    let handle = EdgeRuntime::start(&cfg).unwrap();
    let edge_addr = handle.http_addrs()[0];

    // 1. Cold range inside chunk 0 -> fetches aligned 1 MiB chunk 0 once (MISS)
    let (st, hdrs, body) = send_h1(
        edge_addr,
        Request::builder()
            .uri("/video.mp4")
            .header(HOST, "cache.example.com")
            .header(RANGE, "bytes=100-299")
            .body(Empty::<Bytes>::new())
            .unwrap(),
    )
    .await;
    assert_eq!(st, StatusCode::PARTIAL_CONTENT);
    assert_eq!(
        hdrs.get(CONTENT_RANGE).unwrap().to_str().unwrap(),
        format!("bytes 100-299/{total_len}")
    );
    assert_eq!(body.as_ref(), &payload[100..300]);
    assert_eq!(origin_range_requests.load(Ordering::SeqCst), 1);

    // 2. Another range inside chunk 0 -> ZERO origin requests! (HIT)
    let (st, hdrs, body) = send_h1(
        edge_addr,
        Request::builder()
            .uri("/video.mp4")
            .header(HOST, "cache.example.com")
            .header(RANGE, "bytes=5000-5499")
            .body(Empty::<Bytes>::new())
            .unwrap(),
    )
    .await;
    assert_eq!(st, StatusCode::PARTIAL_CONTENT);
    assert_eq!(hdrs.get(X_CACHE_HEADER).unwrap(), "HIT");
    assert_eq!(body.as_ref(), &payload[5000..5500]);
    assert_eq!(origin_range_requests.load(Ordering::SeqCst), 1);

    // 3. Range straddling chunk 0 -> chunk 1 boundary -> fetches ONLY chunk 1!
    let (st, hdrs, body) = send_h1(
        edge_addr,
        Request::builder()
            .uri("/video.mp4")
            .header(HOST, "cache.example.com")
            .header(RANGE, "bytes=1048500-1048700")
            .body(Empty::<Bytes>::new())
            .unwrap(),
    )
    .await;
    assert_eq!(st, StatusCode::PARTIAL_CONTENT);
    assert_eq!(
        hdrs.get(CONTENT_RANGE).unwrap().to_str().unwrap(),
        format!("bytes 1048500-1048700/{total_len}")
    );
    assert_eq!(body.as_ref(), &payload[1_048_500..1_048_701]);
    assert_eq!(origin_range_requests.load(Ordering::SeqCst), 2);

    // 4. Out-of-bounds range -> 416 Range Not Satisfiable
    let (st, hdrs, _) = send_h1(
        edge_addr,
        Request::builder()
            .uri("/video.mp4")
            .header(HOST, "cache.example.com")
            .header(RANGE, "bytes=99999999-")
            .body(Empty::<Bytes>::new())
            .unwrap(),
    )
    .await;
    assert_eq!(st, StatusCode::RANGE_NOT_SATISFIABLE);
    assert_eq!(
        hdrs.get(CONTENT_RANGE).unwrap().to_str().unwrap(),
        format!("bytes */{total_len}")
    );

    handle.shutdown().await;
}

#[tokio::test]
async fn l2_nvme_graceful_drain_checkpoint_and_corrupt_shard_recovery_e2e() {
    let cache_dir = TempDir::new().unwrap();
    let origin_hits = Arc::new(AtomicUsize::new(0));
    let origin_hits_srv = Arc::clone(&origin_hits);

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let origin_addr = listener.local_addr().unwrap();

    tokio::spawn(async move {
        let server = auto::Builder::new(TokioExecutor::new());
        while let Ok((stream, _)) = listener.accept().await {
            let hits = Arc::clone(&origin_hits_srv);
            let server = server.clone();
            tokio::spawn(async move {
                let svc = service_fn(move |req: Request<Incoming>| {
                    let hits = Arc::clone(&hits);
                    async move {
                        hits.fetch_add(1, Ordering::SeqCst);
                        let path = req.uri().path().to_owned();
                        Ok::<_, Infallible>(
                            Response::builder()
                                .status(StatusCode::OK)
                                .header(CACHE_CONTROL, "max-age=300")
                                .body(Full::new(Bytes::from(format!("disk:{path}"))))
                                .unwrap(),
                        )
                    }
                });
                let _ = server.serve_connection(TokioIo::new(stream), svc).await;
            });
        }
    });

    let cfg = base_edge_config(
        origin_addr,
        StandaloneCacheConfig {
            enabled: true,
            cache_dir: Some(cache_dir.path().to_path_buf()),
            shards: 4,
            l2_region_size_bytes: 64 * 1024,
            l2_max_total_bytes: 2 * 1024 * 1024,
            l2_write_buffer_bytes: 4096,
            l2_admit_always: true,
            ..Default::default()
        },
        StandaloneSiteCachePolicy::default(),
    );

    // Run 1: Populate 24 items across all 4 shards and shut down (Graceful Drain flushes L2 + checkpoints)
    let urls: Vec<String> = (0..24).map(|i| format!("/item/{i}")).collect();
    {
        let handle = EdgeRuntime::start(&cfg).unwrap();
        let edge_addr = handle.http_addrs()[0];
        for url in &urls {
            let (st, hdrs, _) = send_h1(
                edge_addr,
                Request::builder()
                    .uri(url.as_str())
                    .header(HOST, "cache.example.com")
                    .body(Empty::<Bytes>::new())
                    .unwrap(),
            )
            .await;
            assert_eq!(st, StatusCode::OK);
            assert_eq!(hdrs.get(X_CACHE_HEADER).unwrap(), "MISS");
        }
        handle.shutdown().await;
    }
    assert_eq!(origin_hits.load(Ordering::SeqCst), 24);

    // Corrupt ONLY shard 0 checkpoint on disk!
    let ckpt0 = cache_dir.path().join("checkpoints/shard_0000.ckpt");
    let mut raw = fs::read(&ckpt0).unwrap();
    let end = raw.len() - 1;
    raw[end] ^= 0x55;
    fs::write(&ckpt0, &raw).unwrap();

    // Run 2: Restart EdgeRuntime against same cache_dir
    origin_hits.store(0, Ordering::SeqCst);
    let handle2 = EdgeRuntime::start(&cfg).unwrap();
    let report = handle2.cache().l2_recovery_report().unwrap();
    assert_eq!(report.degraded_shards, 1);
    assert_eq!(report.healthy_shards, 3);

    let edge_addr2 = handle2.http_addrs()[0];
    let mut disk_hits = 0usize;
    let mut degraded_misses = 0usize;
    for url in &urls {
        let (st, hdrs, body) = send_h1(
            edge_addr2,
            Request::builder()
                .uri(url.as_str())
                .header(HOST, "cache.example.com")
                .body(Empty::<Bytes>::new())
                .unwrap(),
        )
        .await;
        assert_eq!(st, StatusCode::OK);
        assert_eq!(body.as_ref(), format!("disk:{url}").as_bytes());
        match hdrs.get(X_CACHE_HEADER).unwrap().to_str().unwrap() {
            "HIT" => disk_hits += 1,
            "MISS" => degraded_misses += 1,
            other => panic!("unexpected X-Cache: {other}"),
        }
    }
    assert!(
        disk_hits >= 12,
        "healthy shards must serve from L2 disk (disk_hits={disk_hits})"
    );
    assert!(
        degraded_misses > 0,
        "corrupt shard 0 entries must miss cleanly"
    );
    assert_eq!(origin_hits.load(Ordering::SeqCst), degraded_misses);

    handle2.shutdown().await;
}

#[tokio::test]
async fn purge_delete_expire_304_revival_swr_sie_and_prefetch_e2e() {
    let origin_hits = Arc::new(AtomicUsize::new(0));
    let origin_hits_srv = Arc::clone(&origin_hits);
    let return_503 = Arc::new(AtomicBool::new(false));
    let return_503_srv = Arc::clone(&return_503);
    let version = Arc::new(AtomicUsize::new(1));
    let version_srv = Arc::clone(&version);

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let origin_addr = listener.local_addr().unwrap();

    tokio::spawn(async move {
        let server = auto::Builder::new(TokioExecutor::new());
        while let Ok((stream, _)) = listener.accept().await {
            let hits = Arc::clone(&origin_hits_srv);
            let fail_flag = Arc::clone(&return_503_srv);
            let ver = Arc::clone(&version_srv);
            let server = server.clone();
            tokio::spawn(async move {
                let svc = service_fn(move |req: Request<Incoming>| {
                    let hits = Arc::clone(&hits);
                    let fail_flag = Arc::clone(&fail_flag);
                    let ver = Arc::clone(&ver);
                    async move {
                        hits.fetch_add(1, Ordering::SeqCst);
                        if fail_flag.load(Ordering::SeqCst) {
                            return Ok::<_, Infallible>(
                                Response::builder()
                                    .status(StatusCode::SERVICE_UNAVAILABLE)
                                    .body(Full::new(Bytes::from_static(b"origin down")))
                                    .unwrap(),
                            );
                        }
                        let v = ver.load(Ordering::SeqCst);
                        let current_etag = format!("\"v{v}\"");
                        if req
                            .headers()
                            .get(IF_NONE_MATCH)
                            .and_then(|val| val.to_str().ok())
                            == Some(current_etag.as_str())
                        {
                            return Ok::<_, Infallible>(
                                Response::builder()
                                    .status(StatusCode::NOT_MODIFIED)
                                    .header(ETAG, current_etag)
                                    .header(CACHE_CONTROL, "max-age=60")
                                    .body(Full::new(Bytes::new()))
                                    .unwrap(),
                            );
                        }
                        let path = req.uri().path().to_owned();
                        let cc = if path == "/swr" {
                            "max-age=1, stale-while-revalidate=30"
                        } else if path == "/sie" {
                            "max-age=1, stale-if-error=30"
                        } else {
                            "max-age=60"
                        };
                        Ok::<_, Infallible>(
                            Response::builder()
                                .status(StatusCode::OK)
                                .header(ETAG, format!("\"v{v}\""))
                                .header(CACHE_TAG_HEADER, "assets, js")
                                .header(CACHE_CONTROL, cc)
                                .body(Full::new(Bytes::from(format!("body:{path}:v{v}"))))
                                .unwrap(),
                        )
                    }
                });
                let _ = server.serve_connection(TokioIo::new(stream), svc).await;
            });
        }
    });

    let cfg = base_edge_config(
        origin_addr,
        StandaloneCacheConfig::default(),
        StandaloneSiteCachePolicy::default(),
    );
    let handle = EdgeRuntime::start(&cfg).unwrap();
    let edge_addr = handle.http_addrs()[0];

    // 1. Purge::Expire + 304 Not Modified in-place revival
    let (st, hdrs, body) = send_h1(
        edge_addr,
        Request::builder()
            .uri("/assets/app.js")
            .header(HOST, "cache.example.com")
            .body(Empty::<Bytes>::new())
            .unwrap(),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(hdrs.get(X_CACHE_HEADER).unwrap(), "MISS");
    assert_eq!(body.as_ref(), b"body:/assets/app.js:v1");

    handle.cache().apply_purge(&PurgeRequest {
        id: 1,
        site_id: SiteId::new("cache-site"),
        kind: PurgeKind::CacheTag("js".to_owned()),
        mode: PurgeMode::Expire,
        issued_at_ms: nozdormu_edge_cache::unix_now_ms(),
    });

    // Conditional revalidation gets 304 and revives body in place -> X-Cache: EXPIRED
    let (st, hdrs, body) = send_h1(
        edge_addr,
        Request::builder()
            .uri("/assets/app.js")
            .header(HOST, "cache.example.com")
            .body(Empty::<Bytes>::new())
            .unwrap(),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(hdrs.get(X_CACHE_HEADER).unwrap(), "EXPIRED");
    assert_eq!(body.as_ref(), b"body:/assets/app.js:v1");

    // Next request is HIT again!
    let (_st, hdrs, _) = send_h1(
        edge_addr,
        Request::builder()
            .uri("/assets/app.js")
            .header(HOST, "cache.example.com")
            .body(Empty::<Bytes>::new())
            .unwrap(),
    )
    .await;
    assert_eq!(hdrs.get(X_CACHE_HEADER).unwrap(), "HIT");

    // 2. Purge::Delete by Prefix -> cold MISS (no 304 revival!)
    version.store(2, Ordering::SeqCst);
    handle.cache().apply_purge(&PurgeRequest {
        id: 2,
        site_id: SiteId::new("cache-site"),
        kind: PurgeKind::Prefix("/assets/".to_owned()),
        mode: PurgeMode::Delete,
        issued_at_ms: nozdormu_edge_cache::unix_now_ms(),
    });
    let (st, hdrs, body) = send_h1(
        edge_addr,
        Request::builder()
            .uri("/assets/app.js")
            .header(HOST, "cache.example.com")
            .body(Empty::<Bytes>::new())
            .unwrap(),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(hdrs.get(X_CACHE_HEADER).unwrap(), "MISS");
    assert_eq!(body.as_ref(), b"body:/assets/app.js:v2");

    // 3. SWR & SIE
    version.store(1, Ordering::SeqCst);
    let _ = send_h1(
        edge_addr,
        Request::builder()
            .uri("/swr")
            .header(HOST, "cache.example.com")
            .body(Empty::<Bytes>::new())
            .unwrap(),
    )
    .await;
    let _ = send_h1(
        edge_addr,
        Request::builder()
            .uri("/sie")
            .header(HOST, "cache.example.com")
            .body(Empty::<Bytes>::new())
            .unwrap(),
    )
    .await;

    // Wait past max-age=1s
    tokio::time::sleep(Duration::from_millis(1150)).await;
    version.store(3, Ordering::SeqCst);

    // SWR serves v1 immediately with X-Cache: STALE and refreshes to v3 in background
    let (st, hdrs, body) = send_h1(
        edge_addr,
        Request::builder()
            .uri("/swr")
            .header(HOST, "cache.example.com")
            .body(Empty::<Bytes>::new())
            .unwrap(),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(hdrs.get(X_CACHE_HEADER).unwrap(), "STALE");
    assert_eq!(body.as_ref(), b"body:/swr:v1");

    tokio::time::sleep(Duration::from_millis(80)).await;
    let (st, hdrs, body) = send_h1(
        edge_addr,
        Request::builder()
            .uri("/swr")
            .header(HOST, "cache.example.com")
            .body(Empty::<Bytes>::new())
            .unwrap(),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(hdrs.get(X_CACHE_HEADER).unwrap(), "HIT");
    assert_eq!(body.as_ref(), b"body:/swr:v3");

    // SIE: origin returns 503 -> edge serves stale v1 with 200 OK + X-Cache: STALE
    return_503.store(true, Ordering::SeqCst);
    let (st, hdrs, body) = send_h1(
        edge_addr,
        Request::builder()
            .uri("/sie")
            .header(HOST, "cache.example.com")
            .body(Empty::<Bytes>::new())
            .unwrap(),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(hdrs.get(X_CACHE_HEADER).unwrap(), "STALE");
    assert_eq!(body.as_ref(), b"body:/sie:v1");

    // 4. PrefetchQueue async warmup (deduplicated)
    return_503.store(false, Ordering::SeqCst);
    let hits_before = origin_hits.load(Ordering::SeqCst);
    let queued = handle.cache().enqueue_prefetch(&PrefetchRequest {
        id: 99,
        site_id: SiteId::new("cache-site"),
        urls: vec![
            "/warm/one".to_owned(),
            "/warm/one".to_owned(),
            "/warm/two".to_owned(),
        ],
    });
    assert_eq!(queued, 2);

    tokio::time::sleep(Duration::from_millis(120)).await;
    assert_eq!(origin_hits.load(Ordering::SeqCst), hits_before + 2);

    let (st, hdrs, _) = send_h1(
        edge_addr,
        Request::builder()
            .uri("/warm/one")
            .header(HOST, "cache.example.com")
            .body(Empty::<Bytes>::new())
            .unwrap(),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(hdrs.get(X_CACHE_HEADER).unwrap(), "HIT");
    assert_eq!(origin_hits.load(Ordering::SeqCst), hits_before + 2);

    handle.shutdown().await;
}
