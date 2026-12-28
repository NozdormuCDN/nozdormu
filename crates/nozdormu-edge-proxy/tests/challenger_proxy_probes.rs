#![allow(clippy::unwrap_used, clippy::expect_used, clippy::too_many_lines)]
//! Gate 2 Challenger empirical probes for `nozdormu-edge-proxy`:
//! - 0-byte cached object (`Content-Length: 0` and chunked empty) + `Range: bytes=0-0` -> 416
//! - Exact `1 MiB` (`1_048_576` B) & `1 MiB + 1 B` (`1_048_577` B) boundary objects (CL + chunked)
//! - Invalid/out-of-bounds/multi `Range` headers (`bytes=500-100`, `bytes=9999999-`, `bytes=0-10,20-30`)
//! - Concurrent `CacheLock` thundering herd + abrupt client disconnect during chunked > 1 MiB miss (`Dangling` self-healing)
//! - Streaming Brotli & Gzip compression across multiple frames

use std::convert::Infallible;
use std::io::Read as _;
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::task::{Context, Poll};
use std::time::Duration;

use brotli::Decompressor;
use bytes::Bytes;
use flate2::read::GzDecoder;
use http::header::{
    ACCEPT_ENCODING, CACHE_CONTROL, CONTENT_ENCODING, CONTENT_LENGTH, CONTENT_RANGE, HOST, RANGE,
};
use http::{Method, Request, Response, StatusCode};
use http_body_util::{BodyExt as _, Full};
use hyper::body::{Body, Frame, Incoming};
use hyper::service::service_fn;
use hyper_util::rt::{TokioExecutor, TokioIo};
use hyper_util::server::conn::auto;
use lers::solver::Http01Responder;
use nozdormu_edge_cache::{CacheConfig, CacheEngine, X_CACHE_HEADER};
use nozdormu_edge_proxy::{ConnContext, IngressProtocol, ProxyPipeline, SiteTable};
use nozdormu_edge_upstream::{UpstreamPoolManager, empty_body};
use nozdormu_proto::{
    CachePolicyConfig, CompressionConfig, EdgeSiteConfig, EdgeUpstreamPoolConfig,
    HealthCheckConfig, IpAclConfig, LbPolicy, SiteId, SiteWafBinding, TenantId, UpstreamEndpoint,
    UpstreamPoolId,
};
use tokio::net::TcpListener;
use tokio::sync::mpsc;

const ONE_MIB: usize = 1_048_576;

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

fn deterministic_payload(len: usize) -> Vec<u8> {
    (0..len)
        .map(|i| u8::try_from((i * 31 + 7) % 251).unwrap())
        .collect()
}

async fn spawn_boundary_origin() -> (SocketAddr, Arc<AtomicUsize>) {
    let hits = Arc::new(AtomicUsize::new(0));
    let hits_srv = Arc::clone(&hits);
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();

    tokio::spawn(async move {
        let server = auto::Builder::new(TokioExecutor::new());
        while let Ok((stream, _)) = listener.accept().await {
            let hits = Arc::clone(&hits_srv);
            let server = server.clone();
            tokio::spawn(async move {
                let svc = service_fn(move |req: Request<Incoming>| {
                    let hits = Arc::clone(&hits);
                    async move {
                        hits.fetch_add(1, Ordering::SeqCst);
                        let path = req.uri().path().to_owned();
                        let range_hdr = req
                            .headers()
                            .get(RANGE)
                            .and_then(|v| v.to_str().ok())
                            .map(str::to_owned);

                        match path.as_str() {
                            "/zero-cl" => Ok::<_, Infallible>(
                                Response::builder()
                                    .status(StatusCode::OK)
                                    .header(CACHE_CONTROL, "public, max-age=60")
                                    .header(CONTENT_LENGTH, "0")
                                    .body(Full::new(Bytes::new()).boxed())
                                    .unwrap(),
                            ),
                            "/zero-chunked" => {
                                let (tx, rx) = mpsc::channel(2);
                                drop(tx);
                                Ok::<_, Infallible>(
                                    Response::builder()
                                        .status(StatusCode::OK)
                                        .header(CACHE_CONTROL, "public, max-age=60")
                                        .body(ChannelBody(rx).boxed())
                                        .unwrap(),
                                )
                            }
                            "/exact-1mib-cl" => {
                                let data = Bytes::from(deterministic_payload(ONE_MIB));
                                Ok::<_, Infallible>(
                                    Response::builder()
                                        .status(StatusCode::OK)
                                        .header(CACHE_CONTROL, "public, max-age=60")
                                        .header(CONTENT_LENGTH, ONE_MIB.to_string())
                                        .body(Full::new(data).boxed())
                                        .unwrap(),
                                )
                            }
                            "/exact-1mib-chunked" => {
                                let data = Bytes::from(deterministic_payload(ONE_MIB));
                                let (tx, rx) = mpsc::channel(4);
                                tokio::spawn(async move {
                                    let _ = tx.send(Ok(Frame::data(data.slice(0..524_288)))).await;
                                    let _ = tx.send(Ok(Frame::data(data.slice(524_288..)))).await;
                                });
                                Ok::<_, Infallible>(
                                    Response::builder()
                                        .status(StatusCode::OK)
                                        .header(CACHE_CONTROL, "public, max-age=60")
                                        .body(ChannelBody(rx).boxed())
                                        .unwrap(),
                                )
                            }
                            "/1mib-plus-1" => {
                                let full = Bytes::from(deterministic_payload(ONE_MIB + 1));
                                if let Some(r) = range_hdr {
                                    // Handle Range from aligned 206 fetch
                                    if let Some(spec) = r.strip_prefix("bytes=")
                                        && let Some((s, e)) = spec.split_once('-')
                                    {
                                        let start: usize = s.parse().unwrap_or(0);
                                        let end_req: usize = e.parse().unwrap_or(full.len() - 1);
                                        if start >= full.len() {
                                            return Ok(Response::builder()
                                                .status(StatusCode::RANGE_NOT_SATISFIABLE)
                                                .header(
                                                    CONTENT_RANGE,
                                                    format!("bytes */{}", full.len()),
                                                )
                                                .body(Full::new(Bytes::new()).boxed())
                                                .unwrap());
                                        }
                                        let end = end_req.min(full.len() - 1);
                                        let slice = full.slice(start..=end);
                                        return Ok(Response::builder()
                                            .status(StatusCode::PARTIAL_CONTENT)
                                            .header(CACHE_CONTROL, "public, max-age=60")
                                            .header(
                                                CONTENT_RANGE,
                                                format!("bytes {start}-{end}/{}", full.len()),
                                            )
                                            .header(CONTENT_LENGTH, slice.len().to_string())
                                            .body(Full::new(slice).boxed())
                                            .unwrap());
                                    }
                                }
                                Ok::<_, Infallible>(
                                    Response::builder()
                                        .status(StatusCode::OK)
                                        .header(CACHE_CONTROL, "public, max-age=60")
                                        .header(CONTENT_LENGTH, (ONE_MIB + 1).to_string())
                                        .body(Full::new(full).boxed())
                                        .unwrap(),
                                )
                            }
                            "/dangling-chunked-big" => {
                                let total = ONE_MIB + 262_144; // 1.25 MiB
                                let full = Bytes::from(deterministic_payload(total));
                                if let Some(r) = range_hdr
                                    && let Some(spec) = r.strip_prefix("bytes=")
                                    && let Some((s, e)) = spec.split_once('-')
                                {
                                    let start: usize = s.parse().unwrap_or(0);
                                    let end_req: usize = e.parse().unwrap_or(full.len() - 1);
                                    if start >= full.len() {
                                        return Ok(Response::builder()
                                            .status(StatusCode::RANGE_NOT_SATISFIABLE)
                                            .header(
                                                CONTENT_RANGE,
                                                format!("bytes */{}", full.len()),
                                            )
                                            .body(Full::new(Bytes::new()).boxed())
                                            .unwrap());
                                    }
                                    let end = end_req.min(full.len() - 1);
                                    let slice = full.slice(start..=end);
                                    return Ok(Response::builder()
                                        .status(StatusCode::PARTIAL_CONTENT)
                                        .header(CACHE_CONTROL, "public, max-age=60")
                                        .header(
                                            CONTENT_RANGE,
                                            format!("bytes {start}-{end}/{}", full.len()),
                                        )
                                        .body(Full::new(slice).boxed())
                                        .unwrap());
                                }

                                let (tx, rx) = mpsc::channel(8);
                                tokio::spawn(async move {
                                    let _ = tx.send(Ok(Frame::data(full.slice(0..262_144)))).await;
                                    tokio::time::sleep(Duration::from_millis(60)).await;
                                    let _ = tx
                                        .send(Ok(Frame::data(full.slice(262_144..ONE_MIB))))
                                        .await;
                                    tokio::time::sleep(Duration::from_millis(20)).await;
                                    let _ = tx.send(Ok(Frame::data(full.slice(ONE_MIB..)))).await;
                                });
                                Ok::<_, Infallible>(
                                    Response::builder()
                                        .status(StatusCode::OK)
                                        .header(CACHE_CONTROL, "public, max-age=60")
                                        .body(ChannelBody(rx).boxed())
                                        .unwrap(),
                                )
                            }
                            "/stream-compress" => {
                                let part = "NozdormuCDN-Streaming-Compression-Check-".repeat(25);
                                let (tx, rx) = mpsc::channel(4);
                                tokio::spawn(async move {
                                    let _ =
                                        tx.send(Ok(Frame::data(Bytes::from(part.clone())))).await;
                                    tokio::time::sleep(Duration::from_millis(10)).await;
                                    let _ = tx.send(Ok(Frame::data(Bytes::from(part)))).await;
                                });
                                Ok::<_, Infallible>(
                                    Response::builder()
                                        .status(StatusCode::OK)
                                        .header("content-type", "text/plain")
                                        .header(CACHE_CONTROL, "no-store")
                                        .body(ChannelBody(rx).boxed())
                                        .unwrap(),
                                )
                            }
                            _ => Ok::<_, Infallible>(
                                Response::builder()
                                    .status(StatusCode::NOT_FOUND)
                                    .body(Full::new(Bytes::new()).boxed())
                                    .unwrap(),
                            ),
                        }
                    }
                });
                let _ = server.serve_connection(TokioIo::new(stream), svc).await;
            });
        }
    });

    (addr, hits)
}

fn build_pipeline(origin_addr: SocketAddr) -> Arc<ProxyPipeline> {
    let upstreams = Arc::new(
        UpstreamPoolManager::from_configs(&[EdgeUpstreamPoolConfig {
            id: UpstreamPoolId::new("origin"),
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
    let cache = Arc::new(
        CacheEngine::open(CacheConfig {
            enabled: true,
            l1_max_bytes: 32 * 1024 * 1024,
            l1_max_entries: 1024,
            shards: 4,
            ..Default::default()
        })
        .unwrap(),
    );
    let pipeline =
        Arc::new(ProxyPipeline::new(upstreams, Http01Responder::new()).with_cache(cache));
    pipeline.reload_sites(SiteTable::from_sites(&[EdgeSiteConfig {
        automatic_https: std::collections::BTreeMap::new(),
        id: SiteId::new("site-1"),
        tenant_id: TenantId::new("t1"),
        hosts: vec!["cdn.example.com".to_owned()],
        upstream_pool: UpstreamPoolId::new("origin"),
        origin_shield: None,
        cache_policy: CachePolicyConfig {
            enabled: true,
            default_ttl_secs: 60,
            max_object_bytes: 16 * 1024 * 1024,
            ..Default::default()
        },
        rules: Vec::new(),
        acl: IpAclConfig::default(),
        rate_limit: None,
        url_auth: None,
        compression: CompressionConfig {
            gzip: true,
            brotli: true,
            min_bytes: 128,
            level: 4,
        },
        waf: SiteWafBinding::default(),
        h3_alt_svc: false,
    }]));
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

#[tokio::test]
async fn zero_byte_1mib_boundary_and_invalid_range_probes() {
    let (origin_addr, hits) = spawn_boundary_origin().await;
    let pipeline = build_pipeline(origin_addr);
    let ctx = conn_ctx();

    // 1. 0-byte cached object (Content-Length: 0 and chunked)
    for path in ["/zero-cl", "/zero-chunked"] {
        let hits_before = hits.load(Ordering::SeqCst);
        let req1 = Request::builder()
            .method(Method::GET)
            .uri(path)
            .header(HOST, "cdn.example.com")
            .body(empty_body())
            .unwrap();
        let resp1 = pipeline.handle(req1, &ctx).await;
        assert_eq!(resp1.status(), StatusCode::OK);
        assert_eq!(resp1.headers().get(X_CACHE_HEADER).unwrap(), "MISS");
        let b1 = resp1.into_body().collect().await.unwrap().to_bytes();
        assert!(b1.is_empty());

        let req2 = Request::builder()
            .method(Method::GET)
            .uri(path)
            .header(HOST, "cdn.example.com")
            .body(empty_body())
            .unwrap();
        let resp2 = pipeline.handle(req2, &ctx).await;
        assert_eq!(resp2.status(), StatusCode::OK);
        assert_eq!(resp2.headers().get(X_CACHE_HEADER).unwrap(), "HIT");
        assert_eq!(resp2.headers().get(CONTENT_LENGTH).unwrap(), "0");
        let b2 = resp2.into_body().collect().await.unwrap().to_bytes();
        assert!(b2.is_empty());
        assert_eq!(hits.load(Ordering::SeqCst), hits_before + 1);

        // Range: bytes=0-0 against cached 0-byte object -> 416 Range Not Satisfiable
        let req_r = Request::builder()
            .method(Method::GET)
            .uri(path)
            .header(HOST, "cdn.example.com")
            .header(RANGE, "bytes=0-0")
            .body(empty_body())
            .unwrap();
        let resp_r = pipeline.handle(req_r, &ctx).await;
        assert_eq!(resp_r.status(), StatusCode::RANGE_NOT_SATISFIABLE);
        assert_eq!(resp_r.headers().get(CONTENT_RANGE).unwrap(), "bytes */0");
    }

    // 2. Exact 1 MiB (CL & chunked)
    let expected_1mib = deterministic_payload(ONE_MIB);
    for path in ["/exact-1mib-cl", "/exact-1mib-chunked"] {
        let req1 = Request::builder()
            .method(Method::GET)
            .uri(path)
            .header(HOST, "cdn.example.com")
            .body(empty_body())
            .unwrap();
        let r1 = pipeline.handle(req1, &ctx).await;
        assert_eq!(r1.headers().get(X_CACHE_HEADER).unwrap(), "MISS");
        let b1 = r1.into_body().collect().await.unwrap().to_bytes();
        assert_eq!(b1.len(), ONE_MIB);
        assert_eq!(b1.as_ref(), expected_1mib.as_slice());

        let req2 = Request::builder()
            .method(Method::GET)
            .uri(path)
            .header(HOST, "cdn.example.com")
            .body(empty_body())
            .unwrap();
        let r2 = pipeline.handle(req2, &ctx).await;
        assert_eq!(r2.headers().get(X_CACHE_HEADER).unwrap(), "HIT");
        let b2 = r2.into_body().collect().await.unwrap().to_bytes();
        assert_eq!(b2.as_ref(), expected_1mib.as_slice());
    }

    // 3. 1 MiB + 1 B boundary + cross-chunk Range + invalid/multi Ranges
    let expected_1mib_plus1 = deterministic_payload(ONE_MIB + 1);
    let r_miss = pipeline
        .handle(
            Request::builder()
                .method(Method::GET)
                .uri("/1mib-plus-1")
                .header(HOST, "cdn.example.com")
                .body(empty_body())
                .unwrap(),
            &ctx,
        )
        .await;
    assert_eq!(
        r_miss
            .into_body()
            .collect()
            .await
            .unwrap()
            .to_bytes()
            .as_ref(),
        expected_1mib_plus1.as_slice()
    );

    // Cross-chunk boundary Range: bytes=1048570-1048576 (spans chunk 0 and chunk 1)
    let r_span = pipeline
        .handle(
            Request::builder()
                .method(Method::GET)
                .uri("/1mib-plus-1")
                .header(HOST, "cdn.example.com")
                .header(RANGE, "bytes=1048570-1048576")
                .body(empty_body())
                .unwrap(),
            &ctx,
        )
        .await;
    assert_eq!(r_span.status(), StatusCode::PARTIAL_CONTENT);
    assert_eq!(
        r_span.headers().get(CONTENT_RANGE).unwrap(),
        &format!("bytes 1048570-1048576/{}", ONE_MIB + 1)
    );
    let span_bytes = r_span.into_body().collect().await.unwrap().to_bytes();
    assert_eq!(
        span_bytes.as_ref(),
        &expected_1mib_plus1[1_048_570..=1_048_576]
    );

    // Invalid inverted range: bytes=500-100 -> 416
    let r_inv = pipeline
        .handle(
            Request::builder()
                .method(Method::GET)
                .uri("/1mib-plus-1")
                .header(HOST, "cdn.example.com")
                .header(RANGE, "bytes=500-100")
                .body(empty_body())
                .unwrap(),
            &ctx,
        )
        .await;
    assert_eq!(r_inv.status(), StatusCode::RANGE_NOT_SATISFIABLE);

    // Out-of-bounds range: bytes=9999999- -> 416
    let r_oob = pipeline
        .handle(
            Request::builder()
                .method(Method::GET)
                .uri("/1mib-plus-1")
                .header(HOST, "cdn.example.com")
                .header(RANGE, "bytes=9999999-")
                .body(empty_body())
                .unwrap(),
            &ctx,
        )
        .await;
    assert_eq!(r_oob.status(), StatusCode::RANGE_NOT_SATISFIABLE);

    // Multi-range falls back cleanly to 200 OK full object
    let r_multi = pipeline
        .handle(
            Request::builder()
                .method(Method::GET)
                .uri("/1mib-plus-1")
                .header(HOST, "cdn.example.com")
                .header(RANGE, "bytes=0-10,20-30")
                .body(empty_body())
                .unwrap(),
            &ctx,
        )
        .await;
    assert_eq!(r_multi.status(), StatusCode::OK);
    assert_eq!(
        r_multi
            .into_body()
            .collect()
            .await
            .unwrap()
            .to_bytes()
            .len(),
        ONE_MIB + 1
    );
}

#[tokio::test]
async fn dangling_client_disconnect_during_chunked_miss_self_heals_and_streaming_compression_works()
{
    let (origin_addr, _hits) = spawn_boundary_origin().await;
    let pipeline = build_pipeline(origin_addr);
    let ctx = conn_ctx();

    // 1. Abrupt client disconnect mid-chunked > 1 MiB miss
    let mut leader_resp = pipeline
        .handle(
            Request::builder()
                .method(Method::GET)
                .uri("/dangling-chunked-big")
                .header(HOST, "cdn.example.com")
                .body(empty_body())
                .unwrap(),
            &ctx,
        )
        .await;
    assert_eq!(leader_resp.status(), StatusCode::OK);
    // Read only first frame, then abruptly drop leader_resp!
    let first_frame = leader_resp.body_mut().frame().await.unwrap().unwrap();
    assert!(!first_frame.into_data().unwrap().is_empty());
    drop(leader_resp);

    // Subsequent requests (and concurrent herd) must self-heal via Dangling + aligned range fetch
    let expected = deterministic_payload(ONE_MIB + 262_144);
    let mut futs = Vec::new();
    for _ in 0..4 {
        let p = Arc::clone(&pipeline);
        let c = ctx.clone();
        futs.push(tokio::spawn(async move {
            let r = p
                .handle(
                    Request::builder()
                        .method(Method::GET)
                        .uri("/dangling-chunked-big")
                        .header(HOST, "cdn.example.com")
                        .body(empty_body())
                        .unwrap(),
                    &c,
                )
                .await;
            assert_eq!(r.status(), StatusCode::OK);
            r.into_body().collect().await.unwrap().to_bytes()
        }));
    }
    for f in futs {
        let got = tokio::time::timeout(Duration::from_secs(5), f)
            .await
            .expect("must not deadlock after Dangling")
            .unwrap();
        assert_eq!(got.len(), expected.len());
        assert_eq!(got.as_ref(), expected.as_slice());
    }

    // 2. Streaming Brotli and Gzip compression across multiple frames
    let expected_str = "NozdormuCDN-Streaming-Compression-Check-".repeat(50);

    let r_br = pipeline
        .handle(
            Request::builder()
                .method(Method::GET)
                .uri("/stream-compress")
                .header(HOST, "cdn.example.com")
                .header(ACCEPT_ENCODING, "br")
                .body(empty_body())
                .unwrap(),
            &ctx,
        )
        .await;
    assert_eq!(r_br.headers().get(CONTENT_ENCODING).unwrap(), "br");
    let br_bytes = r_br.into_body().collect().await.unwrap().to_bytes();
    let mut br_out = String::new();
    Decompressor::new(br_bytes.as_ref(), 4096)
        .read_to_string(&mut br_out)
        .unwrap();
    assert_eq!(br_out, expected_str);

    let r_gz = pipeline
        .handle(
            Request::builder()
                .method(Method::GET)
                .uri("/stream-compress")
                .header(HOST, "cdn.example.com")
                .header(ACCEPT_ENCODING, "gzip")
                .body(empty_body())
                .unwrap(),
            &ctx,
        )
        .await;
    assert_eq!(r_gz.headers().get(CONTENT_ENCODING).unwrap(), "gzip");
    let gz_bytes = r_gz.into_body().collect().await.unwrap().to_bytes();
    let mut gz_out = String::new();
    GzDecoder::new(gz_bytes.as_ref())
        .read_to_string(&mut gz_out)
        .unwrap();
    assert_eq!(gz_out, expected_str);
}
