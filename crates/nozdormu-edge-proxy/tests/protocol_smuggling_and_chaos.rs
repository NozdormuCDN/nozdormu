#![allow(clippy::unwrap_used, clippy::expect_used, clippy::too_many_lines)]
//! HTTP/1.1 protocol smuggling, malformed framing, pipelining, fragmentation, and client/upstream
//! abort resilience probes against `serve_http_listener` (`direct_ingress_h1` + Hyper fallback).

use std::convert::Infallible;
use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use bytes::Bytes;
use http::{Request, Response, StatusCode};
use http_body_util::{BodyExt as _, Full};
use hyper::body::Incoming;
use hyper::service::service_fn;
use hyper_util::rt::{TokioExecutor, TokioIo};
use hyper_util::server::conn::auto;
use nozdormu_edge_proxy::{ProxyPipeline, ServerDrainConfig, SiteTable, serve_http_listener};
use nozdormu_edge_upstream::UpstreamPoolManager;
use nozdormu_proto::{
    CachePolicyConfig, CompressionConfig, EdgeSiteConfig, EdgeUpstreamPoolConfig,
    HealthCheckConfig, IpAclConfig, LbPolicy, SiteId, SiteWafBinding, TenantId, UpstreamEndpoint,
    UpstreamPoolId,
};
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::watch;

async fn spawn_echo_origin() -> (SocketAddr, Arc<AtomicUsize>) {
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
                        assert!(path != "/rst-midstream", "simulated abrupt upstream reset");
                        let body = match req.into_body().collect().await {
                            Ok(b) => b.to_bytes(),
                            Err(_) => {
                                return Ok::<_, Infallible>(Response::new(Full::new(Bytes::new())));
                            }
                        };
                        let out = if body.is_empty() {
                            Bytes::from(format!("ok:{path}"))
                        } else {
                            body
                        };
                        Ok::<_, Infallible>(
                            Response::builder()
                                .status(StatusCode::OK)
                                .header("content-length", out.len().to_string())
                                .body(Full::new(out))
                                .unwrap(),
                        )
                    }
                });
                let _ = server.serve_connection(TokioIo::new(stream), svc).await;
            });
        }
    });
    (addr, hits)
}

async fn spawn_gateway(origin: SocketAddr) -> (SocketAddr, watch::Sender<bool>) {
    let pools = vec![EdgeUpstreamPoolConfig {
        id: UpstreamPoolId::new("origin"),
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

    let site = EdgeSiteConfig {
        automatic_https: std::collections::BTreeMap::new(),
        id: SiteId::new("s1"),
        tenant_id: TenantId::new("t1"),
        hosts: vec!["*".to_owned()],
        upstream_pool: UpstreamPoolId::new("origin"),
        origin_shield: None,
        cache_policy: CachePolicyConfig::default(),
        rules: Vec::new(),
        waf: SiteWafBinding::default(),
        compression: CompressionConfig {
            gzip: false,
            brotli: false,
            ..Default::default()
        },
        acl: IpAclConfig::default(),
        rate_limit: None,
        url_auth: None,
        h3_alt_svc: false,
    };
    let pipeline = Arc::new(ProxyPipeline::new(
        upstreams,
        zilliax::listener::Challenges::default(),
    ));
    pipeline.reload_sites(SiteTable::from_sites(&[site]));
    assert!(
        pipeline.is_direct_h1_eligible(),
        "smuggling suite must exercise direct_ingress_h1 strict RFC 9112 parser"
    );

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let (tx, rx) = watch::channel(false);
    tokio::spawn(serve_http_listener(
        listener,
        pipeline,
        rx,
        ServerDrainConfig::default(),
    ));
    (addr, tx)
}

async fn send_raw_and_read(addr: SocketAddr, payload: &[u8]) -> String {
    let mut stream = TcpStream::connect(addr).await.unwrap();
    stream.write_all(payload).await.unwrap();
    let _ = stream.shutdown().await;
    let mut buf = Vec::new();
    let _ = tokio::time::timeout(Duration::from_secs(3), stream.read_to_end(&mut buf)).await;
    String::from_utf8_lossy(&buf).into_owned()
}

#[tokio::test]
async fn cl_te_and_te_cl_smuggling_rejected_and_closed() {
    let (origin, hits) = spawn_echo_origin().await;
    let (gw, _stop) = spawn_gateway(origin).await;

    let cl_te = b"POST / HTTP/1.1\r\nHost: a.test\r\nContent-Length: 4\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\nGET /smuggled HTTP/1.1\r\nHost: a.test\r\n\r\n";
    let resp1 = send_raw_and_read(gw, cl_te).await;
    assert!(
        resp1.starts_with("HTTP/1.1 400"),
        "expected 400 for CL+TE, got: {resp1:?}"
    );

    let te_cl = b"POST / HTTP/1.1\r\nHost: a.test\r\nTransfer-Encoding: chunked\r\nContent-Length: 4\r\n\r\n0\r\n\r\nGET /smuggled2 HTTP/1.1\r\nHost: a.test\r\n\r\n";
    let resp2 = send_raw_and_read(gw, te_cl).await;
    assert!(
        resp2.starts_with("HTTP/1.1 400"),
        "expected 400 for TE+CL, got: {resp2:?}"
    );

    assert_eq!(
        hits.load(Ordering::SeqCst),
        0,
        "smuggled request reached origin"
    );
}

#[tokio::test]
async fn conflicting_duplicate_content_length_and_duplicate_host_rejected() {
    let (origin, hits) = spawn_echo_origin().await;
    let (gw, _stop) = spawn_gateway(origin).await;

    let cases: &[&[u8]] = &[
        b"POST / HTTP/1.1\r\nHost: a.test\r\nContent-Length: 5\r\nContent-Length: 10\r\n\r\n12345",
        b"GET / HTTP/1.1\r\nHost: a.test\r\nHost: b.test\r\n\r\n",
        b"GET / HTTP/1.1\r\nHost : evil.test\r\n\r\n",
    ];
    for raw in cases {
        let resp = send_raw_and_read(gw, raw).await;
        assert!(
            resp.starts_with("HTTP/1.1 400"),
            "expected 400 for {raw:?}, got: {resp:?}"
        );
    }
    assert_eq!(
        hits.load(Ordering::SeqCst),
        0,
        "malformed request reached origin"
    );
}

#[tokio::test]
async fn pipelined_valid_then_malformed_and_fragmented_keepalive() {
    let (origin, _hits) = spawn_echo_origin().await;
    let (gw, _stop) = spawn_gateway(origin).await;

    // 1. Valid GET pipelined directly before malformed request.
    let pipe = b"GET /first HTTP/1.1\r\nHost: a.test\r\n\r\nPOST /bad HTTP/1.1\r\nHost: a.test\r\nContent-Length: 4\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n";
    let resp = send_raw_and_read(gw, pipe).await;
    assert!(resp.contains("HTTP/1.1 200 OK"), "missing 200 in {resp:?}");
    assert!(resp.contains("ok:/first"), "missing first body in {resp:?}");
    assert!(
        resp.contains("HTTP/1.1 400"),
        "missing 400 for second req in {resp:?}"
    );

    // 2. Fragmented 1-byte-at-a-time chunked POST.
    let mut stream = TcpStream::connect(gw).await.unwrap();
    let req = b"POST /frag HTTP/1.1\r\nHost: a.test\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n5\r\nhello\r\n6\r\n world\r\n0\r\n\r\n";
    for b in req {
        stream.write_all(std::slice::from_ref(b)).await.unwrap();
    }
    let mut out = Vec::new();
    tokio::time::timeout(Duration::from_secs(3), stream.read_to_end(&mut out))
        .await
        .unwrap()
        .unwrap();
    let s = String::from_utf8_lossy(&out);
    assert!(s.starts_with("HTTP/1.1 200 OK"), "fragmented got: {s:?}");
    assert!(
        s.ends_with("hello world"),
        "fragmented body mismatch: {s:?}"
    );
}

#[tokio::test]
async fn client_abort_storm_and_upstream_midstream_rst_do_not_poison_pool() {
    let (origin, _hits) = spawn_echo_origin().await;
    let (gw, _stop) = spawn_gateway(origin).await;

    // 32 concurrent mid-body client aborts.
    let mut tasks = Vec::new();
    for _ in 0..32 {
        tasks.push(tokio::spawn(async move {
            let mut s = TcpStream::connect(gw).await.unwrap();
            s.write_all(
                b"POST /abort HTTP/1.1\r\nHost: a.test\r\nContent-Length: 4096\r\n\r\npartial",
            )
            .await
            .unwrap();
            drop(s);
        }));
    }
    for t in tasks {
        let _ = t.await;
    }

    // Trigger 1 upstream midstream reset (should not open circuit breaker for pool).
    let _ = send_raw_and_read(
        gw,
        b"GET /rst-midstream HTTP/1.1\r\nHost: a.test\r\nConnection: close\r\n\r\n",
    )
    .await;

    // Immediate burst of 20 healthy requests must all return 200 OK.
    for i in 0..20 {
        let req = format!("GET /healthy/{i} HTTP/1.1\r\nHost: a.test\r\nConnection: close\r\n\r\n");
        let resp = send_raw_and_read(gw, req.as_bytes()).await;
        assert!(
            resp.starts_with("HTTP/1.1 200 OK") && resp.contains(&format!("ok:/healthy/{i}")),
            "request {i} failed after abort storm: {resp:?}"
        );
    }
}
