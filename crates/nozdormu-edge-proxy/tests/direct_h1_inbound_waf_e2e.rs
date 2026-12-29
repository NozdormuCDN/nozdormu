//! End-to-end TCP tests verifying `direct_ingress_h1` with strictly inbound-only WAF
//! (`zephrys-semantic`), including keep-alive blocking, `4K`/`64K`/`1M` POST inspection,
//! truncated-body `400` handling, lossless Hyper fallback for `> 1 MiB` spooling and `chunked`,
//! and hot-reload invalidation to Phase 3/4 profiles.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::too_many_lines)]

use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use http::header::CONTENT_LENGTH;
use http::{Request, Response, StatusCode};
use http_body_util::BodyExt as _;
use hyper::body::Incoming;
use hyper::server::conn::http1;
use hyper::service::service_fn;
use hyper_util::rt::TokioIo;
use nozdormu_edge_proxy::waf::mock::{MOCK_SEMANTIC_PROFILE_ID, MockWafEngine};
use nozdormu_edge_proxy::{
    ProxyPipeline, ServerDrainConfig, SiteTable, WafEngine as _, WafSpoolConfig, WafStore,
    compute_bundle_sha256, serve_http_listener,
};
use nozdormu_edge_upstream::{UpstreamPoolManager, full_body};
use nozdormu_proto::{
    CachePolicyConfig, CompressionConfig, EdgeSiteConfig, EdgeUpstreamPoolConfig,
    HealthCheckConfig, IpAclConfig, LbPolicy, SiteId, SiteWafBinding, TenantId, UpstreamEndpoint,
    UpstreamPoolId, WafMode, WafProfileConfig, WafProfileId,
};
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::watch;

async fn spawn_origin(hits: Arc<AtomicUsize>) -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        loop {
            let Ok((stream, _)) = listener.accept().await else {
                break;
            };
            let hits = Arc::clone(&hits);
            tokio::spawn(async move {
                let svc = service_fn(move |req: Request<Incoming>| {
                    let hits = Arc::clone(&hits);
                    async move {
                        hits.fetch_add(1, Ordering::SeqCst);
                        let bytes = req
                            .into_body()
                            .collect()
                            .await
                            .map(http_body_util::Collected::to_bytes)
                            .unwrap_or_default();
                        let reply = format!("ok:{}", bytes.len());
                        let len = reply.len().to_string();
                        Ok::<_, std::convert::Infallible>(
                            Response::builder()
                                .status(StatusCode::OK)
                                .header(CONTENT_LENGTH, len)
                                .header("date", "Wed, 23 Dec 2026 00:00:00 GMT")
                                .body(full_body(reply))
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
    addr
}

fn make_site(profile_id: &str) -> EdgeSiteConfig {
    EdgeSiteConfig {
        automatic_https: std::collections::BTreeMap::new(),
        id: SiteId::new("site_waf"),
        tenant_id: TenantId::new("t1"),
        hosts: vec!["*".to_owned()],
        upstream_pool: UpstreamPoolId::new("origin"),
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
            profile_id: Some(WafProfileId::new(profile_id)),
            mode: WafMode::On,
            disabled_rule_ids: Vec::new(),
            disabled_rule_ranges: Vec::new(),
            disabled_tags: Vec::new(),
        },
        h3_alt_svc: false,
    }
}

async fn setup_edge(
    origin_addr: SocketAddr,
    spool_dir: std::path::PathBuf,
) -> (
    SocketAddr,
    Arc<ProxyPipeline>,
    WafStore,
    watch::Sender<bool>,
) {
    let pools = vec![EdgeUpstreamPoolConfig {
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
    }];
    let upstreams = Arc::new(UpstreamPoolManager::from_configs(&pools).unwrap());
    let waf_pool = MockWafEngine.create_store().unwrap();
    let pipeline = Arc::new(
        ProxyPipeline::new(upstreams, zilliax::listener::Challenges::default())
            .with_waf_store(waf_pool.clone())
            .with_waf_spool_config(WafSpoolConfig {
                in_memory_limit_bytes: 1024 * 1024,
                spool_dir,
                ..WafSpoolConfig::default()
            }),
    );
    pipeline.reload_sites(SiteTable::from_sites(&[make_site(
        MOCK_SEMANTIC_PROFILE_ID,
    )]));
    assert!(pipeline.is_direct_h1_eligible());
    assert!(!pipeline.is_pure_passthrough_mode());

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let (tx, rx) = watch::channel(false);
    tokio::spawn(serve_http_listener(
        listener,
        Arc::clone(&pipeline),
        rx,
        ServerDrainConfig::default(),
    ));
    (addr, pipeline, waf_pool, tx)
}

async fn read_one_h1_response(stream: &mut TcpStream, buf: &mut Vec<u8>) -> (u16, String) {
    let hdr_end = loop {
        if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            break pos + 4;
        }
        let mut tmp = [0u8; 4096];
        let n = stream.read(&mut tmp).await.unwrap();
        assert!(n > 0, "unexpected EOF before response headers");
        buf.extend_from_slice(&tmp[..n]);
    };
    let head_str = String::from_utf8_lossy(&buf[..hdr_end]).to_string();
    let status: u16 = head_str
        .lines()
        .next()
        .unwrap()
        .split_whitespace()
        .nth(1)
        .unwrap()
        .parse()
        .unwrap();
    let cl: usize = head_str
        .lines()
        .find_map(|l| {
            let (k, v) = l.split_once(':')?;
            k.eq_ignore_ascii_case("content-length")
                .then(|| v.trim().parse().ok())
                .flatten()
        })
        .unwrap_or(0);
    while buf.len() < hdr_end + cl {
        let mut tmp = [0u8; 4096];
        let n = stream.read(&mut tmp).await.unwrap();
        assert!(n > 0, "unexpected EOF before response body");
        buf.extend_from_slice(&tmp[..n]);
    }
    let body = String::from_utf8_lossy(&buf[hdr_end..hdr_end + cl]).to_string();
    buf.drain(..hdr_end + cl);
    (status, body)
}

#[tokio::test]
async fn direct_h1_inbound_waf_keepalive_bodies_and_fallbacks() {
    let hits = Arc::new(AtomicUsize::new(0));
    let origin = spawn_origin(Arc::clone(&hits)).await;
    let spool_dir = tempfile::tempdir().unwrap();
    let (edge, pipeline, waf_pool, shutdown_tx) =
        setup_edge(origin, spool_dir.path().to_path_buf()).await;

    // 1. Keep-alive: benign GET -> 200, attack GET -> 403 (conn stays alive), benign GET -> 200.
    let mut s = TcpStream::connect(edge).await.unwrap();
    let mut buf = Vec::new();
    s.write_all(b"GET /ok HTTP/1.1\r\nHost: example.com\r\n\r\n")
        .await
        .unwrap();
    assert_eq!(
        read_one_h1_response(&mut s, &mut buf).await,
        (200, "ok:0".to_owned())
    );
    assert_eq!(hits.load(Ordering::SeqCst), 1);

    s.write_all(b"GET /?id=1%27%20or%201=1-- HTTP/1.1\r\nHost: example.com\r\n\r\n")
        .await
        .unwrap();
    let (st, body) = read_one_h1_response(&mut s, &mut buf).await;
    assert_eq!(st, 403, "attack_get body={body}");
    assert_eq!(
        hits.load(Ordering::SeqCst),
        1,
        "blocked GET must not hit origin"
    );

    s.write_all(b"GET /after HTTP/1.1\r\nHost: example.com\r\n\r\n")
        .await
        .unwrap();
    assert_eq!(
        read_one_h1_response(&mut s, &mut buf).await,
        (200, "ok:0".to_owned())
    );
    assert_eq!(hits.load(Ordering::SeqCst), 2);

    // 2. 4 KiB & 64 KiB benign POST -> 200; malicious 64 KiB POST -> 403 (0 origin hits, keep-alive).
    for sz in [4096usize, 65_536usize] {
        let payload = vec![b'a'; sz];
        let req = format!(
            "POST /upload HTTP/1.1\r\nHost: example.com\r\nContent-Type: text/plain\r\nContent-Length: {sz}\r\n\r\n"
        );
        s.write_all(req.as_bytes()).await.unwrap();
        s.write_all(&payload).await.unwrap();
        assert_eq!(
            read_one_h1_response(&mut s, &mut buf).await,
            (200, format!("ok:{sz}"))
        );
    }
    assert_eq!(hits.load(Ordering::SeqCst), 4);

    let mut bad64 = b"pad=".to_vec();
    bad64.resize(65_536 - 40, b'a');
    bad64.extend_from_slice(b"&q=%3Cscript%3Ealert(1)%3C/script%3E1234");
    let req = format!(
        "POST /upload HTTP/1.1\r\nHost: example.com\r\nContent-Type: application/x-www-form-urlencoded\r\nContent-Length: {}\r\n\r\n",
        bad64.len()
    );
    s.write_all(req.as_bytes()).await.unwrap();
    s.write_all(&bad64).await.unwrap();
    let (st, _) = read_one_h1_response(&mut s, &mut buf).await;
    assert_eq!(st, 403);
    assert_eq!(hits.load(Ordering::SeqCst), 4);

    // 3. 1 MiB benign POST -> 200; 1 MiB tail-attack POST -> 403 (0 origin hits).
    let ok1m = vec![b'b'; 1024 * 1024];
    let req = format!(
        "POST /big HTTP/1.1\r\nHost: example.com\r\nContent-Type: text/plain\r\nContent-Length: {}\r\n\r\n",
        ok1m.len()
    );
    s.write_all(req.as_bytes()).await.unwrap();
    s.write_all(&ok1m).await.unwrap();
    assert_eq!(
        read_one_h1_response(&mut s, &mut buf).await,
        (200, format!("ok:{}", ok1m.len()))
    );
    assert_eq!(hits.load(Ordering::SeqCst), 5);

    let mut payload_one_mib = b"pad=".to_vec();
    payload_one_mib.resize(1024 * 1024 - 40, b'c');
    payload_one_mib.extend_from_slice(b"&q=%3Cscript%3Ealert(1)%3C/script%3E1234");
    let req = format!(
        "POST /big HTTP/1.1\r\nHost: example.com\r\nContent-Type: application/x-www-form-urlencoded\r\nContent-Length: {}\r\n\r\n",
        payload_one_mib.len()
    );
    s.write_all(req.as_bytes()).await.unwrap();
    s.write_all(&payload_one_mib).await.unwrap();
    let (st, _) = read_one_h1_response(&mut s, &mut buf).await;
    assert_eq!(st, 403);
    assert_eq!(hits.load(Ordering::SeqCst), 5);
    drop(s);

    // 4. Truncated body -> 400 Bad Request (no hang, no origin hit).
    let mut s_trunc = TcpStream::connect(edge).await.unwrap();
    s_trunc
        .write_all(b"POST /trunc HTTP/1.1\r\nHost: example.com\r\nContent-Length: 4096\r\n\r\n")
        .await
        .unwrap();
    s_trunc.write_all(&[b'x'; 100]).await.unwrap();
    s_trunc.shutdown().await.unwrap();
    let mut tbuf = Vec::new();
    let (st, _) = read_one_h1_response(&mut s_trunc, &mut tbuf).await;
    assert_eq!(st, 400);
    assert_eq!(hits.load(Ordering::SeqCst), 5);

    // 5. > 1 MiB (2 MiB) tail-attack POST -> lossless PrefixedIo fallback to Hyper TempFile -> 403.
    let mut payload_two_mib = b"pad=".to_vec();
    payload_two_mib.resize(2 * 1024 * 1024, b'd');
    payload_two_mib.extend_from_slice(b"&id=1%27%20UNION%20SELECT%201,2,3--");
    let mut s2m = TcpStream::connect(edge).await.unwrap();
    let req2m = format!(
        "POST /2m HTTP/1.1\r\nHost: example.com\r\nContent-Type: application/x-www-form-urlencoded\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        payload_two_mib.len()
    );
    s2m.write_all(req2m.as_bytes()).await.unwrap();
    s2m.write_all(&payload_two_mib).await.unwrap();
    let mut b2 = Vec::new();
    let (st, _) = read_one_h1_response(&mut s2m, &mut b2).await;
    assert_eq!(st, 403);
    assert_eq!(hits.load(Ordering::SeqCst), 5);

    // 6. Chunked malicious POST -> lossless PrefixedIo fallback to Hyper -> 403.
    let mut sch = TcpStream::connect(edge).await.unwrap();
    let chunk = b"q=%3Cscript%3Ealert(1)%3C/script%3E";
    let frame = format!(
        "POST /ch HTTP/1.1\r\nHost: example.com\r\nContent-Type: application/x-www-form-urlencoded\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n{:x}\r\n{}\r\n0\r\n\r\n",
        chunk.len(),
        std::str::from_utf8(chunk).unwrap()
    );
    sch.write_all(frame.as_bytes()).await.unwrap();
    let mut bc = Vec::new();
    let (st, _) = read_one_h1_response(&mut sch, &mut bc).await;
    assert_eq!(st, 403);
    assert_eq!(hits.load(Ordering::SeqCst), 5);

    // 7. Hot-reload site WAF to a Phase 3 profile -> invalidates CachedRoute & hands off to Hyper.
    let p3_bundle = vec![(
        "/p3.conf".to_owned(),
        b"SecRuleEngine On\nSecRule RESPONSE_STATUS \"@streq 200\" \"id:9009,phase:3,deny,status:451\"".to_vec(),
    )];
    let p3_cfg = WafProfileConfig {
        id: WafProfileId::new("phase3-block"),
        tenant_id: None,
        content_sha256: compute_bundle_sha256(&p3_bundle),
        directives_bundle: p3_bundle,
    };
    waf_pool.upsert_profile(p3_cfg).await.unwrap();
    let mut s_hr = TcpStream::connect(edge).await.unwrap();
    let mut bhr = Vec::new();
    s_hr.write_all(b"GET /before-reload HTTP/1.1\r\nHost: example.com\r\n\r\n")
        .await
        .unwrap();
    assert_eq!(read_one_h1_response(&mut s_hr, &mut bhr).await.0, 200);

    pipeline.reload_sites(SiteTable::from_sites(&[make_site("phase3-block")]));
    assert!(!pipeline.is_direct_h1_eligible());

    s_hr.write_all(b"GET /after-reload HTTP/1.1\r\nHost: example.com\r\n\r\n")
        .await
        .unwrap();
    assert_eq!(read_one_h1_response(&mut s_hr, &mut bhr).await.0, 451);

    let _ = shutdown_tx.send(true);
}

fn make_pure_site() -> EdgeSiteConfig {
    EdgeSiteConfig {
        automatic_https: std::collections::BTreeMap::new(),
        id: SiteId::new("site_pure"),
        tenant_id: TenantId::new("t1"),
        hosts: vec!["*".to_owned()],
        upstream_pool: UpstreamPoolId::new("origin"),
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
    }
}

async fn setup_pure_edge(
    origin_addr: SocketAddr,
    unhealthy_threshold: u32,
) -> (
    SocketAddr,
    Arc<ProxyPipeline>,
    Arc<UpstreamPoolManager>,
    watch::Sender<bool>,
) {
    let pools = vec![EdgeUpstreamPoolConfig {
        id: UpstreamPoolId::new("origin"),
        endpoints: vec![UpstreamEndpoint {
            addr: origin_addr.to_string(),
            weight: 1,
            tls: false,
        }],
        lb_policy: LbPolicy::P2cEwma,
        health_check: HealthCheckConfig {
            enabled: false,
            unhealthy_threshold,
            ..Default::default()
        },
        origin_sni: None,
        origin_mtls: None,
        pqc_strict: false,
    }];
    let upstreams = Arc::new(UpstreamPoolManager::from_configs(&pools).unwrap());
    let pipeline = Arc::new(ProxyPipeline::new(
        Arc::clone(&upstreams),
        zilliax::listener::Challenges::default(),
    ));
    pipeline.reload_sites(SiteTable::from_sites(&[make_pure_site()]));
    assert!(pipeline.is_direct_h1_eligible());
    assert!(pipeline.is_pure_passthrough_mode());

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let (tx, rx) = watch::channel(false);
    tokio::spawn(serve_http_listener(
        listener,
        Arc::clone(&pipeline),
        rx,
        ServerDrainConfig::default(),
    ));
    (addr, pipeline, upstreams, tx)
}

#[tokio::test]
async fn direct_h1_client_disconnect_mid_large_response_does_not_trip_circuit_breaker() {
    const BODY_LEN: usize = 1_048_576;
    const CHUNK_LEN: usize = 16 * 1024;

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let origin_addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        let chunk = vec![b'a'; CHUNK_LEN];
        loop {
            let Ok((mut stream, _)) = listener.accept().await else {
                break;
            };
            let chunk = chunk.clone();
            tokio::spawn(async move {
                let mut req_buf = [0u8; 4096];
                loop {
                    let mut filled = 0usize;
                    let found = loop {
                        match stream.read(&mut req_buf[filled..]).await {
                            Ok(0) | Err(_) => return,
                            Ok(n) => {
                                filled += n;
                                if req_buf[..filled].windows(4).any(|w| w == b"\r\n\r\n") {
                                    break true;
                                }
                                if filled == req_buf.len() {
                                    break false;
                                }
                            }
                        }
                    };
                    if !found {
                        return;
                    }
                    let hdr = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: application/octet-stream\r\nContent-Length: {BODY_LEN}\r\nDate: Wed, 23 Dec 2026 00:00:00 GMT\r\n\r\n"
                    );
                    if stream.write_all(hdr.as_bytes()).await.is_err() {
                        return;
                    }
                    let mut sent = 0usize;
                    while sent < BODY_LEN {
                        let take = (BODY_LEN - sent).min(CHUNK_LEN);
                        if stream.write_all(&chunk[..take]).await.is_err() {
                            return;
                        }
                        sent += take;
                        tokio::time::sleep(std::time::Duration::from_millis(2)).await;
                    }
                }
            });
        }
    });

    let (edge, _pipeline, upstreams, shutdown_tx) = setup_pure_edge(origin_addr, 3).await;

    let mut handles = Vec::new();
    for _ in 0..12 {
        handles.push(tokio::spawn(async move {
            let mut s = TcpStream::connect(edge).await.unwrap();
            s.write_all(b"GET /1m HTTP/1.1\r\nHost: example.com\r\n\r\n")
                .await
                .unwrap();
            let mut buf = vec![0u8; 4096];
            let _ = s.read(&mut buf).await;
            // Immediately abort socket with RST while 1 MiB response is still streaming.
            #[allow(deprecated)]
            let _ = s.set_linger(Some(std::time::Duration::ZERO));
            drop(s);
        }));
    }
    for h in handles {
        h.await.unwrap();
    }

    tokio::time::sleep(std::time::Duration::from_millis(150)).await;
    let pool = upstreams.get(&UpstreamPoolId::new("origin")).unwrap();
    assert_eq!(
        pool.endpoint_status(&origin_addr.to_string()),
        Some((true, false)),
        "client disconnects mid-stream must not open the upstream circuit breaker"
    );

    // Follow-up full 1 MiB request must succeed with 200 OK and exact length.
    let mut s = TcpStream::connect(edge).await.unwrap();
    s.write_all(b"GET /1m HTTP/1.1\r\nHost: example.com\r\nConnection: close\r\n\r\n")
        .await
        .unwrap();
    let mut buf = Vec::new();
    let (status, body) = read_one_h1_response(&mut s, &mut buf).await;
    assert_eq!(status, 200);
    assert_eq!(body.len(), BODY_LEN);

    let _ = shutdown_tx.send(true);
}

#[tokio::test]
async fn direct_h1_upstream_mid_stream_eof_still_trips_circuit_breaker() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let origin_addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        loop {
            let Ok((mut stream, _)) = listener.accept().await else {
                break;
            };
            tokio::spawn(async move {
                let mut req_buf = [0u8; 4096];
                let _ = stream.read(&mut req_buf).await;
                let hdr = "HTTP/1.1 200 OK\r\nContent-Type: application/octet-stream\r\nContent-Length: 1048576\r\nDate: Wed, 23 Dec 2026 00:00:00 GMT\r\n\r\n";
                let _ = stream.write_all(hdr.as_bytes()).await;
                let _ = stream.write_all(&[b'z'; 4096]).await;
                // Premature EOF mid-body simulates a broken upstream.
                drop(stream);
            });
        }
    });

    let (edge, _pipeline, upstreams, shutdown_tx) = setup_pure_edge(origin_addr, 3).await;

    for _ in 0..3 {
        let mut s = TcpStream::connect(edge).await.unwrap();
        s.write_all(b"GET /1m HTTP/1.1\r\nHost: example.com\r\n\r\n")
            .await
            .unwrap();
        let mut drain = Vec::new();
        let _ = s.read_to_end(&mut drain).await;
    }

    tokio::time::sleep(std::time::Duration::from_millis(50)).await;
    let pool = upstreams.get(&UpstreamPoolId::new("origin")).unwrap();
    assert_eq!(
        pool.endpoint_status(&origin_addr.to_string()),
        Some((true, true)),
        "repeated upstream mid-stream EOFs must open the circuit breaker"
    );

    let mut s = TcpStream::connect(edge).await.unwrap();
    s.write_all(b"GET /1m HTTP/1.1\r\nHost: example.com\r\nConnection: close\r\n\r\n")
        .await
        .unwrap();
    let mut buf = Vec::new();
    let (status, _) = read_one_h1_response(&mut s, &mut buf).await;
    assert_eq!(status, 503);

    let _ = shutdown_tx.send(true);
}
