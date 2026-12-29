//! Stage 3 end-to-end tests: CIDR ACL, 64-shard GCRA rate limit, HMAC-SHA256 URL Auth,
//! `dredge`/`dredge-chimera` rules, `Accept-Encoding` normalization + pure-Rust Gzip/Brotli
//! compression, shared `WafProfilePool` with per-site exemptions, cache-hit Phase 3/4 skip,
//! non-inspected MIME zero-buffer streaming, and OCSF (`class_uid: 4002`) emission.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::too_many_lines,
    clippy::similar_names
)]

use std::convert::Infallible;
use std::io::Read as _;
use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use brotli::Decompressor;
use bytes::Bytes;
use flate2::read::GzDecoder;
use http::header::{
    ACCEPT_ENCODING, CACHE_CONTROL, CONTENT_ENCODING, CONTENT_LENGTH, CONTENT_TYPE, HOST, LOCATION,
    RETRY_AFTER, VARY,
};
use http::{Request, Response, StatusCode};
use http_body_util::{BodyExt as _, Empty, Full, StreamBody};
use hyper::body::{Frame, Incoming};
use hyper::client::conn::http1;
use hyper::service::service_fn;
use hyper_util::rt::{TokioExecutor, TokioIo};
use hyper_util::server::conn::auto;
use nozdormu_edge::{
    EdgeConfig, EdgeExtensions, EdgeMode, EdgeRuntime, ListenersConfig, StandaloneCacheConfig,
    StandaloneHealthCheckConfig, StandaloneLbPolicy, StandaloneSiteCachePolicy,
    StandaloneSiteConfig, StandaloneSiteGovernanceConfig, StandaloneUpstreamConfig,
    StandaloneUrlAuthConfig, StandaloneWafProfileConfig, UpstreamEndpointConfig,
};
use nozdormu_edge_cache::X_CACHE_HEADER;
use nozdormu_edge_proxy::waf::mock::MockWafEngine;
use nozdormu_edge_proxy::{
    ConnContext, IngressProtocol, MemoryWafAuditSink, WafAuditSink, compute_bundle_sha256,
};
use nozdormu_edge_rules::build_signed_path;
use nozdormu_edge_upstream::empty_body;
use nozdormu_proto::{
    CompressionConfig, EdgeRuleAction, EdgeRuleConfig, IpAclConfig, RateLimitConfig, RateLimitKey,
    SiteWafBinding, UrlAuthMode, WafMode, WafProfileId,
};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::mpsc;

async fn send_h1_empty(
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

async fn send_h1_full(
    addr: SocketAddr,
    req: Request<Full<Bytes>>,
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
                        let count = hits.fetch_add(1, Ordering::SeqCst) + 1;
                        let path = req
                            .uri()
                            .path_and_query()
                            .map_or("/", http::uri::PathAndQuery::as_str)
                            .to_owned();
                        let ae = req
                            .headers()
                            .get(ACCEPT_ENCODING)
                            .and_then(|v| v.to_str().ok())
                            .unwrap_or("none")
                            .to_owned();
                        let x_rewritten = req
                            .headers()
                            .get("x-rule-tag")
                            .and_then(|v| v.to_str().ok())
                            .unwrap_or("")
                            .to_owned();

                        match req.uri().path() {
                            "/big-text" => {
                                let body = "NozdormuCDN-compressible-payload-".repeat(64);
                                Ok::<_, Infallible>(
                                    Response::builder()
                                        .status(StatusCode::OK)
                                        .header(CONTENT_TYPE, "text/plain; charset=utf-8")
                                        .header(CONTENT_LENGTH, body.len())
                                        .header("x-origin-ae", ae)
                                        .body(
                                            Full::new(Bytes::from(body))
                                                .map_err(|n| match n {})
                                                .boxed(),
                                        )
                                        .unwrap(),
                                )
                            }
                            "/already-encoded" => {
                                let raw = vec![0x1f, 0x8b, 0x08, 0x00];
                                Ok::<_, Infallible>(
                                    Response::builder()
                                        .status(StatusCode::OK)
                                        .header(CONTENT_ENCODING, "gzip")
                                        .body(
                                            Full::new(Bytes::from(raw))
                                                .map_err(|n| match n {})
                                                .boxed(),
                                        )
                                        .unwrap(),
                                )
                            }
                            "/cached-p3" => Ok::<_, Infallible>(
                                Response::builder()
                                    .status(StatusCode::OK)
                                    .header(CONTENT_TYPE, "text/plain")
                                    .header("x-origin-audit", "trigger-p3")
                                    .header(CACHE_CONTROL, "public, max-age=60")
                                    .body(
                                        Full::new(Bytes::from(format!("cached-ok-{count}")))
                                            .map_err(|n| match n {})
                                            .boxed(),
                                    )
                                    .unwrap(),
                            ),
                            "/leak-text" => Ok::<_, Infallible>(
                                Response::builder()
                                    .status(StatusCode::OK)
                                    .header(CONTENT_TYPE, "text/plain")
                                    .header(CACHE_CONTROL, "no-store")
                                    .body(
                                        Full::new(Bytes::from_static(b"secret:forbidden-leak"))
                                            .map_err(|n| match n {})
                                            .boxed(),
                                    )
                                    .unwrap(),
                            ),
                            "/stream-bin" => {
                                let (tx, rx) = mpsc::channel::<Result<Frame<Bytes>, Infallible>>(4);
                                tokio::spawn(async move {
                                    let _ = tx
                                        .send(Ok(Frame::data(Bytes::from_static(b"part1:"))))
                                        .await;
                                    tokio::time::sleep(Duration::from_millis(20)).await;
                                    let _ = tx
                                        .send(Ok(Frame::data(Bytes::from_static(
                                            b"forbidden-leak",
                                        ))))
                                        .await;
                                });
                                let stream = StreamBody::new(ChannelStream { rx }).boxed();
                                Ok::<_, Infallible>(
                                    Response::builder()
                                        .status(StatusCode::OK)
                                        .header(CONTENT_TYPE, "application/octet-stream")
                                        .header(CACHE_CONTROL, "no-store")
                                        .body(stream)
                                        .unwrap(),
                                )
                            }
                            _ => {
                                let body_bytes =
                                    req.into_body().collect().await.unwrap().to_bytes();
                                let body_str = String::from_utf8_lossy(&body_bytes);
                                Ok::<_, Infallible>(
                                    Response::builder()
                                        .status(StatusCode::OK)
                                        .header(CONTENT_TYPE, "text/plain")
                                        .header(CACHE_CONTROL, "no-store")
                                        .header("x-origin-path", path)
                                        .header("x-origin-ae", ae)
                                        .header("x-origin-rule-tag", x_rewritten)
                                        .body(
                                            Full::new(Bytes::from(format!(
                                                "ok:{count}:{body_str}"
                                            )))
                                            .map_err(|n| match n {})
                                            .boxed(),
                                        )
                                        .unwrap(),
                                )
                            }
                        }
                    }
                });
                let _ = server.serve_connection(TokioIo::new(stream), svc).await;
            });
        }
    });

    (addr, hits)
}

struct ChannelStream {
    rx: mpsc::Receiver<Result<Frame<Bytes>, Infallible>>,
}

impl futures_util::Stream for ChannelStream {
    type Item = Result<Frame<Bytes>, Infallible>;

    fn poll_next(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<Option<Self::Item>> {
        self.rx.poll_recv(cx)
    }
}

fn base_upstream(origin_addr: SocketAddr) -> StandaloneUpstreamConfig {
    StandaloneUpstreamConfig {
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
    }
}

#[tokio::test]
async fn stage3_acl_gcra_url_auth_rules_and_compression() {
    let (origin_addr, _hits) = spawn_echo_origin().await;

    let cfg = EdgeConfig {
        mode: EdgeMode::Standalone,
        listeners: ListenersConfig {
            http: vec!["127.0.0.1:0".parse().unwrap()],
            https: vec![],
        },
        cache: StandaloneCacheConfig {
            enabled: false,
            ..Default::default()
        },
        upstreams: vec![base_upstream(origin_addr)],
        sites: vec![
            StandaloneSiteConfig {
                id: "acl-site".to_owned(),
                hosts: vec!["acl.example.com".to_owned()],
                upstream_pool: "origin".to_owned(),
                origin_shield: None,
                h3_alt_svc: false,
                cache_policy: None,
            },
            StandaloneSiteConfig {
                id: "gov-site".to_owned(),
                hosts: vec!["gov.example.com".to_owned()],
                upstream_pool: "origin".to_owned(),
                origin_shield: None,
                h3_alt_svc: false,
                cache_policy: None,
            },
            StandaloneSiteConfig {
                id: "auth-site".to_owned(),
                hosts: vec!["auth.example.com".to_owned()],
                upstream_pool: "origin".to_owned(),
                origin_shield: None,
                h3_alt_svc: false,
                cache_policy: None,
            },
        ],
        site_governance: vec![
            StandaloneSiteGovernanceConfig {
                site_id: "acl-site".to_owned(),
                acl: IpAclConfig {
                    allow_cidrs: vec!["10.0.0.0/8".to_owned(), "2001:db8::/32".to_owned()],
                    deny_cidrs: vec!["10.1.0.0/16".to_owned(), "2001:db8:bad::/48".to_owned()],
                    default_allow: false,
                },
                ..Default::default()
            },
            StandaloneSiteGovernanceConfig {
                site_id: "gov-site".to_owned(),
                rate_limit: Some(RateLimitConfig {
                    requests_per_sec: 5,
                    burst: 2,
                    key_by: RateLimitKey::Header("x-client-key".to_owned()),
                }),
                rules: vec![
                    EdgeRuleConfig {
                        id: 1,
                        priority: 1,
                        match_host: Some("gov.example.com".to_owned()),
                        path_regex: "^/go/(.*)$".to_owned(),
                        caseless: false,
                        action: EdgeRuleAction::Redirect {
                            status: 301,
                            location_template: "https://target.example.com/$1".to_owned(),
                        },
                    },
                    EdgeRuleConfig {
                        id: 2,
                        priority: 2,
                        match_host: None,
                        path_regex: "^/v1/users/([0-9]+)$".to_owned(),
                        caseless: false,
                        action: EdgeRuleAction::RewritePath {
                            template: "/v2/accounts/$1".to_owned(),
                        },
                    },
                    EdgeRuleConfig {
                        id: 3,
                        priority: 3,
                        match_host: None,
                        path_regex: "^/v2/accounts/.*$".to_owned(),
                        caseless: false,
                        action: EdgeRuleAction::SetRequestHeader {
                            name: "x-rule-tag".to_owned(),
                            value: "rewritten-v2".to_owned(),
                        },
                    },
                    EdgeRuleConfig {
                        id: 4,
                        priority: 4,
                        match_host: None,
                        path_regex: "^/v2/accounts/.*$".to_owned(),
                        caseless: false,
                        action: EdgeRuleAction::SetResponseHeader {
                            name: "x-edge-rule".to_owned(),
                            value: "applied".to_owned(),
                        },
                    },
                ],
                compression: CompressionConfig {
                    gzip: true,
                    brotli: true,
                    min_bytes: 256,
                    level: 4,
                },
                ..Default::default()
            },
            StandaloneSiteGovernanceConfig {
                site_id: "auth-site".to_owned(),
                url_auth: Some(StandaloneUrlAuthConfig {
                    secret_id: "k1".to_owned(),
                    secret: "super-secret-url-auth".to_owned(),
                    ttl_secs: 600,
                    param_name: "sig".to_owned(),
                    sign_mode: UrlAuthMode::HmacSha256Hex,
                }),
                ..Default::default()
            },
        ],
        ..Default::default()
    };

    let handle = EdgeRuntime::start_with_extensions(
        &cfg,
        EdgeExtensions::new().with_waf_engine(Arc::new(MockWafEngine)),
    )
    .unwrap();
    let edge_addr = handle.http_addrs()[0];

    // 1. IPv4 & IPv6 CIDR ACL longest-prefix test directly through ProxyPipeline
    let make_ctx = |ip: &str| ConnContext {
        client_addr: format!("{ip}:50000").parse().unwrap(),
        local_addr: edge_addr,
        is_tls: false,
        tls_sni: None,
        protocol: IngressProtocol::Http1,
    };
    let req_acl = |host: &str| {
        Request::builder()
            .uri("/hello")
            .header(HOST, host)
            .body(empty_body())
            .unwrap()
    };

    assert_eq!(
        handle
            .pipeline()
            .handle(req_acl("acl.example.com"), &make_ctx("10.2.3.4"))
            .await
            .status(),
        StatusCode::OK
    );
    assert_eq!(
        handle
            .pipeline()
            .handle(req_acl("acl.example.com"), &make_ctx("10.1.9.9"))
            .await
            .status(),
        StatusCode::FORBIDDEN
    );
    assert_eq!(
        handle
            .pipeline()
            .handle(req_acl("acl.example.com"), &make_ctx("[2001:db8:1::1]"))
            .await
            .status(),
        StatusCode::OK
    );
    assert_eq!(
        handle
            .pipeline()
            .handle(req_acl("acl.example.com"), &make_ctx("[2001:db8:bad::1]"))
            .await
            .status(),
        StatusCode::FORBIDDEN
    );
    assert_eq!(
        handle
            .pipeline()
            .handle(req_acl("acl.example.com"), &make_ctx("198.51.100.1"))
            .await
            .status(),
        StatusCode::FORBIDDEN
    );

    // 2. GCRA burst (2 allowed, 3rd -> 429) & bucket isolation
    for i in 0..2 {
        let (st, _, _) = send_h1_empty(
            edge_addr,
            Request::builder()
                .uri("/ok")
                .header(HOST, "gov.example.com")
                .header("x-client-key", "user-a")
                .body(Empty::new())
                .unwrap(),
        )
        .await;
        assert_eq!(st, StatusCode::OK, "burst request {i} should pass");
    }
    let (st_429, hdrs_429, _) = send_h1_empty(
        edge_addr,
        Request::builder()
            .uri("/ok")
            .header(HOST, "gov.example.com")
            .header("x-client-key", "user-a")
            .body(Empty::new())
            .unwrap(),
    )
    .await;
    assert_eq!(st_429, StatusCode::TOO_MANY_REQUESTS);
    assert!(hdrs_429.contains_key(RETRY_AFTER));

    // Different key still succeeds
    let (st_b, _, _) = send_h1_empty(
        edge_addr,
        Request::builder()
            .uri("/ok")
            .header(HOST, "gov.example.com")
            .header("x-client-key", "user-b")
            .body(Empty::new())
            .unwrap(),
    )
    .await;
    assert_eq!(st_b, StatusCode::OK);

    // 3. `dredge-chimera` $1 capture redirect & rewrite + set request/response headers
    let (st_redir, hdrs_redir, _) = send_h1_empty(
        edge_addr,
        Request::builder()
            .uri("/go/docs/intro")
            .header(HOST, "gov.example.com")
            .header("x-client-key", "redir-user")
            .body(Empty::new())
            .unwrap(),
    )
    .await;
    assert_eq!(st_redir, StatusCode::MOVED_PERMANENTLY);
    assert_eq!(
        hdrs_redir.get(LOCATION).unwrap(),
        "https://target.example.com/docs/intro"
    );

    let (st_rw, hdrs_rw, _) = send_h1_empty(
        edge_addr,
        Request::builder()
            .uri("/v1/users/42?detail=1")
            .header(HOST, "gov.example.com")
            .header("x-client-key", "rw-user")
            .body(Empty::new())
            .unwrap(),
    )
    .await;
    assert_eq!(st_rw, StatusCode::OK);
    assert_eq!(
        hdrs_rw.get("x-origin-path").unwrap(),
        "/v2/accounts/42?detail=1"
    );
    assert_eq!(hdrs_rw.get("x-origin-rule-tag").unwrap(), "rewritten-v2");
    assert_eq!(hdrs_rw.get("x-edge-rule").unwrap(), "applied");

    // 4. Accept-Encoding normalization + Brotli & Gzip compression
    let (st_br, hdrs_br, body_br) = send_h1_empty(
        edge_addr,
        Request::builder()
            .uri("/big-text")
            .header(HOST, "gov.example.com")
            .header("x-client-key", "comp-br")
            .header(ACCEPT_ENCODING, "gzip, deflate, br")
            .body(Empty::new())
            .unwrap(),
    )
    .await;
    assert_eq!(st_br, StatusCode::OK);
    assert_eq!(hdrs_br.get("x-origin-ae").unwrap(), "br");
    assert_eq!(hdrs_br.get(CONTENT_ENCODING).unwrap(), "br");
    assert_eq!(hdrs_br.get(VARY).unwrap(), "Accept-Encoding");
    let mut dec_br = Decompressor::new(body_br.as_ref(), 4096);
    let mut plain_br = String::new();
    dec_br.read_to_string(&mut plain_br).unwrap();
    assert_eq!(plain_br, "NozdormuCDN-compressible-payload-".repeat(64));

    let (st_gz, hdrs_gz, body_gz) = send_h1_empty(
        edge_addr,
        Request::builder()
            .uri("/big-text")
            .header(HOST, "gov.example.com")
            .header("x-client-key", "comp-gz")
            .header(ACCEPT_ENCODING, "br;q=0, gzip;q=0.9")
            .body(Empty::new())
            .unwrap(),
    )
    .await;
    assert_eq!(st_gz, StatusCode::OK);
    assert_eq!(hdrs_gz.get("x-origin-ae").unwrap(), "gzip");
    assert_eq!(hdrs_gz.get(CONTENT_ENCODING).unwrap(), "gzip");
    let mut dec_gz = GzDecoder::new(body_gz.as_ref());
    let mut plain_gz = String::new();
    dec_gz.read_to_string(&mut plain_gz).unwrap();
    assert_eq!(plain_gz, "NozdormuCDN-compressible-payload-".repeat(64));

    // Skip already encoded responses
    let (st_skip, hdrs_skip, body_skip) = send_h1_empty(
        edge_addr,
        Request::builder()
            .uri("/already-encoded")
            .header(HOST, "gov.example.com")
            .header("x-client-key", "comp-skip")
            .header(ACCEPT_ENCODING, "br, gzip")
            .body(Empty::new())
            .unwrap(),
    )
    .await;
    assert_eq!(st_skip, StatusCode::OK);
    assert_eq!(hdrs_skip.get(CONTENT_ENCODING).unwrap(), "gzip");
    assert_eq!(body_skip.as_ref(), &[0x1f, 0x8b, 0x08, 0x00]);

    // 5. URL Auth allow / deny / expired
    let now_secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs();
    let valid_uri = build_signed_path(
        b"super-secret-url-auth",
        "/media/video.mp4",
        now_secs + 120,
        "sig",
        UrlAuthMode::HmacSha256Hex,
    );
    let (st_auth_ok, _, _) = send_h1_empty(
        edge_addr,
        Request::builder()
            .uri(valid_uri.as_str())
            .header(HOST, "auth.example.com")
            .body(Empty::new())
            .unwrap(),
    )
    .await;
    assert_eq!(st_auth_ok, StatusCode::OK);

    let expired_uri = build_signed_path(
        b"super-secret-url-auth",
        "/media/video.mp4",
        now_secs.saturating_sub(10),
        "sig",
        UrlAuthMode::HmacSha256Hex,
    );
    let (st_auth_exp, _, _) = send_h1_empty(
        edge_addr,
        Request::builder()
            .uri(expired_uri.as_str())
            .header(HOST, "auth.example.com")
            .body(Empty::new())
            .unwrap(),
    )
    .await;
    assert_eq!(st_auth_exp, StatusCode::FORBIDDEN);

    let (st_auth_tamper, _, _) = send_h1_empty(
        edge_addr,
        Request::builder()
            .uri(
                valid_uri
                    .replace("/media/video.mp4", "/media/other.mp4")
                    .as_str(),
            )
            .header(HOST, "auth.example.com")
            .body(Empty::new())
            .unwrap(),
    )
    .await;
    assert_eq!(st_auth_tamper, StatusCode::FORBIDDEN);

    handle.shutdown().await;
}

#[tokio::test]
async fn stage3_shared_waf_pool_exemptions_cache_skip_mime_streaming_and_ocsf() {
    let (origin_addr, origin_hits) = spawn_echo_origin().await;

    let directives = r#"
SecRuleEngine On
SecRequestBodyAccess On
SecResponseBodyAccess On
SecResponseBodyMimeType text/plain text/html
SecRule REQUEST_HEADERS:Content-Type "^application/json" "id:9001,phase:1,t:lowercase,pass,nolog,ctl:requestBodyProcessor=JSON"
SecRule REQUEST_HEADERS:X-Block-P1 "@streq evil" "id:9101,phase:1,deny,log,status:403,tag:'header-attack',msg:'Phase1 blocked'"
SecRule ARGS|REQUEST_BODY "@rx union\s+select" "id:9201,phase:2,deny,log,status:403,tag:'sqli',msg:'SQLi blocked'"
SecRule RESPONSE_HEADERS:X-Origin-Audit "@streq trigger-p3" "id:9301,phase:3,pass,log,auditlog,tag:'p3-audit',msg:'Origin header audited'"
SecRule RESPONSE_BODY "@rx forbidden-leak" "id:9401,phase:4,deny,log,status:502,tag:'dlp',msg:'Response DLP leak'"
"#;
    let shared_sha =
        compute_bundle_sha256(&[("/waf.conf".to_owned(), directives.as_bytes().to_vec())]);

    let cfg = EdgeConfig {
        mode: EdgeMode::Standalone,
        listeners: ListenersConfig {
            http: vec!["127.0.0.1:0".parse().unwrap()],
            https: vec![],
        },
        cache: StandaloneCacheConfig {
            enabled: true,
            ..Default::default()
        },
        upstreams: vec![base_upstream(origin_addr)],
        waf_profiles: vec![
            StandaloneWafProfileConfig {
                id: "waf-a".to_owned(),
                content_sha256: Some(shared_sha),
                directives: Some(directives.to_owned()),
                files: Vec::new(),
                ..Default::default()
            },
            StandaloneWafProfileConfig {
                id: "waf-b".to_owned(),
                content_sha256: Some(shared_sha),
                directives: Some(directives.to_owned()),
                files: Vec::new(),
                ..Default::default()
            },
        ],
        sites: vec![
            StandaloneSiteConfig {
                id: "site-a".to_owned(),
                hosts: vec!["a.waf.example.com".to_owned()],
                upstream_pool: "origin".to_owned(),
                origin_shield: None,
                h3_alt_svc: false,
                cache_policy: Some(StandaloneSiteCachePolicy::default()),
            },
            StandaloneSiteConfig {
                id: "site-b".to_owned(),
                hosts: vec!["b.waf.example.com".to_owned()],
                upstream_pool: "origin".to_owned(),
                origin_shield: None,
                h3_alt_svc: false,
                cache_policy: Some(StandaloneSiteCachePolicy::default()),
            },
        ],
        site_governance: vec![
            StandaloneSiteGovernanceConfig {
                site_id: "site-a".to_owned(),
                waf: SiteWafBinding {
                    profile_id: Some(WafProfileId::new("waf-a")),
                    mode: WafMode::On,
                    ..Default::default()
                },
                ..Default::default()
            },
            StandaloneSiteGovernanceConfig {
                site_id: "site-b".to_owned(),
                waf: SiteWafBinding {
                    profile_id: Some(WafProfileId::new("waf-b")),
                    mode: WafMode::On,
                    disabled_rule_ids: vec![9101],
                    disabled_tags: vec!["sqli".to_owned()],
                    ..Default::default()
                },
                ..Default::default()
            },
        ],
        ..Default::default()
    };

    let audit_sink = Arc::new(MemoryWafAuditSink::new(128));
    let handle = EdgeRuntime::start_with_extensions(
        &cfg,
        EdgeExtensions::new()
            .with_waf_engine(Arc::new(MockWafEngine))
            .with_waf_audit_sink(Arc::clone(&audit_sink) as Arc<dyn WafAuditSink>),
    )
    .unwrap();
    let edge_addr = handle.http_addrs()[0];

    // 1. Verify content-hashed WafStore deduplicated `waf-a` and `waf-b` to 1 compiled instance!
    assert_eq!(handle.waf_store().unique_compiled_count(), 1);
    assert!(
        handle
            .waf_store()
            .shares_compiled_instance(&WafProfileId::new("waf-a"), &WafProfileId::new("waf-b"))
    );

    // 2. Site A blocks Phase 1 header attack (403) + emits OCSF JSON (`class_uid: 4002`)
    let (st_a1, _, _) = send_h1_empty(
        edge_addr,
        Request::builder()
            .uri("/hello")
            .header(HOST, "a.waf.example.com")
            .header("x-block-p1", "evil")
            .body(Empty::new())
            .unwrap(),
    )
    .await;
    assert_eq!(st_a1, StatusCode::FORBIDDEN);

    // Site B exempts rule 9101 by ID without recompilation -> 200 OK
    let (st_b1, _, _) = send_h1_empty(
        edge_addr,
        Request::builder()
            .uri("/hello")
            .header(HOST, "b.waf.example.com")
            .header("x-block-p1", "evil")
            .body(Empty::new())
            .unwrap(),
    )
    .await;
    assert_eq!(st_b1, StatusCode::OK);

    // 3. Site A blocks Phase 2 POST body SQLi (403), Site B exempts by tag `"sqli"` -> 200 OK
    let (st_a2, _, _) = send_h1_full(
        edge_addr,
        Request::builder()
            .method("POST")
            .uri("/api/login")
            .header(HOST, "a.waf.example.com")
            .header(CONTENT_TYPE, "application/json")
            .body(Full::new(Bytes::from_static(b"{\"q\":\"union select 1\"}")))
            .unwrap(),
    )
    .await;
    assert_eq!(st_a2, StatusCode::FORBIDDEN);

    let (st_b2, _, _) = send_h1_full(
        edge_addr,
        Request::builder()
            .method("POST")
            .uri("/api/login")
            .header(HOST, "b.waf.example.com")
            .header(CONTENT_TYPE, "application/json")
            .body(Full::new(Bytes::from_static(b"{\"q\":\"union select 1\"}")))
            .unwrap(),
    )
    .await;
    assert_eq!(st_b2, StatusCode::OK);

    // 4. Cache MISS runs WAF Phase 3 (triggers rule 9301 -> +1 OCSF event);
    //    subsequent Cache HIT skips WAF Phase 3/4 (0 new OCSF events)!
    let events_before_cache = audit_sink.len();
    let (st_miss, hdrs_miss, body_miss) = send_h1_empty(
        edge_addr,
        Request::builder()
            .uri("/cached-p3")
            .header(HOST, "a.waf.example.com")
            .body(Empty::new())
            .unwrap(),
    )
    .await;
    assert_eq!(st_miss, StatusCode::OK);
    assert_eq!(hdrs_miss.get(X_CACHE_HEADER).unwrap(), "MISS");
    let events_after_miss = audit_sink.len();
    assert_eq!(events_after_miss, events_before_cache + 1);
    let hits_before_second = origin_hits.load(Ordering::SeqCst);

    let (st_hit, hdrs_hit, body_hit) = send_h1_empty(
        edge_addr,
        Request::builder()
            .uri("/cached-p3")
            .header(HOST, "a.waf.example.com")
            .body(Empty::new())
            .unwrap(),
    )
    .await;
    assert_eq!(st_hit, StatusCode::OK);
    assert_eq!(hdrs_hit.get(X_CACHE_HEADER).unwrap(), "HIT");
    assert_eq!(body_hit, body_miss);
    assert_eq!(origin_hits.load(Ordering::SeqCst), hits_before_second);
    // Zero additional WAF Phase 3/4 evaluations on cache HIT!
    assert_eq!(audit_sink.len(), events_after_miss);

    // 5. Phase 4 inspected MIME (`text/plain`) blocks DLP leak (`502`), while non-inspected MIME
    //    (`application/octet-stream`) streams directly with zero WAF buffering (`200 OK`)!
    let (st_dlp, _, _) = send_h1_empty(
        edge_addr,
        Request::builder()
            .uri("/leak-text")
            .header(HOST, "a.waf.example.com")
            .body(Empty::new())
            .unwrap(),
    )
    .await;
    assert_eq!(st_dlp, StatusCode::BAD_GATEWAY);

    let (st_bin, _, body_bin) = send_h1_empty(
        edge_addr,
        Request::builder()
            .uri("/stream-bin")
            .header(HOST, "a.waf.example.com")
            .body(Empty::new())
            .unwrap(),
    )
    .await;
    assert_eq!(st_bin, StatusCode::OK);
    assert_eq!(body_bin.as_ref(), b"part1:forbidden-leak");

    // 6. Verify OCSF (`class_uid: 4002`) JSON events recorded in sink
    let recorded = audit_sink.snapshot();
    assert!(recorded.len() >= 4);
    for (site_id, json_bytes) in &recorded {
        assert_eq!(site_id.as_str(), "site-a");
        let parsed: serde_json::Value = serde_json::from_slice(json_bytes).unwrap();
        assert_eq!(parsed["class_uid"], 4002);
        assert_eq!(parsed["category_uid"], 4);
        let ids = parsed["finding_info"]["triggered_rule_ids"]
            .as_array()
            .unwrap();
        assert_ne!(ids.len(), 0);
    }

    handle.shutdown().await;
}

#[tokio::test]
async fn stage3_skip_waf_on_cache_hit_bypasses_waf_only_on_fresh_l1_hits() {
    let origin_hits = Arc::new(AtomicUsize::new(0));
    let hits_clone = Arc::clone(&origin_hits);
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let origin_addr = listener.local_addr().unwrap();

    tokio::spawn(async move {
        loop {
            let Ok((stream, _)) = listener.accept().await else {
                break;
            };
            let hits = Arc::clone(&hits_clone);
            tokio::spawn(async move {
                let svc = service_fn(move |_req: Request<Incoming>| {
                    let hits = Arc::clone(&hits);
                    async move {
                        hits.fetch_add(1, Ordering::SeqCst);
                        Ok::<_, Infallible>(
                            Response::builder()
                                .status(StatusCode::OK)
                                .header(CONTENT_TYPE, "text/plain")
                                .header("cache-control", "public, max-age=60")
                                .body(Full::new(Bytes::from_static(b"cached-ok")))
                                .unwrap(),
                        )
                    }
                });
                let _ = auto::Builder::new(TokioExecutor::new())
                    .serve_connection(TokioIo::new(stream), svc)
                    .await;
            });
        }
    });

    let ruleset = r#"
SecRuleEngine On
SecRequestBodyAccess On
SecResponseBodyAccess Off
SecRule REQUEST_HEADERS:Content-Type "^application/json" "id:9200,phase:1,t:lowercase,pass,nolog,ctl:requestBodyProcessor=JSON"
SecRule REQUEST_HEADERS:x-waf-block "@streq evil" "id:9201,phase:1,deny,status:403,log,tag:'p1'"
SecRule ARGS|REQUEST_BODY "@contains union select" "id:9202,phase:2,deny,status:403,log,tag:'sqli'"
"#;
    let ruleset_sha =
        compute_bundle_sha256(&[("/waf.conf".to_owned(), ruleset.as_bytes().to_vec())]);

    let cfg = EdgeConfig {
        mode: EdgeMode::Standalone,
        listeners: ListenersConfig {
            http: vec!["127.0.0.1:0".parse().unwrap()],
            https: vec![],
        },
        cache: StandaloneCacheConfig {
            enabled: true,
            l1_max_bytes: 4 * 1024 * 1024,
            skip_waf_on_cache_hit: true,
            ..Default::default()
        },
        upstreams: vec![base_upstream(origin_addr)],
        sites: vec![StandaloneSiteConfig {
            id: "site-fast".to_owned(),
            hosts: vec!["fast.waf.example.com".to_owned()],
            upstream_pool: "origin".to_owned(),
            origin_shield: None,
            h3_alt_svc: false,
            cache_policy: Some(StandaloneSiteCachePolicy::default()),
        }],
        waf_profiles: vec![StandaloneWafProfileConfig {
            id: "p-fast".to_owned(),
            content_sha256: Some(ruleset_sha),
            directives: Some(ruleset.to_owned()),
            files: Vec::new(),
            ..Default::default()
        }],
        site_governance: vec![StandaloneSiteGovernanceConfig {
            site_id: "site-fast".to_owned(),
            waf: SiteWafBinding {
                mode: WafMode::On,
                profile_id: Some(WafProfileId::new("p-fast")),
                disabled_rule_ids: Vec::new(),
                disabled_rule_ranges: Vec::new(),
                disabled_tags: Vec::new(),
            },
            ..Default::default()
        }],
        ..Default::default()
    };

    let handle = EdgeRuntime::start_with_extensions(
        &cfg,
        EdgeExtensions::new().with_waf_engine(Arc::new(MockWafEngine)),
    )
    .unwrap();
    let edge_addr = handle.http_addrs()[0];

    // 1. Prime L1 cache with a benign GET (MISS -> 200 OK).
    let (st_miss, hdrs_miss, body_miss) = send_h1_empty(
        edge_addr,
        Request::builder()
            .uri("/static.txt")
            .header(HOST, "fast.waf.example.com")
            .body(Empty::new())
            .unwrap(),
    )
    .await;
    assert_eq!(st_miss, StatusCode::OK);
    assert_eq!(hdrs_miss.get(X_CACHE_HEADER).unwrap(), "MISS");
    assert_eq!(body_miss.as_ref(), b"cached-ok");
    let hits_after_prime = origin_hits.load(Ordering::SeqCst);

    // 2. Fresh L1 cache HIT bypasses WAF Phase 1 (even with x-waf-block: evil).
    let (st_hit, hdrs_hit, body_hit) = send_h1_empty(
        edge_addr,
        Request::builder()
            .uri("/static.txt")
            .header(HOST, "fast.waf.example.com")
            .header("x-waf-block", "evil")
            .body(Empty::new())
            .unwrap(),
    )
    .await;
    assert_eq!(st_hit, StatusCode::OK);
    assert_eq!(hdrs_hit.get(X_CACHE_HEADER).unwrap(), "HIT");
    assert_eq!(body_hit.as_ref(), b"cached-ok");
    assert_eq!(origin_hits.load(Ordering::SeqCst), hits_after_prime);

    // 3. Cache MISS still passes through WAF Phase 1 -> 403 Forbidden.
    let (st_miss_block, _, _) = send_h1_empty(
        edge_addr,
        Request::builder()
            .uri("/uncached.txt")
            .header(HOST, "fast.waf.example.com")
            .header("x-waf-block", "evil")
            .body(Empty::new())
            .unwrap(),
    )
    .await;
    assert_eq!(st_miss_block, StatusCode::FORBIDDEN);

    // 4. POST to cached URI still passes through WAF Phase 2 -> 403 Forbidden.
    let (st_post_block, _, _) = send_h1_full(
        edge_addr,
        Request::builder()
            .method("POST")
            .uri("/static.txt")
            .header(HOST, "fast.waf.example.com")
            .header(CONTENT_TYPE, "application/json")
            .body(Full::new(Bytes::from_static(b"{\"q\":\"union select 1\"}")))
            .unwrap(),
    )
    .await;
    assert_eq!(st_post_block, StatusCode::FORBIDDEN);

    handle.shutdown().await;
}

#[tokio::test]
async fn accept_encoding_payload_is_not_stripped_before_waf_phase1() {
    let (origin_addr, _hits) = spawn_echo_origin().await;
    let rules = r#"
SecRuleEngine On
SecRequestBodyAccess On
SecRule REQUEST_HEADERS:Accept-Encoding "@rx \(\)\s*\{\s*:\s*;\s*\}" "id:991001,phase:1,deny,log,status:403,msg:'Shellshock in Accept-Encoding'"
"#;
    let cfg = EdgeConfig {
        mode: EdgeMode::Standalone,
        reuse_port: false,
        listeners_per_addr: 1,
        listeners: ListenersConfig {
            http: vec![SocketAddr::from(([127, 0, 0, 1], 0))],
            ..Default::default()
        },
        upstreams: vec![base_upstream(origin_addr)],
        waf_profiles: vec![StandaloneWafProfileConfig {
            id: "ae-guard".to_owned(),
            directives: Some(rules.to_owned()),
            ..Default::default()
        }],
        sites: vec![StandaloneSiteConfig {
            id: "s1".to_owned(),
            hosts: vec!["ae.example.test".to_owned()],
            upstream_pool: "origin".to_owned(),
            ..Default::default()
        }],
        site_governance: vec![StandaloneSiteGovernanceConfig {
            site_id: "s1".to_owned(),
            compression: CompressionConfig {
                gzip: true,
                brotli: true,
                ..Default::default()
            },
            waf: SiteWafBinding {
                profile_id: Some(WafProfileId::new("ae-guard")),
                mode: WafMode::On,
                ..Default::default()
            },
            ..Default::default()
        }],
        ..Default::default()
    };
    let handle = EdgeRuntime::start_with_extensions(
        &cfg,
        EdgeExtensions::new().with_waf_engine(Arc::new(MockWafEngine)),
    )
    .unwrap();
    let edge_addr = handle.http_addrs()[0];

    let (st, _, _) = send_h1_empty(
        edge_addr,
        Request::builder()
            .uri("/test")
            .header(HOST, "ae.example.test")
            .header("accept-encoding", "() { :; }; echo pwned")
            .body(Empty::new())
            .unwrap(),
    )
    .await;
    assert_eq!(st, StatusCode::FORBIDDEN);
    handle.shutdown().await;
}

#[tokio::test]
async fn get_request_with_body_is_inspected_by_waf_phase2() {
    let (origin_addr, _hits) = spawn_echo_origin().await;
    let rules = r#"
SecRuleEngine On
SecRequestBodyAccess On
SecRule REQUEST_BODY|ARGS_POST "@rx ;\+cat" "id:992001,phase:2,deny,log,status:403,msg:'RCE in GET body'"
"#;
    let cfg = EdgeConfig {
        mode: EdgeMode::Standalone,
        reuse_port: false,
        listeners_per_addr: 1,
        listeners: ListenersConfig {
            http: vec![SocketAddr::from(([127, 0, 0, 1], 0))],
            ..Default::default()
        },
        upstreams: vec![base_upstream(origin_addr)],
        waf_profiles: vec![StandaloneWafProfileConfig {
            id: "get-body-guard".to_owned(),
            directives: Some(rules.to_owned()),
            ..Default::default()
        }],
        sites: vec![StandaloneSiteConfig {
            id: "s1".to_owned(),
            hosts: vec!["gb.example.test".to_owned()],
            upstream_pool: "origin".to_owned(),
            ..Default::default()
        }],
        site_governance: vec![StandaloneSiteGovernanceConfig {
            site_id: "s1".to_owned(),
            waf: SiteWafBinding {
                profile_id: Some(WafProfileId::new("get-body-guard")),
                mode: WafMode::On,
                ..Default::default()
            },
            ..Default::default()
        }],
        ..Default::default()
    };
    let handle = EdgeRuntime::start_with_extensions(
        &cfg,
        EdgeExtensions::new().with_waf_engine(Arc::new(MockWafEngine)),
    )
    .unwrap();
    let edge_addr = handle.http_addrs()[0];

    let (st, _, _) = send_h1_full(
        edge_addr,
        Request::builder()
            .method("GET")
            .uri("/search")
            .header(HOST, "gb.example.test")
            .header(CONTENT_TYPE, "application/json")
            .body(Full::new(Bytes::from_static(
                b"{\"cmd\":\";+cat /etc/passwd\"}",
            )))
            .unwrap(),
    )
    .await;
    assert_eq!(st, StatusCode::FORBIDDEN);
    handle.shutdown().await;
}
