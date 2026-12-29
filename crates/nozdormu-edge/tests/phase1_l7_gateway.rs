//! Phase 1 E2E integration tests covering:
//! 1. Mixed-route fast-path isolation (`/api` direct H1, `/static` L1 cache, `/admin` WAF + filter).
//! 2. Gateway API filters (`UrlRewrite`, `RequestRedirect`, `Cors`, `ResponseHeaderModifier`),
//!    weighted backend split, bounded retry, and backend timeout.
//! 3. Cleartext `h2c` prior-knowledge gRPC upstream forwarding with HTTP/2 trailer preservation.
//! 4. Diff-aware `EndpointSlice` reconciliation (`Draining` skip/fallback, preserved `endpoint_id`,
//!    `endpoint_gc_epoch` bump) plus TCP & gRPC health probing.

#![allow(clippy::expect_used, clippy::unwrap_used)]

use std::convert::Infallible;
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::task::{Context, Poll};
use std::time::Duration;

use http::{HeaderMap, HeaderValue, Method, Request, Response, StatusCode};
use http_body_util::{BodyExt as _, Full};
use hyper::body::{Body, Bytes, Frame, Incoming};
use hyper::server::conn::{http1, http2};
use hyper::service::service_fn;
use hyper_util::rt::{TokioExecutor, TokioIo};
use nozdormu_edge_cache::{CacheConfig, CacheEngine};
use nozdormu_edge_proxy::waf::mock::MockWafEngine;
use nozdormu_edge_proxy::{
    ConnContext, IngressProtocol, ProxyPipeline, WafEngine as _, compute_bundle_sha256,
};
use nozdormu_edge_upstream::{
    SendOptions, UpstreamPoolManager, current_endpoint_gc_epoch, empty_body, full_body,
};
use nozdormu_gateway_ir::{
    CorsPolicy, EndpointStatus, FeatureOverride, GatewayEndpointSpec, GatewayHealthCheckSpec,
    GatewayLbPolicy, GlobalFeatureGates, HeaderOp, L7RouteSpec, PathMatch, PathRewrite,
    RetryPolicy, RouteFeatureFlags, RouteFeaturePolicy, RouteFilter, RouteId, RouteMatch,
    SessionAffinityPolicy, TimeoutPolicy, UpstreamPoolSpec, UpstreamProtocol, WeightedBackendRef,
};
use nozdormu_proto::{
    CachePolicyConfig, CompressionConfig, SiteId, SiteWafBinding, UpstreamPoolId, WafMode,
    WafProfileConfig, WafProfileId,
};
use tokio::net::TcpListener;

async fn spawn_tagged_h1(tag: &'static str, delay_ms: u64) -> (SocketAddr, Arc<AtomicU64>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let hits = Arc::new(AtomicU64::new(0));
    let hits_c = Arc::clone(&hits);
    tokio::spawn(async move {
        loop {
            let Ok((stream, _)) = listener.accept().await else {
                break;
            };
            let hits = Arc::clone(&hits_c);
            tokio::spawn(async move {
                let svc = service_fn(move |req: Request<Incoming>| {
                    let hits = Arc::clone(&hits);
                    async move {
                        if delay_ms > 0 {
                            tokio::time::sleep(Duration::from_millis(delay_ms)).await;
                        }
                        let n = hits.fetch_add(1, Ordering::Relaxed) + 1;
                        let hdr = req
                            .headers()
                            .get("x-gw-injected")
                            .and_then(|v| v.to_str().ok())
                            .unwrap_or("");
                        let body = format!("{tag}:{n}:{}:{hdr}", req.uri().path());
                        Ok::<_, Infallible>(
                            Response::builder()
                                .status(StatusCode::OK)
                                .header("cache-control", "public, max-age=60")
                                .header("content-length", body.len())
                                .body(Full::new(Bytes::from(body)))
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
    (addr, hits)
}

async fn spawn_flaky_h1() -> (SocketAddr, Arc<AtomicU64>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let attempts = Arc::new(AtomicU64::new(0));
    let att_c = Arc::clone(&attempts);
    tokio::spawn(async move {
        loop {
            let Ok((stream, _)) = listener.accept().await else {
                break;
            };
            let att = Arc::clone(&att_c);
            tokio::spawn(async move {
                let svc = service_fn(move |_req: Request<Incoming>| {
                    let att = Arc::clone(&att);
                    async move {
                        let n = att.fetch_add(1, Ordering::Relaxed) + 1;
                        if n == 1 {
                            Ok::<_, Infallible>(
                                Response::builder()
                                    .status(StatusCode::SERVICE_UNAVAILABLE)
                                    .body(Full::new(Bytes::from_static(b"retry-me")))
                                    .unwrap(),
                            )
                        } else {
                            Ok::<_, Infallible>(
                                Response::builder()
                                    .status(StatusCode::OK)
                                    .body(Full::new(Bytes::from_static(b"recovered")))
                                    .unwrap(),
                            )
                        }
                    }
                });
                let _ = http1::Builder::new()
                    .serve_connection(TokioIo::new(stream), svc)
                    .await;
            });
        }
    });
    (addr, attempts)
}

struct DataThenTrailers {
    data: Option<Bytes>,
    trailers: Option<HeaderMap>,
}

impl Body for DataThenTrailers {
    type Data = Bytes;
    type Error = Infallible;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        _cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Self::Data>, Self::Error>>> {
        if let Some(d) = self.data.take() {
            return Poll::Ready(Some(Ok(Frame::data(d))));
        }
        if let Some(t) = self.trailers.take() {
            return Poll::Ready(Some(Ok(Frame::trailers(t))));
        }
        Poll::Ready(None)
    }
}

async fn spawn_h2c_grpc_server() -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        loop {
            let Ok((stream, _)) = listener.accept().await else {
                break;
            };
            tokio::spawn(async move {
                let svc = service_fn(|req: Request<Incoming>| async move {
                    let is_health = req.uri().path() == "/grpc.health.v1.Health/Check";
                    let payload = if is_health {
                        // gRPC uncompressed frame wrapping HealthCheckResponse { status: SERVING(1) }
                        Bytes::from_static(&[0, 0, 0, 0, 2, 0x08, 0x01])
                    } else {
                        Bytes::from_static(b"grpc-payload")
                    };
                    let mut trailers = HeaderMap::new();
                    trailers.insert("grpc-status", HeaderValue::from_static("0"));
                    trailers.insert("grpc-message", HeaderValue::from_static("ok"));
                    Ok::<_, Infallible>(
                        Response::builder()
                            .status(StatusCode::OK)
                            .header("content-type", "application/grpc")
                            .body(DataThenTrailers {
                                data: Some(payload),
                                trailers: Some(trailers),
                            })
                            .unwrap(),
                    )
                });
                let _ = http2::Builder::new(TokioExecutor::new())
                    .serve_connection(TokioIo::new(stream), svc)
                    .await;
            });
        }
    });
    addr
}

fn pool_spec(
    id: &str,
    addrs: Vec<(SocketAddr, EndpointStatus)>,
    proto: UpstreamProtocol,
) -> UpstreamPoolSpec {
    UpstreamPoolSpec {
        id: UpstreamPoolId::new(id),
        endpoints: addrs
            .into_iter()
            .map(|(a, status)| GatewayEndpointSpec {
                addr: a.to_string(),
                weight: 1,
                tls: false,
                status,
            })
            .collect(),
        protocol: proto,
        lb_policy: GatewayLbPolicy::RoundRobin,
        health_check: GatewayHealthCheckSpec::default(),
        origin_sni: None,
        origin_mtls: None,
        pqc_strict: false,
        outlier_detection: None,
        session_affinity: SessionAffinityPolicy::None,
        proxy_protocol_v2_outbound: false,
    }
}

fn base_route(id: &str, host: &str, path: PathMatch, pool: &str) -> L7RouteSpec {
    L7RouteSpec {
        id: RouteId::new(id),
        site_id: SiteId::new(id),
        gateway_id: None,
        listener_port: None,
        namespace: "prod".to_owned(),
        name: id.to_owned(),
        creation_timestamp_unix: 100,
        is_grpc: false,
        matches: vec![RouteMatch {
            hostnames: vec![host.to_owned()],
            path: Some(path),
            ..Default::default()
        }],
        filters: Vec::new(),
        backends: vec![WeightedBackendRef {
            pool_id: UpstreamPoolId::new(pool),
            weight: 1,
            filters: Vec::new(),
        }],
        static_dir: None,
        module: None,
        timeouts: None,
        retry: None,
        policy: RouteFeaturePolicy {
            compression: CompressionConfig {
                gzip: false,
                brotli: false,
                min_bytes: 1024,
                level: 5,
            },
            cache_policy: CachePolicyConfig {
                enabled: false,
                ..Default::default()
            },
            ..Default::default()
        },
        flags: RouteFeatureFlags::empty(),
    }
}

fn ctx() -> ConnContext {
    ConnContext {
        client_addr: SocketAddr::from(([127, 0, 0, 1], 45000)),
        local_addr: SocketAddr::from(([127, 0, 0, 1], 8080)),
        is_tls: false,
        tls_sni: None,
        protocol: IngressProtocol::Http1,
    }
}

#[allow(clippy::too_many_lines)]
#[tokio::test]
async fn mixed_routes_filters_weighted_retry_timeout_and_h2c_trailers() {
    let (api_addr, api_hits) = spawn_tagged_h1("api", 0).await;
    let (static_addr, static_hits) = spawn_tagged_h1("static", 0).await;
    let (admin_addr, _) = spawn_tagged_h1("admin", 0).await;
    let (canary_a, hits_a) = spawn_tagged_h1("canary-a", 0).await;
    let (canary_b, hits_b) = spawn_tagged_h1("canary-b", 0).await;
    let (flaky_addr, flaky_attempts) = spawn_flaky_h1().await;
    let (slow_addr, _) = spawn_tagged_h1("slow", 250).await;
    let grpc_addr = spawn_h2c_grpc_server().await;

    let upstreams = Arc::new(UpstreamPoolManager::new());
    upstreams
        .reload_gateway_specs(&[
            pool_spec(
                "api",
                vec![(api_addr, EndpointStatus::Ready)],
                UpstreamProtocol::Http1,
            ),
            pool_spec(
                "static",
                vec![(static_addr, EndpointStatus::Ready)],
                UpstreamProtocol::Http1,
            ),
            pool_spec(
                "admin",
                vec![(admin_addr, EndpointStatus::Ready)],
                UpstreamProtocol::Http1,
            ),
            pool_spec(
                "canary-a",
                vec![(canary_a, EndpointStatus::Ready)],
                UpstreamProtocol::Http1,
            ),
            pool_spec(
                "canary-b",
                vec![(canary_b, EndpointStatus::Ready)],
                UpstreamProtocol::Http1,
            ),
            pool_spec(
                "flaky",
                vec![(flaky_addr, EndpointStatus::Ready)],
                UpstreamProtocol::Http1,
            ),
            pool_spec(
                "slow",
                vec![(slow_addr, EndpointStatus::Ready)],
                UpstreamProtocol::Http1,
            ),
            pool_spec(
                "grpc",
                vec![(grpc_addr, EndpointStatus::Ready)],
                UpstreamProtocol::H2c,
            ),
        ])
        .unwrap();

    let cache = Arc::new(
        CacheEngine::open(CacheConfig {
            enabled: true,
            shards: 4,
            l1_max_bytes: 4 * 1024 * 1024,
            ..CacheConfig::default()
        })
        .unwrap(),
    );

    let bundle = vec![(
        "/waf.conf".to_owned(),
        b"SecRuleEngine On\nSecResponseBodyAccess Off\nSecRule ARGS:q \"@contains evil\" \"id:9010,phase:1,deny,status:403\"\n".to_vec(),
    )];
    let waf_pool = MockWafEngine.create_store().unwrap();
    waf_pool
        .reload_profiles(vec![WafProfileConfig {
            id: WafProfileId::new("strict"),
            tenant_id: None,
            content_sha256: compute_bundle_sha256(&bundle),
            directives_bundle: bundle,
        }])
        .await
        .unwrap();

    let mut r_api = base_route(
        "api",
        "gw.local",
        PathMatch::PathPrefix("/api".to_owned()),
        "api",
    );
    r_api.flags = RouteFeatureFlags::from_bits(RouteFeatureFlags::DIRECT_H1_ELIGIBLE);

    let mut r_static = base_route(
        "static",
        "gw.local",
        PathMatch::PathPrefix("/static".to_owned()),
        "static",
    );
    r_static.policy.cache_l1_override = FeatureOverride::Enabled;
    r_static.policy.cache_policy.enabled = true;
    r_static.flags = RouteFeatureFlags::from_bits(RouteFeatureFlags::CACHE_L1);

    let mut r_admin = base_route(
        "admin",
        "gw.local",
        PathMatch::PathPrefix("/admin".to_owned()),
        "admin",
    );
    r_admin.policy.waf = SiteWafBinding {
        profile_id: Some(WafProfileId::new("strict")),
        mode: WafMode::On,
        ..Default::default()
    };
    r_admin.filters = vec![
        RouteFilter::RequestHeaderModifier(HeaderOp {
            set: vec![("x-gw-injected".to_owned(), "yes".to_owned())],
            ..Default::default()
        }),
        RouteFilter::ResponseHeaderModifier(HeaderOp {
            set: vec![("x-resp-tag".to_owned(), "gw".to_owned())],
            ..Default::default()
        }),
        RouteFilter::UrlRewrite {
            hostname: None,
            path: Some(PathRewrite::ReplacePrefixMatch("/internal".to_owned())),
        },
        RouteFilter::Cors(CorsPolicy {
            allow_origins: vec!["https://app.local".to_owned()],
            allow_methods: vec!["GET".to_owned()],
            ..Default::default()
        }),
    ];
    r_admin.flags = RouteFeatureFlags::from_bits(
        RouteFeatureFlags::WAF_ACTIVE | RouteFeatureFlags::HAS_FILTERS,
    );

    let mut r_redir = base_route(
        "redir",
        "gw.local",
        PathMatch::Exact("/legacy".to_owned()),
        "api",
    );
    r_redir.filters = vec![RouteFilter::RequestRedirect {
        scheme: Some("https".to_owned()),
        hostname: Some("new.local".to_owned()),
        path: Some(PathRewrite::ReplaceFullPath("/modern".to_owned())),
        port: Some(443),
        status_code: 301,
    }];
    r_redir.flags = RouteFeatureFlags::from_bits(RouteFeatureFlags::HAS_FILTERS);

    let mut r_split = base_route(
        "split",
        "gw.local",
        PathMatch::PathPrefix("/split".to_owned()),
        "canary-a",
    );
    r_split.backends = vec![
        WeightedBackendRef {
            pool_id: UpstreamPoolId::new("canary-a"),
            weight: 50,
            filters: Vec::new(),
        },
        WeightedBackendRef {
            pool_id: UpstreamPoolId::new("canary-b"),
            weight: 50,
            filters: Vec::new(),
        },
    ];
    r_split.flags = RouteFeatureFlags::from_bits(RouteFeatureFlags::HAS_WEIGHTED_SPLIT);

    let mut r_retry = base_route(
        "retry",
        "gw.local",
        PathMatch::Exact("/retry".to_owned()),
        "flaky",
    );
    r_retry.retry = Some(RetryPolicy {
        max_attempts: 2,
        retry_on_statuses: vec![503],
        retry_on_connect_error: true,
        retry_non_idempotent: false,
        backoff_base_ms: 5,
    });
    r_retry.flags = RouteFeatureFlags::from_bits(RouteFeatureFlags::HAS_RETRY_TIMEOUT);

    let mut r_slow = base_route(
        "slow",
        "gw.local",
        PathMatch::Exact("/slow".to_owned()),
        "slow",
    );
    r_slow.timeouts = Some(TimeoutPolicy {
        request_ms: Some(50),
        backend_request_ms: Some(50),
        idle_ms: None,
    });
    r_slow.flags = RouteFeatureFlags::from_bits(RouteFeatureFlags::HAS_RETRY_TIMEOUT);

    let mut r_grpc = base_route(
        "grpc",
        "gw.local",
        PathMatch::RegularExpression(r"^/svc\.Echo/".to_owned()),
        "grpc",
    );
    r_grpc.is_grpc = true;
    r_grpc.flags = RouteFeatureFlags::from_bits(RouteFeatureFlags::IS_GRPC);

    let pipeline = ProxyPipeline::new(
        Arc::clone(&upstreams),
        zilliax::listener::Challenges::default(),
    )
    .with_global_features(GlobalFeatureGates::on_demand())
    .with_cache(cache)
    .with_waf_store(waf_pool);
    pipeline
        .reload_gateway_routes(&[
            r_api, r_static, r_admin, r_redir, r_split, r_retry, r_slow, r_grpc,
        ])
        .unwrap();

    // Even with Cache, WAF, gRPC, filters, and retry routes on the same listener, direct H1 stays on!
    assert!(pipeline.is_direct_h1_eligible());

    // 1. /api hits api; /apiv2 MUST return 404 (segment boundary).
    let req = Request::builder()
        .uri("/api/users")
        .header("host", "gw.local")
        .body(empty_body())
        .unwrap();
    let resp = pipeline.handle(req, &ctx()).await;
    assert_eq!(resp.status(), StatusCode::OK);
    let body = String::from_utf8(
        resp.into_body()
            .collect()
            .await
            .unwrap()
            .to_bytes()
            .to_vec(),
    )
    .unwrap();
    assert!(body.starts_with("api:1:/api/users"));
    assert_eq!(api_hits.load(Ordering::Relaxed), 1);

    let req_404 = Request::builder()
        .uri("/apiv2/users")
        .header("host", "gw.local")
        .body(empty_body())
        .unwrap();
    assert_eq!(
        pipeline.handle(req_404, &ctx()).await.status(),
        StatusCode::NOT_FOUND
    );

    // 2. /static caches MISS -> HIT.
    let s1 = pipeline
        .handle(
            Request::builder()
                .uri("/static/app.js")
                .header("host", "gw.local")
                .body(empty_body())
                .unwrap(),
            &ctx(),
        )
        .await;
    assert_eq!(
        s1.headers().get("x-cache").and_then(|v| v.to_str().ok()),
        Some("MISS")
    );
    let _ = s1.into_body().collect().await.unwrap();
    let s2 = pipeline
        .handle(
            Request::builder()
                .uri("/static/app.js")
                .header("host", "gw.local")
                .body(empty_body())
                .unwrap(),
            &ctx(),
        )
        .await;
    assert_eq!(
        s2.headers().get("x-cache").and_then(|v| v.to_str().ok()),
        Some("HIT")
    );
    assert_eq!(static_hits.load(Ordering::Relaxed), 1);

    // 3. /admin enforces WAF + HeaderModifier + UrlRewrite + CORS.
    let a_bad = pipeline
        .handle(
            Request::builder()
                .uri("/admin/panel?q=evil")
                .header("host", "gw.local")
                .body(empty_body())
                .unwrap(),
            &ctx(),
        )
        .await;
    assert_eq!(a_bad.status(), StatusCode::FORBIDDEN);

    let a_opt = pipeline
        .handle(
            Request::builder()
                .method(Method::OPTIONS)
                .uri("/admin/panel")
                .header("host", "gw.local")
                .header("origin", "https://app.local")
                .body(empty_body())
                .unwrap(),
            &ctx(),
        )
        .await;
    assert_eq!(a_opt.status(), StatusCode::NO_CONTENT);
    assert_eq!(
        a_opt
            .headers()
            .get("access-control-allow-origin")
            .and_then(|v| v.to_str().ok()),
        Some("https://app.local")
    );

    let a_ok = pipeline
        .handle(
            Request::builder()
                .uri("/admin/panel")
                .header("host", "gw.local")
                .header("origin", "https://app.local")
                .body(empty_body())
                .unwrap(),
            &ctx(),
        )
        .await;
    assert_eq!(a_ok.status(), StatusCode::OK);
    assert_eq!(
        a_ok.headers()
            .get("x-resp-tag")
            .and_then(|v| v.to_str().ok()),
        Some("gw")
    );
    let a_body = String::from_utf8(
        a_ok.into_body()
            .collect()
            .await
            .unwrap()
            .to_bytes()
            .to_vec(),
    )
    .unwrap();
    assert!(a_body.contains(":/internal/panel:yes"), "got {a_body}");

    // 4. Redirect filter.
    let redir = pipeline
        .handle(
            Request::builder()
                .uri("/legacy")
                .header("host", "gw.local")
                .body(empty_body())
                .unwrap(),
            &ctx(),
        )
        .await;
    assert_eq!(redir.status(), StatusCode::MOVED_PERMANENTLY);
    assert_eq!(
        redir
            .headers()
            .get("location")
            .and_then(|v| v.to_str().ok()),
        Some("https://new.local/modern")
    );

    // 5. Weighted backend split reaches both pools.
    for _ in 0..80 {
        let r = pipeline
            .handle(
                Request::builder()
                    .uri("/split/x")
                    .header("host", "gw.local")
                    .body(empty_body())
                    .unwrap(),
                &ctx(),
            )
            .await;
        assert_eq!(r.status(), StatusCode::OK);
    }
    assert!(hits_a.load(Ordering::Relaxed) > 0);
    assert!(hits_b.load(Ordering::Relaxed) > 0);

    // 6. Retry recovers from transient 503.
    let retried = pipeline
        .handle(
            Request::builder()
                .uri("/retry")
                .header("host", "gw.local")
                .body(empty_body())
                .unwrap(),
            &ctx(),
        )
        .await;
    assert_eq!(retried.status(), StatusCode::OK);
    assert_eq!(flaky_attempts.load(Ordering::Relaxed), 2);
    let rb = String::from_utf8(
        retried
            .into_body()
            .collect()
            .await
            .unwrap()
            .to_bytes()
            .to_vec(),
    )
    .unwrap();
    assert_eq!(rb, "recovered");

    // 7. Timeout returns 504.
    let timed_out = pipeline
        .handle(
            Request::builder()
                .uri("/slow")
                .header("host", "gw.local")
                .body(empty_body())
                .unwrap(),
            &ctx(),
        )
        .await;
    assert_eq!(timed_out.status(), StatusCode::GATEWAY_TIMEOUT);

    // 8. h2c gRPC upstream preserves trailers end-to-end.
    let grpc_resp = pipeline
        .handle(
            Request::builder()
                .method(Method::POST)
                .uri("/svc.Echo/Call")
                .header("host", "gw.local")
                .header("content-type", "application/grpc")
                .body(full_body(b"hello".to_vec()))
                .unwrap(),
            &ctx(),
        )
        .await;
    assert_eq!(grpc_resp.status(), StatusCode::OK);
    let collected = grpc_resp.into_body().collect().await.unwrap();
    let trailers = collected.trailers().expect("trailers preserved");
    assert_eq!(
        trailers.get("grpc-status").and_then(|v| v.to_str().ok()),
        Some("0")
    );
    assert_eq!(
        trailers.get("grpc-message").and_then(|v| v.to_str().ok()),
        Some("ok")
    );
    assert_eq!(collected.to_bytes().as_ref(), b"grpc-payload");
}

#[tokio::test]
async fn diff_reconcile_draining_and_endpoint_gc_epoch() {
    let (pod_a, hits_a) = spawn_tagged_h1("pod-a", 0).await;
    let (pod_b, hits_b) = spawn_tagged_h1("pod-b", 0).await;
    let pool_id = UpstreamPoolId::new("svc");

    let mgr = UpstreamPoolManager::new();
    mgr.reload_gateway_specs(&[pool_spec(
        "svc",
        vec![
            (pod_a, EndpointStatus::Ready),
            (pod_b, EndpointStatus::Ready),
        ],
        UpstreamProtocol::Http1,
    )])
    .unwrap();
    let id_b_before = mgr
        .get(&pool_id)
        .unwrap()
        .endpoint_id_for_addr(&pod_b.to_string())
        .unwrap();

    // Mark pod-a as Draining; pod-b retains its exact EndpointState ID and gets ALL new traffic.
    mgr.reconcile_pool_endpoints(
        &pool_id,
        &[
            GatewayEndpointSpec {
                addr: pod_a.to_string(),
                weight: 1,
                tls: false,
                status: EndpointStatus::Draining,
            },
            GatewayEndpointSpec {
                addr: pod_b.to_string(),
                weight: 1,
                tls: false,
                status: EndpointStatus::Ready,
            },
        ],
    )
    .unwrap();
    let id_b_after = mgr
        .get(&pool_id)
        .unwrap()
        .endpoint_id_for_addr(&pod_b.to_string())
        .unwrap();
    assert_eq!(id_b_before, id_b_after);

    for _ in 0..8 {
        let req = Request::builder()
            .uri("/check")
            .header("host", "svc")
            .body(empty_body())
            .unwrap();
        let resp = mgr
            .send_request_fast(&pool_id, "", req, SendOptions::default())
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
    }
    assert_eq!(hits_a.load(Ordering::Relaxed), 0);
    assert_eq!(hits_b.load(Ordering::Relaxed), 8);

    // Remove pod-b; gc epoch increments and traffic falls back cleanly to Draining pod-a.
    let gc_before = current_endpoint_gc_epoch();
    mgr.reconcile_pool_endpoints(
        &pool_id,
        &[GatewayEndpointSpec {
            addr: pod_a.to_string(),
            weight: 1,
            tls: false,
            status: EndpointStatus::Draining,
        }],
    )
    .unwrap();
    assert!(current_endpoint_gc_epoch() > gc_before);

    let req = Request::builder()
        .uri("/fallback")
        .header("host", "svc")
        .body(empty_body())
        .unwrap();
    let resp = mgr
        .send_request_fast(&pool_id, "", req, SendOptions::default())
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    assert_eq!(hits_a.load(Ordering::Relaxed), 1);
}
