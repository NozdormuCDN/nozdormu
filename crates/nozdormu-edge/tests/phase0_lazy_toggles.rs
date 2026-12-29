//! Phase 0 integration tests covering dormant zero-overhead startup, runtime 3-tier feature
//! hot-toggles (Cache L1/L2 `NVMe` 5-step detach & WAF), `/readyz` vs `/healthz` probe separation,
//! and `LegacyCdnAdapter` compatibility.

#![allow(clippy::expect_used, clippy::unwrap_used)]

use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use http::{Method, Request, StatusCode};
use http_body_util::{BodyExt as _, Full};
use hyper::body::{Bytes, Incoming};
use hyper::server::conn::http1;
use hyper::service::service_fn;
use hyper_util::rt::TokioIo;
use nozdormu_edge::{
    AdminConfig, EdgeConfig, EdgeMode, EdgeRuntime, GlobalFeatureGates, GlobalFeatureMode,
    ListenersConfig, StandaloneCacheConfig, StandaloneSiteCachePolicy, StandaloneSiteConfig,
    StandaloneSiteGovernanceConfig, StandaloneUpstreamConfig, StandaloneWafProfileConfig,
    UpstreamEndpointConfig,
};
use nozdormu_edge_proxy::waf::mock::MockWafEngine;
use nozdormu_edge_proxy::{SiteTable, compute_bundle_sha256};
use nozdormu_proto::{
    CachePolicyConfig, CompressionConfig, EdgeSiteConfig, IpAclConfig, SiteId, SiteWafBinding,
    TenantId, UpstreamPoolId, WafMode, WafProfileConfig, WafProfileId,
};
use tokio::net::{TcpListener, TcpStream};

async fn spawn_counting_upstream(tag: &'static str) -> (SocketAddr, Arc<AtomicU64>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("addr");
    let hits = Arc::new(AtomicU64::new(0));
    let hits_clone = Arc::clone(&hits);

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
                        let n = hits.fetch_add(1, Ordering::Relaxed) + 1;
                        let body = format!("{tag}:{n}");
                        Ok::<_, std::convert::Infallible>(
                            http::Response::builder()
                                .status(StatusCode::OK)
                                .header("cache-control", "public, max-age=60")
                                .header("content-length", body.len())
                                .body(Full::new(Bytes::from(body)))
                                .expect("resp"),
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

async fn http_get(
    addr: SocketAddr,
    host: &str,
    path: &str,
) -> (StatusCode, String, Option<String>) {
    let stream = TcpStream::connect(addr).await.expect("connect");
    let (mut sender, conn) = hyper::client::conn::http1::handshake(TokioIo::new(stream))
        .await
        .expect("handshake");
    tokio::spawn(async move {
        let _ = conn.await;
    });
    let req = Request::builder()
        .method(Method::GET)
        .uri(path)
        .header("host", host)
        .body(Full::new(Bytes::new()))
        .expect("req");
    let resp = sender.send_request(req).await.expect("send");
    let status = resp.status();
    let x_cache = resp
        .headers()
        .get("x-cache")
        .and_then(|v| v.to_str().ok())
        .map(str::to_owned);
    let body = resp
        .into_body()
        .collect()
        .await
        .expect("collect")
        .to_bytes();
    (status, String::from_utf8_lossy(&body).into_owned(), x_cache)
}

fn plain_config(upstream_addr: SocketAddr, features: GlobalFeatureGates) -> EdgeConfig {
    EdgeConfig {
        mode: EdgeMode::Standalone,
        reuse_port: false,
        listeners_per_addr: 1,
        features,
        listeners: ListenersConfig {
            http: vec![SocketAddr::from(([127, 0, 0, 1], 0))],
            https: Vec::new(),
        },
        admin: AdminConfig {
            listen_addr: Some(SocketAddr::from(([127, 0, 0, 1], 0))),
        },
        cache: StandaloneCacheConfig {
            enabled: true,
            shards: 4,
            l1_max_bytes: 4 * 1024 * 1024,
            l2_region_size_bytes: 1024 * 1024,
            l2_max_total_bytes: 64 * 1024 * 1024,
            l2_admit_always: true,
            ..Default::default()
        },
        upstreams: vec![StandaloneUpstreamConfig {
            id: "origin".to_owned(),
            endpoints: vec![UpstreamEndpointConfig {
                addr: upstream_addr.to_string(),
                weight: 1,
                tls: false,
            }],
            lb_policy: nozdormu_edge::StandaloneLbPolicy::default(),
            health_check: nozdormu_edge::StandaloneHealthCheckConfig {
                enabled: false,
                ..Default::default()
            },
            origin_sni: None,
            origin_mtls: None,
            pqc_strict: false,
        }],
        site_governance: vec![StandaloneSiteGovernanceConfig {
            site_id: "plain".to_owned(),
            compression: CompressionConfig {
                gzip: false,
                brotli: false,
                min_bytes: 1024,
                level: 5,
            },
            ..Default::default()
        }],
        sites: vec![StandaloneSiteConfig {
            id: "plain".to_owned(),
            hosts: vec!["plain.local".to_owned()],
            upstream_pool: "origin".to_owned(),
            origin_shield: None,
            h3_alt_svc: false,
            cache_policy: Some(StandaloneSiteCachePolicy {
                enabled: false,
                ..Default::default()
            }),
        }],
        ..Default::default()
    }
}

#[tokio::test]
async fn dormant_startup_has_zero_cache_waf_and_shield_overhead() {
    let (up_addr, hits) = spawn_counting_upstream("orig").await;
    let cfg = plain_config(up_addr, GlobalFeatureGates::all_off());
    let handle = EdgeRuntime::start_async(&cfg).await.expect("start");
    let http_addr = handle.http_addrs()[0];

    assert!(handle.try_cache().is_none());
    assert!(handle.try_waf_store().is_none());
    assert!(!handle.pipeline().is_shield_enabled());
    assert!(!handle.pipeline().is_cache_active());
    assert!(!handle.pipeline().is_waf_active());
    assert!(handle.pipeline().is_pure_passthrough_mode());

    let (st, body, xc) = http_get(http_addr, "plain.local", "/ping").await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(body, "orig:1");
    assert!(xc.is_none());
    assert_eq!(hits.load(Ordering::Relaxed), 1);

    // Admin probes: /healthz and /readyz separation + feature gauges.
    let admin_addr = handle.admin_addr().expect("admin addr");
    let (st_h, _, _) = http_get(admin_addr, "localhost", "/healthz").await;
    let (st_r, _, _) = http_get(admin_addr, "localhost", "/readyz").await;
    assert_eq!(st_h, StatusCode::OK);
    assert_eq!(st_r, StatusCode::OK);

    handle
        .admin_status()
        .initial_sync_complete
        .store(false, Ordering::Release);
    let (health_status_unsynced, _, _) = http_get(admin_addr, "localhost", "/healthz").await;
    let (ready_status_unsynced, unsynced_body, _) =
        http_get(admin_addr, "localhost", "/readyz").await;
    assert_eq!(health_status_unsynced, StatusCode::OK);
    assert_eq!(ready_status_unsynced, StatusCode::SERVICE_UNAVAILABLE);
    assert!(unsynced_body.contains("initial_sync_pending"));

    handle
        .admin_status()
        .initial_sync_complete
        .store(true, Ordering::Release);
    handle
        .admin_status()
        .shutting_down
        .store(true, Ordering::Release);
    let (shutdown_ready_status, shutdown_body, _) =
        http_get(admin_addr, "localhost", "/readyz").await;
    assert_eq!(shutdown_ready_status, StatusCode::SERVICE_UNAVAILABLE);
    assert!(shutdown_body.contains("shutting_down"));

    let (st_m, metrics, _) = http_get(admin_addr, "localhost", "/metrics").await;
    assert_eq!(st_m, StatusCode::OK);
    assert!(metrics.contains("nozdormu_edge_feature_waf_active 0"));
    assert!(metrics.contains("nozdormu_edge_feature_cache_l1_active 0"));
    assert!(metrics.contains("nozdormu_edge_feature_cache_l2_active 0"));
    assert!(metrics.contains("nozdormu_edge_feature_shield_active 0"));
    assert!(metrics.contains("nozdormu_edge_ready 0"));

    handle.shutdown().await;
}

#[tokio::test]
async fn runtime_hot_toggle_cache_l1_l2_and_detach_protocol() {
    let l2_dir = tempfile::tempdir().expect("l2 tempdir");
    let (up_addr, hits) = spawn_counting_upstream("cached").await;
    let cfg = plain_config(up_addr, GlobalFeatureGates::on_demand());
    let handle = EdgeRuntime::start_async(&cfg).await.expect("start");
    let http_addr = handle.http_addrs()[0];

    // Initially dormant: every request reaches upstream.
    assert!(handle.try_cache().is_none());
    let (_, b1, _) = http_get(http_addr, "plain.local", "/doc").await;
    let (_, b2, _) = http_get(http_addr, "plain.local", "/doc").await;
    assert_eq!(b1, "cached:1");
    assert_eq!(b2, "cached:2");
    assert_eq!(hits.load(Ordering::Relaxed), 2);

    // Enable L1 + L2 NVMe dynamically and turn on site caching.
    let cache_sub = handle.cache_subsystem().expect("cache subsystem");
    let pipeline = handle.pipeline();
    cache_sub
        .reconcile(
            true,
            true,
            Some(l2_dir.path().to_path_buf()),
            Some(pipeline.prefetch_fetcher()),
            || {},
        )
        .await
        .expect("attach L1+L2");
    assert!(cache_sub.is_active());
    assert!(cache_sub.is_l2_attached());

    let cached_site = EdgeSiteConfig {
        automatic_https: std::collections::BTreeMap::new(),
        id: SiteId::new("plain"),
        tenant_id: TenantId::new("standalone"),
        hosts: vec!["plain.local".to_owned()],
        upstream_pool: UpstreamPoolId::new("origin"),
        origin_shield: None,
        cache_policy: CachePolicyConfig {
            enabled: true,
            default_ttl_secs: 60,
            ..Default::default()
        },
        rules: Vec::new(),
        acl: IpAclConfig::default(),
        rate_limit: None,
        url_auth: None,
        compression: CompressionConfig {
            gzip: false,
            brotli: false,
            min_bytes: 1024,
            level: 5,
        },
        waf: SiteWafBinding::default(),
        h3_alt_svc: false,
    };
    pipeline.reload_sites(SiteTable::from_sites(std::slice::from_ref(&cached_site)));
    assert!(pipeline.is_cache_active());

    let (_, b3, xc3) = http_get(http_addr, "plain.local", "/doc").await;
    let (_, b4, xc4) = http_get(http_addr, "plain.local", "/doc").await;
    assert_eq!(b3, "cached:3");
    assert_eq!(xc3.as_deref(), Some("MISS"));
    assert_eq!(b4, "cached:3");
    assert_eq!(xc4.as_deref(), Some("HIT"));
    assert_eq!(hits.load(Ordering::Relaxed), 3);

    // Downgrade L1+L2 -> L1-Only via 5-step detach protocol; L1 still serves HIT.
    cache_sub
        .reconcile(true, false, None, None, || {})
        .await
        .expect("detach L2");
    assert!(cache_sub.is_active());
    assert!(!cache_sub.is_l2_attached());
    let (_, b5, xc5) = http_get(http_addr, "plain.local", "/doc").await;
    assert_eq!(b5, "cached:3");
    assert_eq!(xc5.as_deref(), Some("HIT"));

    // Disable completely -> Dormant (zero active engine, bypasses back to upstream).
    cache_sub
        .reconcile(false, false, None, None, || {
            let mut off = cached_site.clone();
            off.cache_policy.enabled = false;
            pipeline.reload_sites(SiteTable::from_sites(&[off]));
        })
        .await
        .expect("deactivate cache");
    pipeline.refresh_feature_flags();
    assert!(handle.try_cache().is_none());
    assert!(!pipeline.is_cache_active());

    let (_, b6, xc6) = http_get(http_addr, "plain.local", "/doc").await;
    assert_eq!(b6, "cached:4");
    assert!(xc6.is_none());

    handle.shutdown().await;
}

#[tokio::test]
async fn runtime_hot_toggle_waf_dormant_active_dormant() {
    let (up_addr, _hits) = spawn_counting_upstream("waf").await;
    let mut cfg = plain_config(up_addr, GlobalFeatureGates::on_demand());
    cfg.waf_profiles = vec![StandaloneWafProfileConfig {
        id: "demo-waf".to_owned(),
        content_sha256: None,
        directives: Some(
            "SecRuleEngine On\nSecResponseBodyAccess Off\nSecRule ARGS:q \"@contains blockme\" \"id:9001,phase:1,deny,status:403\"\n"
                .to_owned(),
        ),
        files: Vec::new(),
        inbound_only: true,
        request_body_inspect_limit: None,
    }];
    cfg.site_governance = vec![StandaloneSiteGovernanceConfig {
        site_id: "plain".to_owned(),
        waf: SiteWafBinding {
            profile_id: Some(WafProfileId::new("demo-waf")),
            mode: WafMode::Off,
            ..Default::default()
        },
        ..Default::default()
    }];

    // Start with WAF kill-switch Off to verify dormant zero-overhead behavior.
    cfg.features.waf = GlobalFeatureMode::Off;
    let handle = EdgeRuntime::start_async_with_extensions(
        &cfg,
        nozdormu_edge::EdgeExtensions::new().with_waf_engine(Arc::new(MockWafEngine)),
    )
    .await
    .expect("start");
    let http_addr = handle.http_addrs()[0];
    assert!(handle.try_waf_store().is_none());

    let (st1, _, _) = http_get(http_addr, "plain.local", "/search?q=blockme").await;
    assert_eq!(st1, StatusCode::OK);

    // Enable WAF dynamically at runtime.
    let bundle = vec![(
        "/waf.conf".to_owned(),
        b"SecRuleEngine On\nSecResponseBodyAccess Off\nSecRule ARGS:q \"@contains blockme\" \"id:9001,phase:1,deny,status:403\"\n"
            .to_vec(),
    )];
    let profile = WafProfileConfig {
        id: WafProfileId::new("demo-waf"),
        tenant_id: None,
        content_sha256: compute_bundle_sha256(&bundle),
        directives_bundle: bundle,
    };
    handle
        .waf_subsystem()
        .expect("waf subsystem")
        .reconcile(true, vec![profile])
        .await
        .expect("activate waf");

    let mut features = GlobalFeatureGates::on_demand();
    features.waf = GlobalFeatureMode::OnDemand;
    handle.pipeline().set_global_features(features);
    handle
        .pipeline()
        .reload_sites(SiteTable::from_sites(&[EdgeSiteConfig {
            automatic_https: std::collections::BTreeMap::new(),
            id: SiteId::new("plain"),
            tenant_id: TenantId::new("standalone"),
            hosts: vec!["plain.local".to_owned()],
            upstream_pool: UpstreamPoolId::new("origin"),
            origin_shield: None,
            cache_policy: CachePolicyConfig {
                enabled: false,
                ..Default::default()
            },
            rules: Vec::new(),
            acl: IpAclConfig::default(),
            rate_limit: None,
            url_auth: None,
            compression: CompressionConfig {
                gzip: false,
                brotli: false,
                min_bytes: 1024,
                level: 5,
            },
            waf: SiteWafBinding {
                profile_id: Some(WafProfileId::new("demo-waf")),
                mode: WafMode::On,
                ..Default::default()
            },
            h3_alt_svc: false,
        }]));

    let (st2, _, _) = http_get(http_addr, "plain.local", "/search?q=blockme").await;
    assert_eq!(st2, StatusCode::FORBIDDEN);
    let (st3, _, _) = http_get(http_addr, "plain.local", "/search?q=ok").await;
    assert_eq!(st3, StatusCode::OK);

    // Deactivate immediately -> traffic returns to pure passthrough.
    handle.waf_subsystem().expect("waf sub").force_deactivate();
    handle.pipeline().refresh_feature_flags();
    assert!(handle.try_waf_store().is_none());
    let (st4, _, _) = http_get(http_addr, "plain.local", "/search?q=blockme").await;
    assert_eq!(st4, StatusCode::OK);

    handle.shutdown().await;
}
