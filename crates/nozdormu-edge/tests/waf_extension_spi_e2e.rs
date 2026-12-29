//! End-to-end verification of the Pingora-style pluggable WAF SPI and fail-closed defaults:
//! 1. Default `EdgeRuntime` (`UnsupportedWafEngine`) runs cleanly with WAF `Off`.
//! 2. Default `EdgeRuntime` fails closed with `WafError::EngineUnavailable` on `--check`,
//!    `Standalone` startup, `FileWatch` startup, and `ClusterStateApplier` snapshot/delta updates.
//! 3. A custom `WafEngine` injected via `EdgeExtensions` intercepts requests across Phase 1..5.

#![allow(clippy::expect_used, clippy::unwrap_used, clippy::too_many_lines)]

use std::any::Any;
use std::convert::Infallible;
use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};

use bytes::Bytes;
use http::{HeaderMap, Method, Request, StatusCode, Uri, Version};
use http_body_util::{BodyExt as _, Empty, Full};
use hyper::body::Incoming;
use hyper::client::conn::http1 as client_h1;
use hyper::server::conn::http1;
use hyper::service::service_fn;
use hyper_util::rt::TokioIo;
use nozdormu_edge::{
    EdgeConfig, EdgeError, EdgeExtensions, EdgeMode, EdgeRuntime, ListenersConfig,
    StandaloneHealthCheckConfig, StandaloneLbPolicy, StandaloneSiteConfig,
    StandaloneSiteGovernanceConfig, StandaloneUpstreamConfig, StandaloneWafProfileConfig,
    UpstreamEndpointConfig,
};
use nozdormu_edge_agent::{AgentError, ClusterStateApplier, SnapshotCipher};
use nozdormu_edge_cache::{CacheConfig, CacheEngine};
use nozdormu_edge_proxy::{
    BoxFuture, InboundWafFastHandle, ProxyPipeline, StagedWafStore, WafAuditSink, WafConnInfo,
    WafEngine, WafError, WafInterruption, WafInterruptionAction, WafProfileStore, WafSession,
    WafStore, compute_bundle_sha256,
};
use nozdormu_edge_tls::{SniCertRouter, TlsIngressState};
use nozdormu_edge_upstream::UpstreamPoolManager;
use nozdormu_proto::{
    CachePolicyConfig, CompressionConfig, EdgeClusterSnapshot, EdgeConfigDeltaOp,
    EdgeRevisionEvent, EdgeSiteConfig, HealthCheckConfig, IpAclConfig, LbPolicy, Revision, SiteId,
    SiteWafBinding, TenantId, UpstreamEndpoint, UpstreamPoolId, WafMode, WafProfileConfig,
    WafProfileId,
};
use tempfile::TempDir;
use tokio::net::{TcpListener, TcpStream};

async fn spawn_ok_origin() -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        loop {
            let Ok((stream, _)) = listener.accept().await else {
                break;
            };
            tokio::spawn(async move {
                let svc = service_fn(|_req: Request<Incoming>| async {
                    Ok::<_, Infallible>(
                        Response::builder()
                            .status(StatusCode::OK)
                            .body(Full::new(Bytes::from_static(b"origin-ok")))
                            .unwrap(),
                    )
                });
                let _ = http1::Builder::new()
                    .serve_connection(TokioIo::new(stream), svc)
                    .await;
            });
        }
    });
    addr
}

use http::Response;

fn base_standalone(origin: SocketAddr) -> EdgeConfig {
    let mut cfg = EdgeConfig::from_toml_str("").unwrap();
    cfg.mode = EdgeMode::Standalone;
    cfg.reuse_port = false;
    cfg.listeners_per_addr = 1;
    cfg.listeners = ListenersConfig {
        http: vec![SocketAddr::from(([127, 0, 0, 1], 0))],
        ..Default::default()
    };
    cfg.upstreams = vec![StandaloneUpstreamConfig {
        id: "origin".to_owned(),
        endpoints: vec![UpstreamEndpointConfig {
            addr: origin.to_string(),
            weight: 1,
            tls: false,
        }],
        lb_policy: StandaloneLbPolicy::P2cEwma,
        health_check: StandaloneHealthCheckConfig::default(),
        origin_sni: None,
        origin_mtls: None,
        pqc_strict: false,
    }];
    cfg.sites = vec![StandaloneSiteConfig {
        id: "s1".to_owned(),
        hosts: vec!["spi.example.test".to_owned()],
        upstream_pool: "origin".to_owned(),
        ..Default::default()
    }];
    cfg
}

async fn send_get(addr: SocketAddr, host: &str, uri: &str) -> (StatusCode, Bytes) {
    let tcp = TcpStream::connect(addr).await.unwrap();
    let (mut sender, conn) = client_h1::handshake(TokioIo::new(tcp)).await.unwrap();
    tokio::spawn(async move {
        let _ = conn.await;
    });
    let resp = sender
        .send_request(
            Request::builder()
                .method(Method::GET)
                .uri(uri)
                .header("host", host)
                .body(Empty::<Bytes>::new())
                .unwrap(),
        )
        .await
        .unwrap();
    let status = resp.status();
    let body = resp.into_body().collect().await.unwrap().to_bytes();
    (status, body)
}

#[tokio::test]
async fn default_runtime_allows_waf_off_and_fails_closed_when_enabled() {
    let origin = spawn_ok_origin().await;

    // 1. WAF Off: runs cleanly with zero active store.
    let off_cfg = base_standalone(origin);
    assert!(off_cfg.validate_check().is_ok());
    let handle = EdgeRuntime::start(&off_cfg).unwrap();
    assert!(handle.try_waf_store().is_none());
    let (st, body) = send_get(handle.http_addrs()[0], "spi.example.test", "/ok").await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(body.as_ref(), b"origin-ok");
    handle.shutdown().await;

    // 2. WAF On via `[[waf_profiles]]` fails closed in validate_check and start().
    let mut on_cfg = base_standalone(origin);
    on_cfg.waf_profiles = vec![StandaloneWafProfileConfig {
        id: "p1".to_owned(),
        directives: Some("SecRuleEngine On\n".to_owned()),
        ..Default::default()
    }];
    on_cfg.site_governance = vec![StandaloneSiteGovernanceConfig {
        site_id: "s1".to_owned(),
        waf: SiteWafBinding {
            profile_id: Some(WafProfileId::new("p1")),
            mode: WafMode::On,
            ..Default::default()
        },
        ..Default::default()
    }];
    assert!(matches!(
        on_cfg.validate_check(),
        Err(EdgeError::Waf(WafError::EngineUnavailable(_)))
    ));
    assert!(matches!(
        EdgeRuntime::start(&on_cfg),
        Err(EdgeError::Waf(WafError::EngineUnavailable(_)))
    ));

    // 3. Preset profile reference without `[[waf_profiles]]` also fails closed.
    let mut preset_cfg = base_standalone(origin);
    preset_cfg.site_governance = vec![StandaloneSiteGovernanceConfig {
        site_id: "s1".to_owned(),
        waf: SiteWafBinding {
            profile_id: Some(WafProfileId::new("zephrys-fast-semantic")),
            mode: WafMode::DetectionOnly,
            ..Default::default()
        },
        ..Default::default()
    }];
    assert!(matches!(
        preset_cfg.validate_check(),
        Err(EdgeError::Waf(WafError::EngineUnavailable(_)))
    ));
    assert!(matches!(
        EdgeRuntime::start(&preset_cfg),
        Err(EdgeError::Waf(WafError::EngineUnavailable(_)))
    ));
}

#[tokio::test]
async fn file_watch_check_fails_closed_when_waf_policy_present() {
    let dir = TempDir::new().unwrap();
    let gw_path = dir.path().join("gateway.toml");
    std::fs::write(
        &gw_path,
        r#"
[[listeners]]
id = "http"
bind_addr = "127.0.0.1"
port = 18999
protocol = "http"

[[upstreams]]
id = "origin"
endpoints = [{ addr = "127.0.0.1:8080", weight = 1, tls = false }]

[[http_routes]]
id = "r1"
site_id = "s1"
backends = [{ pool_id = "origin", weight = 1 }]
[http_routes.policy]
waf_override = "enabled"
[http_routes.policy.waf]
mode = "On"
profile_id = "zephrys-fast-semantic"
disabled_rule_ids = []
disabled_rule_ranges = []
disabled_tags = []
"#,
    )
    .unwrap();
    let mut cfg = EdgeConfig::from_toml_str("mode = 'file-watch'").unwrap();
    cfg.gateway_file = Some(gw_path);
    let res = cfg.validate_check();
    assert!(
        matches!(res, Err(EdgeError::Waf(WafError::EngineUnavailable(_)))),
        "expected EngineUnavailable, got: {res:?}"
    );
}

#[tokio::test]
async fn cluster_applier_fails_closed_on_waf_snapshot_and_delta() {
    let dir = TempDir::new().unwrap();
    let key_path = dir.path().join("snapshot.key");
    let snap_path = dir.path().join("snapshot.enc");
    let cipher =
        Arc::new(SnapshotCipher::load_or_generate_for_snapshot(&key_path, &snap_path).unwrap());
    let tls_state = Arc::new(TlsIngressState::new(Arc::new(SniCertRouter::new())).unwrap());
    let upstreams = Arc::new(UpstreamPoolManager::new());
    let waf_store = WafStore::unsupported();
    let cache = Arc::new(CacheEngine::open(CacheConfig::default()).unwrap());
    let pipeline = Arc::new(
        ProxyPipeline::new(Arc::clone(&upstreams), tls_state.challenges().clone())
            .with_cache(Arc::clone(&cache))
            .with_waf_store(waf_store.clone()),
    );
    let applier = ClusterStateApplier::new(
        Arc::clone(&tls_state),
        upstreams,
        pipeline,
        waf_store,
        cache,
        None,
        cipher,
        snap_path,
    );

    let bundle = vec![("/waf.conf".to_owned(), b"SecRuleEngine On\n".to_vec())];
    let profile = WafProfileConfig {
        id: WafProfileId::new("cluster-waf"),
        tenant_id: None,
        content_sha256: compute_bundle_sha256(&bundle),
        directives_bundle: bundle,
    };

    // Snapshot with WAF profile fails closed before persisting revision.
    let mut bad_snap = EdgeClusterSnapshot {
        revision: Revision::new(1),
        sites: Vec::new(),
        upstreams: Vec::new(),
        waf_profiles: vec![profile.clone()],
        certificates: Vec::new(),
        purge_watermarks: Vec::new(),
        node_auth_epoch: 0,
    };
    assert!(matches!(
        applier.apply_full_snapshot(bad_snap.clone()).await,
        Err(AgentError::EdgeWaf(WafError::EngineUnavailable(_)))
    ));
    assert_eq!(applier.current_revision().await, Revision::ZERO);

    // Clean snapshot without WAF succeeds.
    bad_snap.waf_profiles.clear();
    applier.apply_full_snapshot(bad_snap).await.unwrap();
    assert_eq!(applier.current_revision().await, Revision::new(1));

    // Delta enabling WAF profile fails closed.
    let err_profile = applier
        .apply_delta_batch(
            Revision::new(1),
            Revision::new(2),
            vec![EdgeRevisionEvent {
                revision: Revision::new(2),
                timestamp_ms: 1000,
                op: EdgeConfigDeltaOp::UpsertWafProfile(Box::new(profile)),
            }],
        )
        .await;
    assert!(matches!(
        err_profile,
        Err(AgentError::EdgeWaf(WafError::EngineUnavailable(_)))
    ));

    // Delta enabling SiteWafBinding fails closed.
    let err_site = applier
        .apply_delta_batch(
            Revision::new(1),
            Revision::new(2),
            vec![EdgeRevisionEvent {
                revision: Revision::new(2),
                timestamp_ms: 1000,
                op: EdgeConfigDeltaOp::UpsertSite(Box::new(EdgeSiteConfig {
                    automatic_https: std::collections::BTreeMap::new(),
                    id: SiteId::new("s1"),
                    tenant_id: TenantId::new("t1"),
                    hosts: vec!["waf.cluster.test".to_owned()],
                    upstream_pool: UpstreamPoolId::new("missing"),
                    origin_shield: None,
                    cache_policy: CachePolicyConfig::default(),
                    rules: Vec::new(),
                    acl: IpAclConfig::default(),
                    rate_limit: None,
                    url_auth: None,
                    compression: CompressionConfig::default(),
                    waf: SiteWafBinding {
                        profile_id: Some(WafProfileId::new("cluster-waf")),
                        mode: WafMode::On,
                        ..Default::default()
                    },
                    h3_alt_svc: false,
                })),
            }],
        )
        .await;
    assert!(matches!(
        err_site,
        Err(AgentError::EdgeWaf(WafError::EngineUnavailable(_)))
    ));
    let _ = (
        HealthCheckConfig::default(),
        LbPolicy::P2cEwma,
        UpstreamEndpoint {
            addr: "127.0.0.1:80".to_owned(),
            weight: 1,
            tls: false,
        },
    );
    tls_state.shutdown();
}

#[derive(Debug)]
struct CustomBlockingWafEngine {
    logged: Arc<AtomicU64>,
}

impl WafEngine for CustomBlockingWafEngine {
    fn name(&self) -> &'static str {
        "custom-pro-stub"
    }
    fn is_available(&self) -> bool {
        true
    }
    fn create_store(&self) -> Result<WafStore, WafError> {
        Ok(WafStore::new(Arc::new(CustomStore {
            has_profile: AtomicBool::new(false),
            epoch: AtomicU64::new(0),
            logged: Arc::clone(&self.logged),
        })))
    }
}

#[derive(Debug)]
struct CustomStore {
    has_profile: AtomicBool,
    epoch: AtomicU64,
    logged: Arc<AtomicU64>,
}

struct CustomStaged(bool);

impl StagedWafStore for CustomStaged {
    fn reload_profiles(
        &mut self,
        profiles: Vec<WafProfileConfig>,
    ) -> BoxFuture<'_, Result<(), WafError>> {
        Box::pin(async move {
            self.0 = !profiles.is_empty();
            Ok(())
        })
    }
    fn reload_profiles_sync(&mut self, profiles: &[WafProfileConfig]) -> Result<(), WafError> {
        self.0 = !profiles.is_empty();
        Ok(())
    }
    fn upsert_profile(
        &mut self,
        _profile: WafProfileConfig,
    ) -> BoxFuture<'_, Result<(), WafError>> {
        Box::pin(async move {
            self.0 = true;
            Ok(())
        })
    }
    fn remove_profile(&mut self, _id: &WafProfileId) -> bool {
        let prev = self.0;
        self.0 = false;
        prev
    }
    fn into_any(self: Box<Self>) -> Box<dyn Any + Send + Sync> {
        self
    }
}

impl WafProfileStore for CustomStore {
    fn engine_name(&self) -> &'static str {
        "custom-pro-stub"
    }
    fn epoch(&self) -> u64 {
        self.epoch.load(Ordering::Acquire)
    }
    fn has_profile(&self, _id: &WafProfileId) -> bool {
        self.has_profile.load(Ordering::Acquire)
    }
    fn is_inbound_only_profile(&self, _id: &WafProfileId) -> bool {
        true
    }
    fn stage(&self) -> Box<dyn StagedWafStore> {
        Box::new(CustomStaged(self.has_profile.load(Ordering::Acquire)))
    }
    fn publish(&self, staged: Box<dyn StagedWafStore>) -> Result<(), WafError> {
        let next = staged
            .into_any()
            .downcast::<CustomStaged>()
            .map_err(|_| WafError::Body("type mismatch".to_owned()))?;
        self.has_profile.store(next.0, Ordering::Release);
        self.epoch.fetch_add(1, Ordering::Release);
        Ok(())
    }
    fn begin_session(
        &self,
        _site_id: &SiteId,
        binding: &SiteWafBinding,
        _sink: Arc<dyn WafAuditSink>,
    ) -> Option<Box<dyn WafSession>> {
        (binding.mode == WafMode::On).then(|| {
            Box::new(CustomSession {
                interrupted: false,
                logged: Arc::clone(&self.logged),
                done: false,
            }) as Box<dyn WafSession>
        })
    }
    fn resolve_inbound_fast_handle(
        &self,
        _site_id: &SiteId,
        binding: &SiteWafBinding,
        _sink: Arc<dyn WafAuditSink>,
    ) -> Option<Arc<dyn InboundWafFastHandle>> {
        (binding.mode == WafMode::On).then(|| {
            Arc::new(CustomFastHandle {
                logged: Arc::clone(&self.logged),
            }) as Arc<dyn InboundWafFastHandle>
        })
    }
}

#[derive(Debug)]
struct CustomFastHandle {
    logged: Arc<AtomicU64>,
}

impl InboundWafFastHandle for CustomFastHandle {
    fn begin_session(&self) -> Box<dyn WafSession> {
        Box::new(CustomSession {
            interrupted: false,
            logged: Arc::clone(&self.logged),
            done: false,
        })
    }
}

#[derive(Debug)]
struct CustomSession {
    interrupted: bool,
    logged: Arc<AtomicU64>,
    done: bool,
}

impl WafSession for CustomSession {
    fn eval_phase1(
        &mut self,
        _conn: WafConnInfo,
        uri: &Uri,
        _method: &Method,
        _version: Version,
        _headers: &HeaderMap,
    ) -> Option<WafInterruption> {
        if uri.path().starts_with("/pro-block") {
            self.interrupted = true;
            return Some(WafInterruption {
                rule_id: 4242,
                action: WafInterruptionAction::Deny,
                status: 403,
                data: String::new(),
            });
        }
        None
    }
    fn eval_phase1_raw(
        &mut self,
        _client_ip: &str,
        _client_port: u16,
        _server_ip: &str,
        _server_port: u16,
        uri: &[u8],
        _method: &[u8],
        _http_version: &[u8],
        _headers: &[(&[u8], &[u8])],
    ) -> Option<WafInterruption> {
        if uri.starts_with(b"/pro-block") {
            self.interrupted = true;
            return Some(WafInterruption {
                rule_id: 4242,
                action: WafInterruptionAction::Deny,
                status: 403,
                data: String::new(),
            });
        }
        None
    }
    fn is_request_body_accessible(&self) -> bool {
        false
    }
    fn request_body_limit(&self) -> usize {
        0
    }
    fn request_body_reject_on_limit(&self) -> bool {
        false
    }
    fn write_request_body(
        &mut self,
        _chunk: &[u8],
    ) -> Result<(Option<WafInterruption>, usize), WafError> {
        Ok((None, 0))
    }
    fn process_request_body(&mut self) -> Result<Option<WafInterruption>, WafError> {
        Ok(None)
    }
    fn process_request_body_chunks(
        &mut self,
        _chunks: &[&[u8]],
    ) -> Result<Option<WafInterruption>, WafError> {
        Ok(None)
    }
    fn eval_phase3(
        &mut self,
        _status: StatusCode,
        _version: Version,
        _headers: &HeaderMap,
    ) -> Option<WafInterruption> {
        None
    }
    fn is_response_body_processable(&self) -> bool {
        false
    }
    fn response_body_limit(&self) -> usize {
        0
    }
    fn write_response_body(
        &mut self,
        _chunk: &[u8],
    ) -> Result<(Option<WafInterruption>, usize), WafError> {
        Ok((None, 0))
    }
    fn process_response_body(&mut self) -> Result<Option<WafInterruption>, WafError> {
        Ok(None)
    }
    fn is_interrupted(&self) -> bool {
        self.interrupted
    }
    fn has_detection_match(&self) -> bool {
        self.interrupted
    }
    fn finish_logging(&mut self) {
        if !self.done {
            self.done = true;
            self.logged.fetch_add(1, Ordering::Relaxed);
        }
    }
}

#[tokio::test]
async fn custom_waf_engine_injected_via_edge_extensions_intercepts_traffic() {
    let origin = spawn_ok_origin().await;
    let logged = Arc::new(AtomicU64::new(0));
    let mut cfg = base_standalone(origin);
    cfg.waf_profiles = vec![StandaloneWafProfileConfig {
        id: "pro".to_owned(),
        directives: Some("custom".to_owned()),
        ..Default::default()
    }];
    cfg.site_governance = vec![StandaloneSiteGovernanceConfig {
        site_id: "s1".to_owned(),
        waf: SiteWafBinding {
            profile_id: Some(WafProfileId::new("pro")),
            mode: WafMode::On,
            ..Default::default()
        },
        ..Default::default()
    }];

    let ext = EdgeExtensions::new().with_waf_engine(Arc::new(CustomBlockingWafEngine {
        logged: Arc::clone(&logged),
    }));
    assert!(cfg.validate_check_with_extensions(&ext).is_ok());

    let handle = EdgeRuntime::start_with_extensions(&cfg, ext).unwrap();
    let addr = handle.http_addrs()[0];

    let (st_ok, body_ok) = send_get(addr, "spi.example.test", "/hello").await;
    assert_eq!(st_ok, StatusCode::OK);
    assert_eq!(body_ok.as_ref(), b"origin-ok");

    let (st_blk, body_blk) = send_get(addr, "spi.example.test", "/pro-block").await;
    assert_eq!(st_blk, StatusCode::FORBIDDEN);
    assert_eq!(body_blk.as_ref(), b"blocked by WAF (rule 4242)");
    assert!(logged.load(Ordering::Relaxed) >= 2);

    handle.shutdown().await;
}
