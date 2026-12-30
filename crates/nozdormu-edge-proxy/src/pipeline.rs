//! Protocol-agnostic HTTP/WebSocket proxy pipeline.

use std::cell::{Cell, RefCell};
use std::collections::HashSet;
use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicI64, AtomicU64, AtomicUsize, Ordering};
use std::time::Instant;

use crate::waf::{WafAuditSink, WafConnInfo, WafStore, WafSubsystem, noop_audit_sink};
use arc_swap::ArcSwap;
use http::header::{
    ALT_SVC, CONTENT_LENGTH, CONTENT_TYPE, HeaderName, HeaderValue, LOCATION, RETRY_AFTER,
};
use http::{Method, Request, Response, StatusCode};
use http_body_util::BodyExt as _;
use hyper::body::Body as _;
use hyper_util::rt::TokioIo;
use nozdormu_edge_cache::{
    CacheConfig, CacheEngine, CacheStatus, CacheSubsystem, PrefetchFetcher, X_CACHE_HEADER,
};
use nozdormu_edge_rules::{
    AcceptedEncodings, RateLimitDecision, SiteGovernanceTable,
    canonicalize_request_accept_encoding, parse_accept_encoding,
};
use nozdormu_edge_static::{StaticFileServer, StaticServerConfig};
use nozdormu_edge_upstream::{
    BoxBody, SendOptions, UpstreamError, UpstreamPoolManager, empty_body, full_body,
};
use nozdormu_gateway_ir::{GlobalFeatureGates, L7RouteSpec, RouteFeatureFlags, RouteId};
use nozdormu_proto::{EdgeSiteConfig, SiteId, UpstreamPoolId, WafMode};
use rustc_hash::FxHashMap;
use tokio::sync::Notify;
use zilliax::listener::Challenges;

use crate::body_spool::{WafSpoolConfig, WafSpoolGovernor};
use crate::cache_fsm::{
    PipelinePrefetchFetcher, SwrTracker, handle_cached_request, try_serve_l1_fresh_hit_sync,
};
use crate::compression::maybe_compress_response;
use crate::filters::{
    FilterOutcome, apply_request_filters, apply_response_filters, is_method_idempotent,
    select_weighted_backend, spawn_request_mirror,
};
use crate::gateway_router::GatewayRouter;
use crate::headers::{
    apply_forwarding_headers_with_xff, clean_hop_by_hop_headers, extract_request_host,
    extract_request_host_fast, extract_request_host_parts, is_websocket_upgrade,
    normalize_outbound_uri_in_place, strip_public_mesh_headers,
};
use crate::hooks::{
    HookDecision, Http01FallbackClient, PipelineContext, ProxyHooks, ProxyTelemetry,
    RequestOutcomeKind, RequestTelemetryEvent,
};
use crate::module::{ModuleRegistry, ModuleRequest, ModuleResponse};
use crate::site_table::SiteTable;
use crate::waf_hook::{
    Phase34SyncOutcome, finish_waf_phase5, run_waf_phase2, run_waf_phase2_no_body, run_waf_phase4,
    should_read_waf_request_body, try_run_waf_phase3_and_4_sync, waf_interruption_response,
};

/// Header used to prevent infinite Origin Shield forwarding loops.
pub const SHIELD_HOP_HEADER: HeaderName = HeaderName::from_static("x-nozdormu-shield-hop");
const WELL_KNOWN_PREFIX: &str = "/.well-known/acme-challenge/";
const MAX_SHIELD_HOPS: u32 = 4;

enum GovOutcome {
    Allow,
    AclDenied,
    RateLimited(u64),
    UrlAuthDenied,
    Redirect(StatusCode, String),
}

/// Transport protocol used by the incoming client connection.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum IngressProtocol {
    /// HTTP/1.x over TCP or TLS.
    Http1,
    /// HTTP/2 over TCP or TLS.
    Http2,
    /// HTTP/3 over QUIC.
    Http3,
}

/// Per-connection context passed into [`ProxyPipeline::handle`].
#[derive(Debug, Clone)]
pub struct ConnContext {
    /// Peer remote socket address.
    pub client_addr: SocketAddr,
    /// Local listener socket address.
    pub local_addr: SocketAddr,
    /// Whether the connection terminated TLS.
    pub is_tls: bool,
    /// Negotiated TLS SNI hostname, if available.
    pub tls_sni: Option<String>,
    /// Ingress HTTP protocol version.
    pub protocol: IngressProtocol,
}

static NEXT_PIPELINE_ID: AtomicU64 = AtomicU64::new(1);
static NEXT_CONN_SHARD: AtomicUsize = AtomicUsize::new(0);

const CONN_SHARDS: usize = 128;
const IDLE_EVICT_SHARDS: usize = 64;

#[repr(align(128))]
struct ConnCountShard(AtomicI64);

#[inline]
fn current_conn_shard() -> usize {
    thread_local! {
        static TL_CONN_SHARD: usize = NEXT_CONN_SHARD.fetch_add(1, Ordering::Relaxed) & (CONN_SHARDS - 1);
    }
    TL_CONN_SHARD.with(|&idx| idx)
}

#[inline]
pub(crate) fn should_sample_latency() -> bool {
    thread_local! {
        static TL_LAT_CTR: Cell<u32> = const { Cell::new(0) };
    }
    TL_LAT_CTR.with(|c| {
        let v = c.get();
        c.set(v.wrapping_add(1));
        v.is_multiple_of(32)
    })
}

/// Zero-`BoxBody` local response produced by [`ProxyPipeline::try_handle_local_fast`] for direct
/// HTTP/2 and HTTP/3 engines.
#[doc(hidden)]
#[derive(Debug)]
pub struct LocalFastResponse {
    pub status: StatusCode,
    pub content_type: Option<HeaderValue>,
    pub content_encoding: Option<&'static str>,
    pub vary_accept_encoding: bool,
    pub accept_ranges: bool,
    pub content_range: Option<HeaderValue>,
    pub allow: Option<&'static str>,
    pub extra_headers: smallvec::SmallVec<[(HeaderName, HeaderValue); 4]>,
    pub alt_svc: Option<HeaderValue>,
    pub omit_content_length: bool,
    pub content_length: usize,
    pub body: bytes::Bytes,
}

/// Outcome returned by [`ProxyPipeline::try_handle_local_fast`].
#[doc(hidden)]
#[derive(Debug)]
#[allow(clippy::large_enum_variant)]
pub enum LocalFastOutcome {
    Handled(LocalFastResponse),
    Misdirected,
    NotFound,
    DataPlaneNotReady,
    NeedsFullPipeline,
}

enum CachedFastPath {
    Exact(smallvec::SmallVec<[u8; 32]>),
    Prefix(smallvec::SmallVec<[u8; 32]>),
}

impl CachedFastPath {
    #[inline]
    fn matches(&self, path: &[u8]) -> bool {
        match self {
            Self::Exact(p) => path == p.as_slice(),
            Self::Prefix(pfx) => {
                let p = pfx.as_slice();
                path == p
                    || (path.len() > p.len()
                        && path.starts_with(p)
                        && (p.ends_with(b"/") || path[p.len()] == b'/'))
            }
        }
    }
}

enum CachedFastTarget {
    Static(Arc<StaticFileServer>),
    Module {
        module: Arc<dyn crate::module::EdgeModule>,
        caps: crate::module::ModuleCapabilities,
    },
}

struct CachedFastEntry {
    pipeline_addr: usize,
    router_epoch: u64,
    local_port: u16,
    sni: smallvec::SmallVec<[u8; 32]>,
    host: smallvec::SmallVec<[u8; 32]>,
    path: CachedFastPath,
    target: CachedFastTarget,
}

struct LocalFastCache {
    entries: [Option<CachedFastEntry>; 4],
    cursor: usize,
}

impl LocalFastCache {
    const fn new() -> Self {
        Self {
            entries: [None, None, None, None],
            cursor: 0,
        }
    }
}

thread_local! {
    static TL_LOCAL_FAST_CACHE: RefCell<LocalFastCache> =
        const { RefCell::new(LocalFastCache::new()) };
}

fn insert_local_fast_cache(
    pipeline_addr: usize,
    router_epoch: u64,
    local_port: u16,
    sni: smallvec::SmallVec<[u8; 32]>,
    host: smallvec::SmallVec<[u8; 32]>,
    path: CachedFastPath,
    target: CachedFastTarget,
) {
    TL_LOCAL_FAST_CACHE.with(|cell| {
        let mut cache = cell.borrow_mut();
        let idx = cache.cursor;
        cache.entries[idx] = Some(CachedFastEntry {
            pipeline_addr,
            router_epoch,
            local_port,
            sni,
            host,
            path,
            target,
        });
        cache.cursor = (idx + 1) & 3;
    });
}

#[allow(clippy::too_many_lines)]
fn exec_cached_local_fast(
    target: &CachedFastTarget,
    method: &Method,
    uri: &http::Uri,
    headers: &http::HeaderMap,
    body_is_empty: bool,
    conn_ctx: &ConnContext,
    scratch_mod_resp: &mut ModuleResponse,
) -> LocalFastOutcome {
    match target {
        CachedFastTarget::Static(static_srv) => {
            let accept_enc = headers
                .get(http::header::ACCEPT_ENCODING)
                .and_then(|v| v.to_str().ok());
            let range_hdr = headers
                .get(http::header::RANGE)
                .and_then(|v| v.to_str().ok());
            let sresp = static_srv.serve_raw(
                method.as_str().as_bytes(),
                uri.path(),
                accept_enc,
                range_hdr,
            );
            let content_range = sresp
                .content_range
                .as_deref()
                .and_then(|r| HeaderValue::from_str(r).ok());
            let accept_ranges =
                matches!(sresp.status, StatusCode::OK | StatusCode::PARTIAL_CONTENT);
            LocalFastOutcome::Handled(LocalFastResponse {
                status: sresp.status,
                content_type: Some(HeaderValue::from_static(sresp.content_type)),
                content_encoding: sresp.content_encoding,
                vary_accept_encoding: sresp.vary_accept_encoding,
                accept_ranges,
                content_range,
                allow: sresp.allow,
                extra_headers: smallvec::SmallVec::new(),
                alt_svc: None,
                omit_content_length: false,
                content_length: sresp.content_length,
                body: sresp.body,
            })
        }
        CachedFastTarget::Module { module, caps } => {
            if caps.accepts_body && !body_is_empty {
                return LocalFastOutcome::NeedsFullPipeline;
            }
            if let Some(cl_val) = headers.get(CONTENT_LENGTH) {
                let Ok(cl_str) = cl_val.to_str() else {
                    return LocalFastOutcome::NeedsFullPipeline;
                };
                let Ok(cl) = cl_str.trim().parse::<u64>() else {
                    return LocalFastOutcome::NeedsFullPipeline;
                };
                if cl > caps.max_body_bytes as u64 {
                    return LocalFastOutcome::NeedsFullPipeline;
                }
            }
            let is_head = *method == Method::HEAD;
            let header_pairs: smallvec::SmallVec<[(&[u8], &[u8]); 16]> = if caps.needs_headers {
                headers
                    .iter()
                    .map(|(k, v)| (k.as_str().as_bytes(), v.as_bytes()))
                    .collect()
            } else {
                smallvec::SmallVec::new()
            };
            let mreq = ModuleRequest {
                method: method.as_str().as_bytes(),
                path: uri.path().as_bytes(),
                query: uri.query().map_or(b"", str::as_bytes),
                headers: &header_pairs,
                body: b"",
                protocol: conn_ctx.protocol,
                is_tls: conn_ctx.is_tls,
            };
            scratch_mod_resp.clear();
            if scratch_mod_resp.body.capacity() < 4096 {
                scratch_mod_resp.body.reserve(64 * 1024);
            }
            module.handle(&mreq, scratch_mod_resp);
            let len = scratch_mod_resp.body_len();
            let payload = if is_head {
                scratch_mod_resp.clear_active_body();
                bytes::Bytes::new()
            } else if !scratch_mod_resp.vec_body_is_empty() {
                let b = bytes::Bytes::copy_from_slice(scratch_mod_resp.body_bytes());
                scratch_mod_resp.clear_active_body();
                b
            } else {
                scratch_mod_resp.body.split().freeze()
            };
            let status = scratch_mod_resp.status;
            let content_type = scratch_mod_resp.content_type.take();
            let extra_headers = std::mem::take(&mut scratch_mod_resp.headers);
            scratch_mod_resp.status = StatusCode::OK;
            LocalFastOutcome::Handled(LocalFastResponse {
                status,
                content_type,
                content_encoding: None,
                vary_accept_encoding: false,
                accept_ranges: false,
                content_range: None,
                allow: None,
                extra_headers,
                alt_svc: None,
                omit_content_length: !is_head
                    && matches!(
                        conn_ctx.protocol,
                        IngressProtocol::Http2 | IngressProtocol::Http3
                    ),
                content_length: len,
                body: payload,
            })
        }
    }
}

/// Protocol-agnostic CDN proxy pipeline.
pub struct ProxyPipeline {
    pipeline_id: u64,
    sites_epoch: AtomicU64,
    sites: ArcSwap<SiteTable>,
    router: ArcSwap<GatewayRouter>,
    governance: Arc<SiteGovernanceTable>,
    waf_subsystem: Arc<WafSubsystem>,
    waf_audit_sink: Arc<dyn WafAuditSink>,
    waf_spool: Arc<WafSpoolGovernor>,
    upstreams: Arc<UpstreamPoolManager>,
    challenges: Challenges,
    tls_router: Option<Arc<nozdormu_edge_tls::SniCertRouter>>,
    ctrl_http01_fallback: Option<Arc<dyn Http01FallbackClient>>,
    self_endpoints: ArcSwap<HashSet<String>>,
    hooks: Option<Arc<dyn ProxyHooks>>,
    modules: Arc<ModuleRegistry>,
    static_servers: ArcSwap<FxHashMap<RouteId, Arc<StaticFileServer>>>,
    cache_subsystem: Arc<CacheSubsystem>,
    swr_tracker: Arc<SwrTracker>,
    global_features: ArcSwap<GlobalFeatureGates>,
    h3_alt_svc_cached: ArcSwap<Option<(u16, HeaderValue)>>,
    telemetry: Option<Arc<dyn ProxyTelemetry>>,
    active_conn_shards: Box<[ConnCountShard; CONN_SHARDS]>,
    max_client_conns: u64,
    idle_evict_notify: Arc<Notify>,
    idle_evict_shards: Arc<[Notify; IDLE_EVICT_SHARDS]>,
    data_plane_ready: AtomicBool,
    skip_waf_on_cache_hit: AtomicBool,
    pure_passthrough_mode: AtomicBool,
    direct_h1_eligible: AtomicBool,
    direct_h2_fast_eligible: AtomicBool,
    any_shield_enabled: AtomicBool,
    any_cache_enabled: AtomicBool,
    any_waf_enabled: AtomicBool,
}

impl std::fmt::Debug for ProxyPipeline {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ProxyPipeline")
            .field("upstreams", &self.upstreams)
            .field("challenges", &self.challenges)
            .finish_non_exhaustive()
    }
}

impl ProxyPipeline {
    #[doc = "Use the same managed bindings as the ingress certificate resolver."]
    #[must_use]
    pub fn with_tls_router(mut self, router: Arc<nozdormu_edge_tls::SniCertRouter>) -> Self {
        self.tls_router = Some(router);
        self
    }

    /// Creates a new [`ProxyPipeline`] with no-op Stage 1 hooks.
    #[must_use]
    pub fn new(upstreams: Arc<UpstreamPoolManager>, challenges: Challenges) -> Self {
        Self {
            pipeline_id: NEXT_PIPELINE_ID.fetch_add(1, Ordering::Relaxed),
            sites_epoch: AtomicU64::new(0),
            sites: ArcSwap::from_pointee(SiteTable::new()),
            router: ArcSwap::from_pointee(GatewayRouter::new()),
            governance: Arc::new(SiteGovernanceTable::new()),
            waf_subsystem: Arc::new(WafSubsystem::dormant()),
            waf_audit_sink: noop_audit_sink(),
            waf_spool: Arc::new(WafSpoolGovernor::new(WafSpoolConfig::default())),
            upstreams,
            challenges,
            ctrl_http01_fallback: None,
            tls_router: None,
            self_endpoints: ArcSwap::from_pointee(HashSet::new()),
            hooks: None,
            modules: Arc::new(ModuleRegistry::new()),
            static_servers: ArcSwap::from_pointee(FxHashMap::default()),
            cache_subsystem: Arc::new(CacheSubsystem::dormant(CacheConfig {
                enabled: false,
                ..CacheConfig::default()
            })),
            swr_tracker: Arc::new(SwrTracker::default()),
            global_features: ArcSwap::from_pointee(GlobalFeatureGates::cdn_defaults()),
            h3_alt_svc_cached: ArcSwap::from_pointee(None),
            telemetry: None,
            active_conn_shards: Box::new(std::array::from_fn(|_| {
                ConnCountShard(AtomicI64::new(0))
            })),
            max_client_conns: detect_max_client_conns(),
            idle_evict_notify: Arc::new(Notify::new()),
            idle_evict_shards: Arc::new(std::array::from_fn(|_| Notify::new())),
            data_plane_ready: AtomicBool::new(true),
            skip_waf_on_cache_hit: AtomicBool::new(false),
            pure_passthrough_mode: AtomicBool::new(false),
            direct_h1_eligible: AtomicBool::new(false),
            direct_h2_fast_eligible: AtomicBool::new(false),
            any_shield_enabled: AtomicBool::new(false),
            any_cache_enabled: AtomicBool::new(false),
            any_waf_enabled: AtomicBool::new(false),
        }
    }

    /// Returns `true` when this pipeline is in pure zero-overhead HTTP/1.1 passthrough mode
    /// (no hooks, no cache, no access-log path, and every loaded site has WAF off, no-op
    /// governance, no Origin Shield, and no compression).
    #[must_use]
    pub fn is_pure_passthrough_mode(&self) -> bool {
        self.pure_passthrough_mode.load(Ordering::Acquire)
    }

    /// Returns `true` when plain-TCP HTTP/1.1 connections may enter the direct zero-`HeaderMap`
    /// ingress engine (pure passthrough sites OR sites using strictly inbound-only WAF profiles).
    #[must_use]
    pub fn is_direct_h1_eligible(&self) -> bool {
        self.direct_h1_eligible.load(Ordering::Acquire)
            && self
                .tls_router
                .as_ref()
                .is_none_or(|router| router.automatic_https().is_none())
    }

    /// Returns `true` when TLS HTTP/2 and HTTP/3 connections may enter the zero-`HeaderMap`,
    /// zero-alloc fast engines (all loaded sites are pure passthrough, telemetry is off, and every
    /// route is a simple Tier-1 local `Static`/`Module` route).
    #[must_use]
    pub fn is_direct_h2_fast_eligible(&self) -> bool {
        self.direct_h2_fast_eligible.load(Ordering::Acquire)
            && self.is_data_plane_ready()
            && self
                .tls_router
                .as_ref()
                .is_none_or(|router| router.automatic_https().is_none())
    }

    /// Returns the unique identifier of this pipeline instance.
    #[inline]
    #[must_use]
    pub(crate) const fn id(&self) -> u64 {
        self.pipeline_id
    }

    /// Returns the monotonically increasing route/site table epoch used to invalidate
    /// connection-local fast route caches on hot reloads.
    #[inline]
    #[must_use]
    pub fn router_epoch(&self) -> u64 {
        self.sites_epoch.load(Ordering::Acquire)
    }

    #[inline]
    pub(crate) fn with_router<R>(&self, f: impl FnOnce(&GatewayRouter) -> R) -> R {
        self.with_router_snapshot(f)
    }

    /// Returns `true` when at least one active site has Origin Shield enabled under global gates.
    #[must_use]
    pub fn is_shield_enabled(&self) -> bool {
        self.any_shield_enabled.load(Ordering::Relaxed)
    }

    /// Returns `true` when at least one active site uses caching under global gates.
    #[must_use]
    pub fn is_cache_active(&self) -> bool {
        self.any_cache_enabled.load(Ordering::Relaxed)
    }

    /// Returns `true` when at least one active site uses WAF under global gates.
    #[must_use]
    pub fn is_waf_active(&self) -> bool {
        self.any_waf_enabled.load(Ordering::Relaxed)
    }

    /// Recomputes cached fast-path and subsystem-enablement bitflags and bumps `sites_epoch`
    /// so connection-local route caches refresh immediately after runtime feature toggles.
    pub fn refresh_feature_flags(&self) {
        let t = self.sites.load();
        self.recompute_pure_passthrough(&t);
        self.sites_epoch.fetch_add(1, Ordering::Release);
    }

    fn recompute_pure_passthrough(&self, table: &SiteTable) {
        let features = self.global_features.load();
        let hooks_none = self.hooks.is_none();
        let cache_active = features.cache_l1.allows_activation()
            && self
                .cache_subsystem
                .current()
                .is_some_and(|c| c.is_enabled());
        let waf_active_global = features.waf.allows_activation() && self.waf_subsystem.is_active();
        let shield_allowed = features.origin_shield.allows_activation();
        let no_path_log = !self
            .telemetry
            .as_ref()
            .is_some_and(|t| t.needs_request_path());
        let sites = table.all_sites();
        let router = self.router.load();
        let any_shield = shield_allowed && sites.iter().any(|s| s.origin_shield.is_some());
        let any_waf = waf_active_global
            && sites
                .iter()
                .any(|s| s.waf.mode != WafMode::Off && s.waf.profile_id.is_some());
        let any_cache = cache_active && sites.iter().any(|s| s.cache_policy.enabled);
        self.any_shield_enabled.store(any_shield, Ordering::Release);
        self.any_waf_enabled.store(any_waf, Ordering::Release);
        self.any_cache_enabled.store(any_cache, Ordering::Release);

        let base_ok = hooks_none && !cache_active && no_path_log && !sites.is_empty();
        let all_plain_sites = base_ok && sites.iter().all(|s| self.is_site_pure_passthrough(s));
        // Per-route `direct_ingress_h1` admission: enter direct engine whenever at least one
        // route is eligible (even if sibling routes enable Cache, WAF, gRPC, or filters).
        let any_direct_route = hooks_none
            && no_path_log
            && if router.is_single_catchall_host_only() {
                base_ok && sites.iter().any(|s| self.is_site_direct_h1_eligible(s))
            } else {
                router.any_direct_h1()
            };
        self.pure_passthrough_mode
            .store(all_plain_sites, Ordering::Release);
        self.direct_h1_eligible
            .store(any_direct_route, Ordering::Release);
        self.direct_h2_fast_eligible.store(
            all_plain_sites && router.all_local_fast_h2() && self.telemetry.is_none(),
            Ordering::Release,
        );
    }

    /// Configures whether fresh L1 cache hits on safe `GET`/`HEAD` requests bypass WAF Phase 1..4.
    #[must_use]
    pub fn with_skip_waf_on_cache_hit(self, enabled: bool) -> Self {
        self.skip_waf_on_cache_hit.store(enabled, Ordering::Release);
        self
    }

    /// Updates `skip_waf_on_cache_hit` dynamically at runtime.
    pub fn set_skip_waf_on_cache_hit(&self, enabled: bool) {
        self.skip_waf_on_cache_hit.store(enabled, Ordering::Release);
    }

    /// Toggles data-plane readiness; when `false` (`oversize_isolated` or pre-sync), business
    /// requests fail closed with `503 Service Unavailable` while keeping admin/`WatchHub` alive.
    pub fn set_data_plane_ready(&self, ready: bool) {
        self.data_plane_ready.store(ready, Ordering::Release);
    }

    /// Returns whether the data plane is ready to serve business requests.
    #[must_use]
    pub fn is_data_plane_ready(&self) -> bool {
        self.data_plane_ready.load(Ordering::Acquire)
    }

    /// Attaches an in-process [`ModuleRegistry`] to serve `module` routes through this pipeline.
    #[must_use]
    pub fn with_modules(mut self, modules: Arc<ModuleRegistry>) -> Self {
        self.modules = modules;
        self
    }

    /// Returns the registered in-process [`ModuleRegistry`].
    #[must_use]
    pub fn modules(&self) -> &Arc<ModuleRegistry> {
        &self.modules
    }

    /// Looks up the compiled [`StaticFileServer`] for `route_id`.
    #[must_use]
    pub fn static_server_for_route(&self, route_id: &RouteId) -> Option<Arc<StaticFileServer>> {
        self.static_servers.load().get(route_id).cloned()
    }

    /// Borrows the compiled [`StaticFileServer`] for `route_id` from a thread-local epoch cache
    /// without cloning `Arc` on steady-state H2/H3 requests.
    pub fn with_static_server<R>(
        &self,
        route_id: &RouteId,
        f: impl FnOnce(&StaticFileServer) -> R,
    ) -> Option<R> {
        type StaticMapCache = (u64, u64, Arc<FxHashMap<RouteId, Arc<StaticFileServer>>>);
        thread_local! {
            static TL_STATIC_SERVERS: RefCell<Option<StaticMapCache>> = const { RefCell::new(None) };
        }
        let epoch = self.sites_epoch.load(Ordering::Acquire);
        let mut f_opt = Some(f);
        let hit: Option<Option<R>> = TL_STATIC_SERVERS.with(|cell| {
            let borrow = cell.borrow();
            let (pid, cached_epoch, map) = borrow.as_ref()?;
            if *pid == self.pipeline_id && *cached_epoch == epoch {
                let func = f_opt.take()?;
                Some(map.get(route_id).map(|srv| func(srv.as_ref())))
            } else {
                None
            }
        });
        if let Some(res) = hit {
            return res;
        }
        let fresh = self.static_servers.load_full();
        let fresh_epoch = self.sites_epoch.load(Ordering::Acquire);
        let res = fresh.get(route_id).map(|srv| {
            if let Some(func) = f_opt.take() {
                func(srv.as_ref())
            } else {
                unreachable!("TL_STATIC_SERVERS miss left closure consumed")
            }
        });
        TL_STATIC_SERVERS.with(|cell| {
            *cell.borrow_mut() = Some((self.pipeline_id, fresh_epoch, fresh));
        });
        res
    }

    /// Returns `true` when an attached TLS router has automatic HTTPS enabled.
    #[must_use]
    pub fn has_automatic_https(&self) -> bool {
        self.tls_router
            .as_ref()
            .and_then(|router| router.automatic_https())
            .is_some()
    }

    /// Returns the dynamic client connection soft limit derived from `RLIMIT_NOFILE`.
    #[must_use]
    pub const fn max_client_conns(&self) -> u64 {
        self.max_client_conns
    }

    /// Wakes idle keep-alive connections so they close promptly under descriptor pressure.
    pub fn evict_idle_connections(&self) {
        self.idle_evict_notify.notify_waiters();
        for shard in self.idle_evict_shards.iter() {
            shard.notify_waiters();
        }
    }

    /// Returns the shared notifier used to wake idle connections under descriptor pressure.
    #[must_use]
    pub fn idle_evict_notifier(&self) -> &Arc<Notify> {
        &self.idle_evict_notify
    }

    /// Returns a sharded idle eviction notifier bound to the calling thread to avoid global
    /// wait-list mutex contention across many cores.
    #[inline]
    pub(crate) fn current_idle_evict_notifier(&self) -> &Notify {
        &self.idle_evict_shards[current_conn_shard() & (IDLE_EVICT_SHARDS - 1)]
    }

    /// Attaches a pre-built [`SiteGovernanceTable`] to this pipeline (Stage 3).
    #[must_use]
    pub fn with_governance(mut self, governance: Arc<SiteGovernanceTable>) -> Self {
        self.governance = governance;
        let t = self.sites.load();
        self.recompute_pure_passthrough(&t);
        self
    }

    /// Returns the active [`SiteGovernanceTable`].
    #[must_use]
    pub fn governance(&self) -> &Arc<SiteGovernanceTable> {
        &self.governance
    }

    /// Configures global 3-tier feature gates (`GlobalFeatureGates`) at construction time.
    #[must_use]
    pub fn with_global_features(self, features: GlobalFeatureGates) -> Self {
        self.global_features.store(Arc::new(features));
        let t = self.sites.load();
        self.recompute_pure_passthrough(&t);
        self
    }

    /// Dynamically updates global 3-tier feature gates at runtime.
    pub fn set_global_features(&self, features: GlobalFeatureGates) {
        self.global_features.store(Arc::new(features));
        self.refresh_feature_flags();
    }

    /// Returns the active [`GlobalFeatureGates`].
    #[must_use]
    pub fn global_features(&self) -> Arc<GlobalFeatureGates> {
        self.global_features.load_full()
    }

    /// Attaches a shared [`WafStore`] to this pipeline (Stage 3).
    #[must_use]
    pub fn with_waf_store(mut self, waf_store: WafStore) -> Self {
        self.waf_subsystem = Arc::new(WafSubsystem::from_store(waf_store));
        let t = self.sites.load();
        self.recompute_pure_passthrough(&t);
        self
    }

    /// Attaches a lazy [`WafSubsystem`] to this pipeline.
    #[must_use]
    pub fn with_waf_subsystem(mut self, waf_subsystem: Arc<WafSubsystem>) -> Self {
        self.waf_subsystem = waf_subsystem;
        let t = self.sites.load();
        self.recompute_pure_passthrough(&t);
        self
    }

    /// Returns the underlying lazy [`WafSubsystem`].
    #[must_use]
    pub fn waf_subsystem(&self) -> &Arc<WafSubsystem> {
        &self.waf_subsystem
    }

    /// Returns the active [`WafStore`], if activated and permitted by global gates.
    #[must_use]
    pub fn waf_store(&self) -> Option<WafStore> {
        if !self.global_features.load().waf.allows_activation() {
            return None;
        }
        self.waf_subsystem.current()
    }

    /// Attaches a bounded [`WafAuditSink`] for Phase 5 OCSF (`class_uid: 4002`) events.
    #[must_use]
    pub fn with_waf_audit_sink(mut self, sink: Arc<dyn WafAuditSink>) -> Self {
        self.waf_audit_sink = sink;
        self
    }

    /// Configures the 3-tier adaptive WAF Phase 2 request-body spooling governor.
    #[must_use]
    pub fn with_waf_spool_config(mut self, config: WafSpoolConfig) -> Self {
        self.waf_spool = Arc::new(WafSpoolGovernor::new(config));
        self
    }

    /// Returns the active [`WafSpoolGovernor`].
    #[must_use]
    pub fn waf_spool_governor(&self) -> &Arc<WafSpoolGovernor> {
        &self.waf_spool
    }

    /// Attaches a multi-tier [`CacheEngine`] to this pipeline (Stage 2).
    #[must_use]
    pub fn with_cache(mut self, cache: Arc<CacheEngine>) -> Self {
        self.cache_subsystem = Arc::new(CacheSubsystem::from_active(cache));
        let t = self.sites.load();
        self.recompute_pure_passthrough(&t);
        self
    }

    /// Attaches a lazy [`CacheSubsystem`] to this pipeline.
    #[must_use]
    pub fn with_cache_subsystem(mut self, cache_subsystem: Arc<CacheSubsystem>) -> Self {
        self.cache_subsystem = cache_subsystem;
        let t = self.sites.load();
        self.recompute_pure_passthrough(&t);
        self
    }

    /// Returns the underlying lazy [`CacheSubsystem`].
    #[must_use]
    pub fn cache_subsystem(&self) -> &Arc<CacheSubsystem> {
        &self.cache_subsystem
    }

    /// Returns the active [`CacheEngine`], if activated and permitted by global gates.
    #[must_use]
    pub fn cache(&self) -> Option<Arc<CacheEngine>> {
        if !self.global_features.load().cache_l1.allows_activation() {
            return None;
        }
        self.cache_subsystem.current()
    }

    /// Builds a [`PrefetchFetcher`] backed by a weak reference to this [`ProxyPipeline`].
    #[must_use]
    pub fn prefetch_fetcher(self: &Arc<Self>) -> Arc<dyn PrefetchFetcher> {
        Arc::new(PipelinePrefetchFetcher {
            pipeline: Arc::downgrade(self),
        })
    }

    /// Attaches custom [`ProxyHooks`] (used by Stages 2 & 3 for Cache, Rules, WAF, Metrics).
    #[must_use]
    pub fn with_hooks(mut self, hooks: Arc<dyn ProxyHooks>) -> Self {
        self.hooks = Some(hooks);
        let t = self.sites.load();
        self.recompute_pure_passthrough(&t);
        self
    }

    /// Attaches an optional control-plane HTTP-01 fallback client (used in Stage 4 cluster mode).
    #[must_use]
    pub fn with_http01_fallback(mut self, fallback: Arc<dyn Http01FallbackClient>) -> Self {
        self.ctrl_http01_fallback = Some(fallback);
        self
    }

    /// Attaches a lock-free [`ProxyTelemetry`] collector for Prometheus `/metrics` & Access Logs.
    #[must_use]
    pub fn with_telemetry(mut self, telemetry: Arc<dyn ProxyTelemetry>) -> Self {
        self.telemetry = Some(telemetry);
        let t = self.sites.load();
        self.recompute_pure_passthrough(&t);
        self
    }

    #[must_use]
    pub(crate) fn sites_epoch(&self) -> u64 {
        self.sites_epoch.load(Ordering::Acquire)
    }

    #[must_use]
    pub(crate) fn telemetry(&self) -> Option<&Arc<dyn ProxyTelemetry>> {
        self.telemetry.as_ref()
    }

    #[must_use]
    pub(crate) fn is_site_pure_passthrough(&self, site: &EdgeSiteConfig) -> bool {
        let features = self.global_features.load();
        let waf_off = !features.waf.allows_activation()
            || !self.waf_subsystem.is_active()
            || site.waf.mode == WafMode::Off
            || site.waf.profile_id.is_none();
        let shield_off =
            !features.origin_shield.allows_activation() || site.origin_shield.is_none();
        site.automatic_https.is_empty()
            && waf_off
            && shield_off
            && !site.compression.gzip
            && !site.compression.brotli
            && self
                .governance
                .with_site(&site.id, |gov| gov.is_none_or(|g| g.is_noop))
    }

    #[must_use]
    pub(crate) fn is_site_direct_h1_eligible(&self, site: &EdgeSiteConfig) -> bool {
        let features = self.global_features.load();
        let waf_ok = !features.waf.allows_activation()
            || self.waf_subsystem.current().is_none_or(|pool| {
                site.waf.mode == WafMode::Off
                    || site
                        .waf
                        .profile_id
                        .as_ref()
                        .is_none_or(|id| pool.is_inbound_only_profile(id))
            });
        let shield_off =
            !features.origin_shield.allows_activation() || site.origin_shield.is_none();
        site.automatic_https.is_empty()
            && waf_ok
            && shield_off
            && !site.compression.gzip
            && !site.compression.brotli
            && self
                .governance
                .with_site(&site.id, |gov| gov.is_none_or(|g| g.is_noop))
    }

    #[must_use]
    pub(crate) fn waf_audit_sink(&self) -> &Arc<dyn WafAuditSink> {
        &self.waf_audit_sink
    }

    #[must_use]
    pub(crate) fn waf_epoch(&self) -> u64 {
        self.waf_subsystem.epoch()
    }

    /// Returns the current number of active downstream connections.
    #[must_use]
    pub fn active_connections(&self) -> u64 {
        let mut sum: i64 = 0;
        for shard in &self.active_conn_shards {
            sum = sum.saturating_add(shard.0.load(Ordering::Relaxed));
        }
        u64::try_from(sum.max(0)).unwrap_or(0)
    }

    /// Records a newly accepted downstream connection.
    #[inline]
    pub fn connection_opened(&self) {
        self.active_conn_shards[current_conn_shard()]
            .0
            .fetch_add(1, Ordering::Relaxed);
        if let Some(t) = &self.telemetry {
            t.on_connection_open();
        }
    }

    /// Records a closed downstream connection.
    #[inline]
    pub fn connection_closed(&self) {
        self.active_conn_shards[current_conn_shard()]
            .0
            .fetch_sub(1, Ordering::Relaxed);
        if let Some(t) = &self.telemetry {
            t.on_connection_close();
        }
    }

    /// Atomically replaces the active [`SiteTable`] and reloads per-site governance rules.
    pub fn reload_sites(&self, table: SiteTable) {
        let sites = table.all_sites();
        let router = GatewayRouter::from_site_table(&table);
        let table_arc = Arc::new(table);
        if let Err(err) = self.governance.reload_from_sites(&sites) {
            tracing::warn!(error = %err, "failed to compile governance rules during site reload");
        }
        self.router.store(Arc::new(router));
        self.recompute_pure_passthrough(&table_arc);
        self.sites.store(table_arc);
        self.sites_epoch.fetch_add(1, Ordering::Release);
    }

    /// Atomically compiles and activates a full set of Gateway IR [`L7RouteSpec`] routes in the
    /// dual-tier [`GatewayRouter`], updating governance tables and per-route `DIRECT_H1_ELIGIBLE`
    /// flags.
    ///
    /// # Errors
    ///
    /// Returns an error string if route path/header/query regex compilation fails.
    pub fn reload_gateway_routes(&self, routes: &[L7RouteSpec]) -> Result<(), String> {
        self.reload_gateway_routes_with_listeners(routes, &[])
    }

    /// Atomically compiles and activates Gateway IR [`L7RouteSpec`] routes together with
    /// [`nozdormu_gateway_ir::ListenerSpec`] metadata so multi-listener ports enforce listener
    /// isolation and HTTPS `421 Misdirected Request` checks.
    ///
    /// # Errors
    ///
    /// Returns an error string if route path/header/query regex compilation fails.
    pub fn reload_gateway_routes_with_listeners(
        &self,
        routes: &[L7RouteSpec],
        listeners: &[nozdormu_gateway_ir::ListenerSpec],
    ) -> Result<(), String> {
        let compiled_router = GatewayRouter::from_routes_and_listeners(routes, listeners)?;
        let prev_statics = self.static_servers.load();
        let mut next_statics = FxHashMap::default();
        for route in routes {
            if let Some(ref sd) = route.static_dir {
                let desired = StaticServerConfig {
                    root_dir: sd.root.clone(),
                    strip_prefix: sd.strip_prefix.clone(),
                    precompressed: sd.precompressed,
                    max_cache_bytes: sd
                        .max_cache_bytes
                        .unwrap_or(nozdormu_edge_static::DEFAULT_MAX_CACHE_BYTES),
                    max_entry_bytes: nozdormu_edge_static::DEFAULT_MAX_ENTRY_BYTES,
                    revalidate_interval_ms: sd.revalidate_interval_ms.unwrap_or(0),
                };
                let server = prev_statics
                    .get(&route.id)
                    .filter(|existing| existing.config() == &desired)
                    .cloned()
                    .unwrap_or_else(|| Arc::new(StaticFileServer::new(desired)));
                next_statics.insert(route.id.clone(), server);
            }
        }
        self.static_servers.store(Arc::new(next_statics));
        let sites = compiled_router.all_sites();
        let table = SiteTable::from_sites(&sites);
        let table_arc = Arc::new(table);
        if let Err(err) = self.governance.reload_from_sites(&sites) {
            tracing::warn!(error = %err, "failed to compile governance rules during gateway route reload");
        }
        self.router.store(Arc::new(compiled_router));
        self.recompute_pure_passthrough(&table_arc);
        self.sites.store(table_arc);
        self.sites_epoch.fetch_add(1, Ordering::Release);
        Ok(())
    }

    /// Borrows the active [`GatewayRouter`] inside the thread-local epoch cache without cloning
    /// its `Arc` on steady-state requests.
    pub fn with_router_snapshot<R>(&self, f: impl FnOnce(&GatewayRouter) -> R) -> R {
        type RouterCache = (u64, u64, Arc<GatewayRouter>);
        thread_local! {
            static TL_ROUTER: RefCell<Option<RouterCache>> = const { RefCell::new(None) };
        }
        let epoch = self.sites_epoch.load(Ordering::Acquire);
        let mut f_opt = Some(f);
        let hit: Option<R> = TL_ROUTER.with(|cell| {
            let borrow = cell.borrow();
            let (pid, cached_epoch, router) = borrow.as_ref()?;
            if *pid == self.pipeline_id && *cached_epoch == epoch {
                let func = f_opt.take()?;
                Some(func(router))
            } else {
                None
            }
        });
        if let Some(res) = hit {
            return res;
        }
        let fresh = self.router.load_full();
        let fresh_epoch = self.sites_epoch.load(Ordering::Acquire);
        TL_ROUTER.with(|cell| {
            *cell.borrow_mut() = Some((self.pipeline_id, fresh_epoch, fresh));
        });
        if let Some(func) = f_opt {
            TL_ROUTER.with(|cell| {
                let borrow = cell.borrow();
                if let Some((_, _, router)) = borrow.as_ref() {
                    return func(router);
                }
                unreachable!("TL_ROUTER just populated")
            })
        } else {
            unreachable!("TL_ROUTER miss left closure consumed")
        }
    }

    /// Returns a snapshot of the active [`GatewayRouter`].
    #[must_use]
    pub fn router_snapshot(&self) -> Arc<GatewayRouter> {
        self.router.load_full()
    }

    /// Atomically replaces the set of local node endpoint strings (`ip:port`) used for
    /// Origin Shield self-endpoint bypass.
    pub fn set_self_endpoints(&self, endpoints: HashSet<String>) {
        self.self_endpoints.store(Arc::new(endpoints));
    }

    /// Sets the advertised HTTP/3 `Alt-Svc` UDP port for sites with `h3_alt_svc = true`.
    pub fn set_h3_alt_svc_port(&self, port: Option<u16>) {
        let cached = port.and_then(|p| {
            HeaderValue::from_str(&format!("h3=\":{p}\"; ma=86400"))
                .ok()
                .map(|val| (p, val))
        });
        self.h3_alt_svc_cached.store(Arc::new(cached));
    }

    /// Returns the currently configured HTTP/3 `Alt-Svc` UDP port, if any.
    #[must_use]
    pub fn h3_alt_svc_port(&self) -> Option<u16> {
        self.h3_alt_svc_cached
            .load()
            .as_ref()
            .as_ref()
            .map(|(p, _)| *p)
    }

    #[inline]
    fn cached_alt_svc_value(&self) -> Option<HeaderValue> {
        self.h3_alt_svc_cached
            .load()
            .as_ref()
            .as_ref()
            .map(|(_, val)| val.clone())
    }

    /// Returns the underlying [`UpstreamPoolManager`].
    #[must_use]
    pub fn upstreams(&self) -> &Arc<UpstreamPoolManager> {
        &self.upstreams
    }

    /// Borrows the active [`SiteTable`] inside the thread-local epoch cache without cloning its
    /// `Arc` or touching shared atomic reference counts on steady-state requests.
    pub fn with_sites_snapshot<R>(&self, f: impl FnOnce(&SiteTable) -> R) -> R {
        type SiteTableCache = (u64, u64, Arc<SiteTable>);
        thread_local! {
            static TL_SITE_TABLE: RefCell<Option<SiteTableCache>> = const { RefCell::new(None) };
        }
        let epoch = self.sites_epoch.load(Ordering::Acquire);
        let mut f_opt = Some(f);
        let hit: Option<R> = TL_SITE_TABLE.with(|cell| {
            let borrow = cell.borrow();
            let (pid, cached_epoch, table) = borrow.as_ref()?;
            if *pid == self.pipeline_id && *cached_epoch == epoch {
                let func = f_opt.take()?;
                Some(func(table))
            } else {
                None
            }
        });
        if let Some(res) = hit {
            return res;
        }
        let fresh = self.sites.load_full();
        let fresh_epoch = self.sites_epoch.load(Ordering::Acquire);
        TL_SITE_TABLE.with(|cell| {
            *cell.borrow_mut() = Some((self.pipeline_id, fresh_epoch, fresh));
        });
        if let Some(func) = f_opt {
            TL_SITE_TABLE.with(|cell| {
                let borrow = cell.borrow();
                if let Some((_, _, table)) = borrow.as_ref() {
                    return func(table);
                }
                unreachable!("TL_SITE_TABLE just populated")
            })
        } else {
            unreachable!("TL_SITE_TABLE miss left closure consumed")
        }
    }

    /// Returns a snapshot of the active [`SiteTable`].
    #[must_use]
    pub fn sites_snapshot(&self) -> Arc<SiteTable> {
        self.sites.load_full()
    }

    /// Returns the attached [`ProxyHooks`], if configured.
    #[must_use]
    pub(crate) fn hooks(&self) -> Option<&Arc<dyn ProxyHooks>> {
        self.hooks.as_ref()
    }

    /// Handles a single HTTP request across any ingress protocol (H1, H2, or H3).
    #[allow(clippy::too_many_lines, clippy::large_futures)]
    pub async fn handle(&self, req: Request<BoxBody>, conn_ctx: &ConnContext) -> Response<BoxBody> {
        Box::pin(self.handle_with_xff(req, conn_ctx, None)).await
    }

    /// Handles a single HTTP request reusing a connection-invariant `X-Forwarded-For` header
    /// value when available.
    #[allow(clippy::too_many_lines, clippy::large_futures)]
    pub(crate) async fn handle_with_xff(
        &self,
        mut req: Request<BoxBody>,
        conn_ctx: &ConnContext,
        precomputed_xff: Option<&HeaderValue>,
    ) -> Response<BoxBody> {
        strip_public_mesh_headers(req.headers_mut());
        let needs_path = self
            .telemetry
            .as_ref()
            .is_some_and(|t| t.needs_request_path());
        let start = if self.telemetry.is_some() && (needs_path || should_sample_latency()) {
            Some(Instant::now())
        } else {
            None
        };
        let bytes_in = if self.telemetry.is_some() {
            estimate_request_bytes(&req)
        } else {
            0
        };
        let orig_path = if needs_path {
            req.uri()
                .path_and_query()
                .map_or("/", http::uri::PathAndQuery::as_str)
                .to_owned()
        } else {
            String::new()
        };

        // 1. ACME HTTP-01 challenge check (GET / HEAD on /.well-known/acme-challenge/<token>)
        if !conn_ctx.is_tls
            && let Some(view) = self
                .tls_router
                .as_ref()
                .and_then(|router| router.automatic_https())
        {
            let host = req
                .uri()
                .authority()
                .map(http::uri::Authority::as_str)
                .or_else(|| req.headers().get(http::header::HOST)?.to_str().ok());
            if let Some(response) = host.and_then(|host| view.http(host, req.method(), req.uri())) {
                return response.map(full_body);
            }
        }
        if !conn_ctx.is_tls
            && (req.method() == Method::GET || req.method() == Method::HEAD)
            && req.uri().path().starts_with(WELL_KNOWN_PREFIX)
            && let Some(resp) = self.try_serve_http01(&req).await
        {
            self.emit_simple_telemetry(
                "_acme",
                conn_ctx,
                req.method(),
                extract_request_host(&req).unwrap_or_default(),
                orig_path,
                &resp,
                RequestOutcomeKind::Http01Challenge,
                bytes_in,
                start,
            );
            return resp;
        }

        if !self.is_data_plane_ready() {
            let mut resp = plain_error(
                StatusCode::SERVICE_UNAVAILABLE,
                "edge data plane isolated pending compacted snapshot recovery",
            );
            resp.headers_mut()
                .insert(RETRY_AFTER, HeaderValue::from_static("5"));
            return resp;
        }

        // 2. Site & Gateway API route resolution (Tier 1 Radix + Tier 2 dredge SIMD regex)
        let host_borrow = extract_request_host_fast(&req);
        let sni_borrow = if host_borrow.is_none() {
            conn_ctx.tls_sni.as_deref()
        } else {
            None
        };
        let norm_host_lookup: std::borrow::Cow<'_, str> = match host_borrow.as_ref() {
            Some(h) => std::borrow::Cow::Borrowed(h.as_str()),
            None => match sni_borrow {
                Some(sni) if sni.bytes().any(|b| b.is_ascii_uppercase()) => {
                    std::borrow::Cow::Owned(sni.to_ascii_lowercase())
                }
                Some(sni) => std::borrow::Cow::Borrowed(sni),
                None => std::borrow::Cow::Borrowed(""),
            },
        };

        if conn_ctx.is_tls
            && let Some(router) = &self.tls_router
            && let Some(view) = router.automatic_https()
        {
            let identity = conn_ctx
                .tls_sni
                .clone()
                .unwrap_or_else(|| conn_ctx.local_addr.ip().to_string());
            if !identity
                .trim_end_matches('.')
                .eq_ignore_ascii_case(&norm_host_lookup)
                && (view.certificate(&identity).is_some()
                    || view.certificate(&norm_host_lookup).is_some())
            {
                return plain_error(StatusCode::MISDIRECTED_REQUEST, "misdirected request");
            }
        }

        // Fast zero-`Arc`-clone path for local `Static` and synchronous `Module` routes
        // (avoids cloning `SiteTable`, `GatewayRouter`, `CompiledRoute`, and `StaticFileServer`
        // on H2 and H3 steady-state requests).
        let fast_local = self.with_router_snapshot(|router| {
            if conn_ctx.is_tls
                && conn_ctx.tls_sni.is_some()
                && router.is_misdirected_https(
                    Some(conn_ctx.local_addr.port()),
                    conn_ctx.tls_sni.as_deref(),
                    &norm_host_lookup,
                )
            {
                return FastLocalOutcome::Misdirected;
            }
            if router.is_single_catchall_host_only() {
                return FastLocalOutcome::ContinueProxy;
            }
            let Some(m) = router.resolve_full_ref(
                Some(conn_ctx.local_addr.port()),
                &norm_host_lookup,
                req.method(),
                req.uri(),
                req.headers(),
            ) else {
                return FastLocalOutcome::NoMatch;
            };
            let site = &m.route.site_projection;
            if m.route.spec.static_dir.is_some() {
                let Some(mut resp) = self.with_static_server(&m.route.spec.id, |server| {
                    server
                        .serve(req.method(), req.uri().path(), req.headers())
                        .map(full_body)
                }) else {
                    return FastLocalOutcome::Done(plain_error(
                        StatusCode::INTERNAL_SERVER_ERROR,
                        "static file server not initialized",
                    ));
                };
                self.maybe_inject_alt_svc(site, conn_ctx, &mut resp);
                self.emit_borrowed_or_full_telemetry(
                    &site.id,
                    conn_ctx,
                    req.method(),
                    &norm_host_lookup,
                    orig_path.clone(),
                    &resp,
                    RequestOutcomeKind::Normal,
                    bytes_in,
                    start,
                );
                return FastLocalOutcome::Done(resp);
            }
            if let Some(ref mod_name) = m.route.spec.module {
                let Some(module) = self.modules.get(mod_name) else {
                    return FastLocalOutcome::Done(plain_error(
                        StatusCode::INTERNAL_SERVER_ERROR,
                        "route module not registered",
                    ));
                };
                let caps = module.capabilities();
                if !caps.accepts_body || req.body().is_end_stream() {
                    let mut resp = execute_module_request_sync(module.as_ref(), &req, conn_ctx);
                    self.maybe_inject_alt_svc(site, conn_ctx, &mut resp);
                    self.emit_borrowed_or_full_telemetry(
                        &site.id,
                        conn_ctx,
                        req.method(),
                        &norm_host_lookup,
                        orig_path.clone(),
                        &resp,
                        RequestOutcomeKind::Normal,
                        bytes_in,
                        start,
                    );
                    return FastLocalOutcome::Done(resp);
                }
                return FastLocalOutcome::AsyncModule {
                    module: Arc::clone(module),
                    site: Arc::clone(site),
                };
            }
            FastLocalOutcome::ContinueProxy
        });

        match fast_local {
            FastLocalOutcome::Done(resp) => return resp,
            FastLocalOutcome::AsyncModule { module, site } => {
                let req_method = req.method().clone();
                let host_owned = norm_host_lookup.into_owned();
                let mut resp = execute_module_request(module.as_ref(), req, conn_ctx).await;
                self.maybe_inject_alt_svc(&site, conn_ctx, &mut resp);
                self.emit_borrowed_or_full_telemetry(
                    &site.id,
                    conn_ctx,
                    &req_method,
                    &host_owned,
                    orig_path,
                    &resp,
                    RequestOutcomeKind::Normal,
                    bytes_in,
                    start,
                );
                return resp;
            }
            FastLocalOutcome::Misdirected => {
                let resp = plain_error(StatusCode::MISDIRECTED_REQUEST, "misdirected request");
                self.emit_simple_telemetry(
                    "_unknown",
                    conn_ctx,
                    req.method(),
                    norm_host_lookup.into_owned(),
                    orig_path,
                    &resp,
                    RequestOutcomeKind::UnknownSite,
                    bytes_in,
                    start,
                );
                return resp;
            }
            FastLocalOutcome::NoMatch => {
                let resp = plain_error(StatusCode::NOT_FOUND, "no matching route");
                self.emit_simple_telemetry(
                    "_unknown",
                    conn_ctx,
                    req.method(),
                    norm_host_lookup.into_owned(),
                    orig_path,
                    &resp,
                    RequestOutcomeKind::UnknownSite,
                    bytes_in,
                    start,
                );
                return resp;
            }
            FastLocalOutcome::ContinueProxy => {}
        }

        let site_table = self.sites_snapshot();
        let router_arc = self.router_snapshot();
        let norm_host_lookup = norm_host_lookup.into_owned();
        let matched_route = if router_arc.is_single_catchall_host_only() {
            None
        } else {
            router_arc.resolve_full(
                Some(conn_ctx.local_addr.port()),
                &norm_host_lookup,
                req.method(),
                req.uri(),
                req.headers(),
            )
        };

        let site_arc_fallback = if matched_route.is_some() {
            matched_route
                .as_ref()
                .map(|m| Arc::clone(&m.route.site_projection))
        } else if !router_arc.is_single_catchall_host_only() {
            // In multi-route Gateway API mode, unmatched paths return 404 instead of falling back
            // to host-only SiteTable.
            let resp = plain_error(StatusCode::NOT_FOUND, "no matching route");
            self.emit_simple_telemetry(
                "_unknown",
                conn_ctx,
                req.method(),
                norm_host_lookup,
                orig_path,
                &resp,
                RequestOutcomeKind::UnknownSite,
                bytes_in,
                start,
            );
            return resp;
        } else if !site_table.is_wildcard_only() && host_borrow.is_none() {
            sni_borrow.and_then(|sni| site_table.resolve(sni))
        } else {
            None
        };
        let site_opt = if site_arc_fallback.is_some() {
            None
        } else if site_table.is_wildcard_only() {
            site_table.resolve_pre_normalized("")
        } else if let Some(ref hb) = host_borrow {
            site_table.resolve_pre_normalized(hb.as_str())
        } else {
            site_table.resolve_pre_normalized("")
        };
        let Some(site) = site_arc_fallback.as_ref().or(site_opt) else {
            let host = norm_host_lookup;
            let resp = plain_error(StatusCode::NOT_FOUND, "unknown site");
            self.emit_simple_telemetry(
                "_unknown",
                conn_ctx,
                req.method(),
                host,
                orig_path,
                &resp,
                RequestOutcomeKind::UnknownSite,
                bytes_in,
                start,
            );
            return resp;
        };

        // 2b. Local static directory and in-process module route targets (H1/H2/H3 uniform path).
        if let Some(ref m) = matched_route {
            if m.route.spec.static_dir.is_some() {
                let Some(server) = self.static_server_for_route(&m.route.spec.id) else {
                    return plain_error(
                        StatusCode::INTERNAL_SERVER_ERROR,
                        "static file server not initialized",
                    );
                };
                let mut resp = server
                    .serve(req.method(), req.uri().path(), req.headers())
                    .map(full_body);
                self.maybe_inject_alt_svc(site, conn_ctx, &mut resp);
                self.emit_borrowed_or_full_telemetry(
                    &site.id,
                    conn_ctx,
                    req.method(),
                    &norm_host_lookup,
                    orig_path,
                    &resp,
                    RequestOutcomeKind::Normal,
                    bytes_in,
                    start,
                );
                return resp;
            }
            if let Some(ref mod_name) = m.route.spec.module {
                let Some(module) = self.modules.get(mod_name).cloned() else {
                    return plain_error(
                        StatusCode::INTERNAL_SERVER_ERROR,
                        "route module not registered",
                    );
                };
                let req_method = req.method().clone();
                let mut resp = execute_module_request(module.as_ref(), req, conn_ctx).await;
                self.maybe_inject_alt_svc(site, conn_ctx, &mut resp);
                self.emit_borrowed_or_full_telemetry(
                    &site.id,
                    conn_ctx,
                    &req_method,
                    &norm_host_lookup,
                    orig_path,
                    &resp,
                    RequestOutcomeKind::Normal,
                    bytes_in,
                    start,
                );
                return resp;
            }
        }

        // 3. Origin Shield loop detection (zero-overhead skip when Shield disabled)
        if !site.automatic_https.is_empty()
            && let Some(id) = site.automatic_https.get(&norm_host_lookup).or_else(|| {
                let (_, domain) = norm_host_lookup.split_once('.')?;
                site.automatic_https.get(&format!("*.{domain}"))
            })
        {
            if !conn_ctx.is_tls {
                let port = self
                    .tls_router
                    .as_ref()
                    .and_then(|router| router.snapshot_table().verified_port(id));
                return zilliax::listener::automatic_response(
                    &norm_host_lookup,
                    req.method(),
                    req.uri(),
                    port,
                )
                .map(full_body);
            }
            let identity = conn_ctx
                .tls_sni
                .clone()
                .unwrap_or_else(|| conn_ctx.local_addr.ip().to_string());
            if !identity
                .trim_end_matches('.')
                .eq_ignore_ascii_case(&norm_host_lookup)
            {
                return plain_error(StatusCode::MISDIRECTED_REQUEST, "misdirected request");
            }
        }

        let incoming_hop = if self.any_shield_enabled.load(Ordering::Relaxed)
            && req.headers().contains_key(&SHIELD_HOP_HEADER)
        {
            parse_shield_hop(&req)
        } else {
            0
        };
        if incoming_hop >= MAX_SHIELD_HOPS {
            let host = host_borrow
                .as_ref()
                .map(|h| h.as_str().to_owned())
                .or_else(|| sni_borrow.map(str::to_ascii_lowercase))
                .unwrap_or_default();
            let resp = plain_error(
                StatusCode::LOOP_DETECTED,
                "origin shield hop limit exceeded",
            );
            self.emit_simple_telemetry(
                site.id.as_str(),
                conn_ctx,
                req.method(),
                host,
                orig_path,
                &resp,
                RequestOutcomeKind::UpstreamError,
                bytes_in,
                start,
            );
            return resp;
        }

        // Fast zero-context pass-through check: when hooks are absent, governance is a no-op,
        // WAF is inactive for this site, cache is disabled, and the request is not a WebSocket
        // upgrade, skip `PipelineContext`, `host: String`, and `SiteId`/`UpstreamPoolId` clones.
        let features = self.global_features.load();
        let waf_pool_active = features
            .waf
            .allows_activation()
            .then(|| self.waf_subsystem.current())
            .flatten();
        let waf_active = waf_pool_active.is_some()
            && site.waf.mode != WafMode::Off
            && site.waf.profile_id.is_some();
        let cache_engine_active = (features.cache_l1.allows_activation()
            && site.cache_policy.enabled)
            .then(|| self.cache_subsystem.current())
            .flatten()
            .filter(|c| c.is_enabled());
        let cache_enabled = cache_engine_active.is_some();
        let shield_active =
            features.origin_shield.allows_activation() && site.origin_shield.is_some();
        let is_ws = is_websocket_upgrade(&req);

        let route_has_gw_extras = matched_route.as_ref().is_some_and(|m| {
            m.route.flags.contains(RouteFeatureFlags::HAS_FILTERS)
                || m.route
                    .flags
                    .contains(RouteFeatureFlags::HAS_WEIGHTED_SPLIT)
                || m.route.flags.contains(RouteFeatureFlags::HAS_RETRY_TIMEOUT)
                || m.route.flags.contains(RouteFeatureFlags::IS_GRPC)
                || m.route.spec.backends.is_empty()
                || m.route.spec.backends.iter().any(|b| {
                    b.weight == 0
                        || b.pool_id.as_str() == nozdormu_gateway_ir::INVALID_BACKEND_POOL_ID
                })
        });

        if self.hooks.is_none() && !waf_active && !cache_enabled && !is_ws && !route_has_gw_extras {
            let gov_noop = self
                .governance
                .with_site(&site.id, |gov_opt| gov_opt.is_none_or(|g| g.is_noop));
            if gov_noop && !shield_active {
                // Copy normalized host onto stack (<=256B) to release immutable borrow on `req`.
                let mut host_stack = [0u8; 256];
                let host_len;
                let host_overflow: Option<String>;
                let raw_host = host_borrow.as_ref().map_or("", headers_host_str);
                if raw_host.len() <= host_stack.len() {
                    host_stack[..raw_host.len()].copy_from_slice(raw_host.as_bytes());
                    host_len = raw_host.len();
                    host_overflow = None;
                } else {
                    host_len = 0;
                    host_overflow = Some(raw_host.to_owned());
                }
                let host_owned_slice = host_overflow
                    .as_deref()
                    .unwrap_or_else(|| std::str::from_utf8(&host_stack[..host_len]).unwrap_or(""));
                let _ = host_borrow;

                let accepted = if site.compression.gzip || site.compression.brotli {
                    canonicalize_request_accept_encoding(req.headers_mut())
                } else {
                    AcceptedEncodings::default()
                };
                let req_version = req.version();
                let req_method = req.method().clone();
                clean_hop_by_hop_headers(req.headers_mut(), false);
                apply_forwarding_headers_with_xff(
                    req.headers_mut(),
                    conn_ctx.client_addr.ip(),
                    precomputed_xff,
                    conn_ctx.is_tls,
                    (!host_owned_slice.is_empty()).then_some(host_owned_slice),
                    req_version,
                );
                let _trace_id = crate::trace::propagate_traceparent(req.headers_mut(), false);
                normalize_outbound_uri_in_place(&mut req);
                if req.version() == http::Version::HTTP_3 {
                    *req.version_mut() = http::Version::HTTP_11;
                }
                let mut resp = match self
                    .upstreams
                    .send_request_fast(
                        &site.upstream_pool,
                        host_owned_slice,
                        req,
                        SendOptions {
                            force_h1: false,
                            connect_timeout: None,
                        },
                    )
                    .await
                {
                    Ok(r) => {
                        let mut r = r;
                        clean_hop_by_hop_headers(r.headers_mut(), false);
                        self.maybe_inject_alt_svc(site, conn_ctx, &mut r);
                        if (site.compression.gzip || site.compression.brotli)
                            && (accepted.br || accepted.gzip)
                        {
                            maybe_compress_response(
                                &req_method,
                                &site.compression,
                                accepted,
                                &mut r,
                            )
                            .await;
                        }
                        r
                    }
                    Err(err) => {
                        let status = map_upstream_error(&err);
                        let resp = plain_error(status, &err.to_string());
                        self.emit_borrowed_or_full_telemetry(
                            &site.id,
                            conn_ctx,
                            &req_method,
                            host_owned_slice,
                            orig_path,
                            &resp,
                            RequestOutcomeKind::UpstreamError,
                            bytes_in,
                            start,
                        );
                        return resp;
                    }
                };
                self.emit_borrowed_or_full_telemetry(
                    &site.id,
                    conn_ctx,
                    &req_method,
                    host_owned_slice,
                    orig_path,
                    &resp,
                    RequestOutcomeKind::Normal,
                    bytes_in,
                    start,
                );
                let _ = &mut resp;
                return resp;
            }
        }

        let host = host_borrow
            .as_ref()
            .map(|h| h.as_str().to_owned())
            .or_else(|| sni_borrow.map(str::to_ascii_lowercase))
            .unwrap_or_default();

        let mut ctx = PipelineContext {
            site,
            conn: conn_ctx,
            host: host.clone(),
            client_ip: conn_ctx.client_addr.ip(),
            bypass_cache: false,
            override_cache_ttl_secs: None,
            extra_response_headers: Vec::new(),
            req_method: req.method().clone(),
            accepted_encodings: AcceptedEncodings::default(),
            waf_tx: None,
            waf_spool: &self.waf_spool,
            cache_revalidated: false,
            upstream_error: false,
            trace_id: crate::trace::propagate_traceparent(req.headers_mut(), false),
        };

        // 3b. Gateway API RouteFilters (Redirect / CORS preflight / UrlRewrite / HeaderModifier)
        //     and weighted backend selection.
        let mut active_route_filters: &[nozdormu_gateway_ir::RouteFilter] = &[];
        let mut active_backend_filters: &[nozdormu_gateway_ir::RouteFilter] = &[];
        let mut cors_req_origin: Option<String> = None;
        let mut selected_weighted_pool: Option<UpstreamPoolId> = None;
        let mut mirror_targets: Vec<(UpstreamPoolId, u32)> = Vec::new();
        let active_timeouts = matched_route
            .as_ref()
            .and_then(|m| m.route.spec.timeouts.clone());
        let active_retry = matched_route
            .as_ref()
            .and_then(|m| m.route.spec.retry.clone());

        if let Some(ref m) = matched_route {
            active_route_filters = &m.route.spec.filters;
            if !active_route_filters.is_empty() {
                match apply_request_filters(
                    &mut req,
                    active_route_filters,
                    m.matched_prefix_len,
                    conn_ctx.is_tls,
                ) {
                    FilterOutcome::Respond(mut resp) => {
                        self.maybe_inject_alt_svc(site, conn_ctx, &mut resp);
                        self.emit_ctx_telemetry(
                            &ctx,
                            orig_path,
                            &resp,
                            RequestOutcomeKind::RuleRedirect,
                            bytes_in,
                            start,
                        );
                        return resp;
                    }
                    FilterOutcome::Continue {
                        mirrors,
                        req_origin,
                    } => {
                        mirror_targets = mirrors;
                        cors_req_origin = req_origin;
                    }
                }
            }

            if m.route.spec.backends.is_empty() {
                let resp = plain_error(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    "no valid backend configured",
                );
                self.emit_ctx_telemetry(
                    &ctx,
                    orig_path,
                    &resp,
                    RequestOutcomeKind::UpstreamError,
                    bytes_in,
                    start,
                );
                return resp;
            }

            {
                let Some(chosen) = select_weighted_backend(&m.route.spec.backends) else {
                    let resp = plain_error(
                        StatusCode::INTERNAL_SERVER_ERROR,
                        "no backend with positive weight",
                    );
                    self.emit_ctx_telemetry(
                        &ctx,
                        orig_path,
                        &resp,
                        RequestOutcomeKind::UpstreamError,
                        bytes_in,
                        start,
                    );
                    return resp;
                };
                if chosen.pool_id.as_str() == nozdormu_gateway_ir::INVALID_BACKEND_POOL_ID {
                    let resp = plain_error(
                        StatusCode::INTERNAL_SERVER_ERROR,
                        "invalid backend reference",
                    );
                    self.emit_ctx_telemetry(
                        &ctx,
                        orig_path,
                        &resp,
                        RequestOutcomeKind::UpstreamError,
                        bytes_in,
                        start,
                    );
                    return resp;
                }
                selected_weighted_pool = Some(chosen.pool_id.clone());
                active_backend_filters = &chosen.filters;
                if !active_backend_filters.is_empty() {
                    match apply_request_filters(
                        &mut req,
                        active_backend_filters,
                        m.matched_prefix_len,
                        conn_ctx.is_tls,
                    ) {
                        FilterOutcome::Respond(mut resp) => {
                            self.maybe_inject_alt_svc(site, conn_ctx, &mut resp);
                            self.emit_ctx_telemetry(
                                &ctx,
                                orig_path,
                                &resp,
                                RequestOutcomeKind::RuleRedirect,
                                bytes_in,
                                start,
                            );
                            return resp;
                        }
                        FilterOutcome::Continue {
                            mirrors,
                            req_origin,
                        } => {
                            mirror_targets.extend(mirrors);
                            if cors_req_origin.is_none() {
                                cors_req_origin = req_origin;
                            }
                        }
                    }
                }
            }
        }

        // 4a. Stage 3 Governance: IPv4/IPv6 CIDR ACL, 64-shard GCRA, URL Auth, dredge Rules,
        // and Accept-Encoding canonicalization (evaluated synchronously under epoch-cached guard).
        let gov_outcome = self.governance.with_site(&site.id, |gov_opt| {
            let Some(gov) = gov_opt else {
                return GovOutcome::Allow;
            };
            if gov.is_noop {
                return GovOutcome::Allow;
            }
            if !gov.acl.is_allowed(ctx.client_ip) {
                return GovOutcome::AclDenied;
            }
            if let Some(limiter) = &gov.rate_limiter
                && let RateLimitDecision::Limited { retry_after } =
                    limiter.check(ctx.client_ip, req.headers())
            {
                return GovOutcome::RateLimited(retry_after.as_secs().max(1));
            }
            if let Some(url_auth) = &gov.url_auth
                && url_auth.verify_uri(req.uri()) != nozdormu_edge_rules::UrlAuthDecision::Valid
            {
                return GovOutcome::UrlAuthDenied;
            }
            if !gov.rule_engine.is_empty() {
                let outcome = gov.rule_engine.evaluate(&ctx.host, req.uri());
                ctx.extra_response_headers
                    .extend(outcome.set_response_headers);
                if outcome.bypass_cache {
                    ctx.bypass_cache = true;
                }
                if let Some(ttl) = outcome.override_cache_ttl_secs {
                    ctx.override_cache_ttl_secs = Some(ttl);
                }
                for (name, val) in outcome.set_request_headers {
                    req.headers_mut().insert(name, val);
                }
                if let Some(new_uri) = outcome.rewritten_uri {
                    *req.uri_mut() = new_uri;
                }
                if let Some((status, location)) = outcome.redirect {
                    return GovOutcome::Redirect(status, location);
                }
            }
            GovOutcome::Allow
        });
        match gov_outcome {
            GovOutcome::Allow => {}
            GovOutcome::AclDenied => {
                let mut resp = plain_error(StatusCode::FORBIDDEN, "access denied by IP ACL");
                self.maybe_inject_alt_svc(site, conn_ctx, &mut resp);
                if let Some(hooks) = &self.hooks {
                    hooks.on_finish(&ctx, resp.status()).await;
                }
                self.emit_ctx_telemetry(
                    &ctx,
                    orig_path,
                    &resp,
                    RequestOutcomeKind::AclDenied,
                    bytes_in,
                    start,
                );
                return resp;
            }
            GovOutcome::RateLimited(secs) => {
                let mut resp = plain_error(StatusCode::TOO_MANY_REQUESTS, "rate limit exceeded");
                if let Ok(val) = HeaderValue::from_str(&secs.to_string()) {
                    resp.headers_mut().insert(RETRY_AFTER, val);
                }
                self.maybe_inject_alt_svc(site, conn_ctx, &mut resp);
                if let Some(hooks) = &self.hooks {
                    hooks.on_finish(&ctx, resp.status()).await;
                }
                self.emit_ctx_telemetry(
                    &ctx,
                    orig_path,
                    &resp,
                    RequestOutcomeKind::RateLimited,
                    bytes_in,
                    start,
                );
                return resp;
            }
            GovOutcome::UrlAuthDenied => {
                let mut resp =
                    plain_error(StatusCode::FORBIDDEN, "invalid or expired URL signature");
                self.maybe_inject_alt_svc(site, conn_ctx, &mut resp);
                if let Some(hooks) = &self.hooks {
                    hooks.on_finish(&ctx, resp.status()).await;
                }
                self.emit_ctx_telemetry(
                    &ctx,
                    orig_path,
                    &resp,
                    RequestOutcomeKind::UrlAuthDenied,
                    bytes_in,
                    start,
                );
                return resp;
            }
            GovOutcome::Redirect(status, location) => {
                let mut resp = redirect_response(status, &location);
                apply_extra_response_headers(&mut resp, &ctx.extra_response_headers);
                self.maybe_inject_alt_svc(site, conn_ctx, &mut resp);
                if let Some(hooks) = &self.hooks {
                    hooks.on_finish(&ctx, resp.status()).await;
                }
                self.emit_ctx_telemetry(
                    &ctx,
                    orig_path,
                    &resp,
                    RequestOutcomeKind::RuleRedirect,
                    bytes_in,
                    start,
                );
                return resp;
            }
        }

        let should_canon_ae = cache_enabled || site.compression.gzip || site.compression.brotli;
        ctx.accepted_encodings = if !should_canon_ae {
            AcceptedEncodings::default()
        } else if waf_active {
            // Preserve raw `Accept-Encoding` header values until after WAF Phase 1 runs so
            // malicious payloads in `Accept-Encoding` cannot bypass rule inspection.
            parse_accept_encoding(req.headers())
        } else {
            canonicalize_request_accept_encoding(req.headers_mut())
        };

        // 4a-bis. Optional CDN L1 cache hit fast bypass (safe GET/HEAD before WAF transaction).
        if self.skip_waf_on_cache_hit.load(Ordering::Acquire)
            && !is_ws
            && (req.method() == Method::GET || req.method() == Method::HEAD)
            && let Some(cache) = &cache_engine_active
        {
            let saved_ae: Option<Vec<HeaderValue>> = (waf_active && should_canon_ae).then(|| {
                let vals = req
                    .headers()
                    .get_all(http::header::ACCEPT_ENCODING)
                    .iter()
                    .cloned()
                    .collect();
                let _ = canonicalize_request_accept_encoding(req.headers_mut());
                vals
            });
            if let Some(mut hit) = try_serve_l1_fresh_hit_sync(
                cache,
                site,
                conn_ctx.is_tls,
                &ctx.host,
                &req,
                ctx.bypass_cache,
            ) {
                apply_extra_response_headers(&mut hit, &ctx.extra_response_headers);
                if !active_backend_filters.is_empty() {
                    apply_response_filters(
                        &mut hit,
                        active_backend_filters,
                        cors_req_origin.as_deref(),
                    );
                }
                if !active_route_filters.is_empty() {
                    apply_response_filters(
                        &mut hit,
                        active_route_filters,
                        cors_req_origin.as_deref(),
                    );
                }
                self.maybe_inject_alt_svc(site, conn_ctx, &mut hit);
                if (site.compression.gzip || site.compression.brotli)
                    && (ctx.accepted_encodings.br || ctx.accepted_encodings.gzip)
                {
                    maybe_compress_response(
                        &ctx.req_method,
                        &site.compression,
                        ctx.accepted_encodings,
                        &mut hit,
                    )
                    .await;
                }
                if let Some(hooks) = &self.hooks {
                    hooks.after_upstream(&mut ctx, &mut hit).await;
                    hooks.on_finish(&ctx, hit.status()).await;
                }
                let kind = classify_ctx_outcome(&ctx);
                self.emit_ctx_telemetry(&ctx, orig_path, &hit, kind, bytes_in, start);
                return hit;
            }
            if let Some(orig_vals) = saved_ae {
                req.headers_mut().remove(http::header::ACCEPT_ENCODING);
                for v in orig_vals {
                    req.headers_mut().append(http::header::ACCEPT_ENCODING, v);
                }
            }
        }

        // 4b. Pluggable WAF Phase 1 (request line + headers + per-site exemption overlay)
        if let Some(pool) = &waf_pool_active
            && let Some(mut waf_tx) =
                pool.begin_session(&site.id, &site.waf, Arc::clone(&self.waf_audit_sink))
        {
            let waf_conn = WafConnInfo {
                client_addr: conn_ctx.client_addr,
                local_addr: conn_ctx.local_addr,
            };
            if let Some(intr) = waf_tx.eval_phase1(
                waf_conn,
                req.uri(),
                req.method(),
                req.version(),
                req.headers(),
            ) {
                ctx.waf_tx = Some(waf_tx);
                let mut resp = waf_interruption_response(&intr);
                finish_waf_phase5(&mut ctx);
                apply_extra_response_headers(&mut resp, &ctx.extra_response_headers);
                self.maybe_inject_alt_svc(site, conn_ctx, &mut resp);
                if let Some(hooks) = &self.hooks {
                    hooks.on_finish(&ctx, resp.status()).await;
                }
                self.emit_ctx_telemetry(
                    &ctx,
                    orig_path,
                    &resp,
                    RequestOutcomeKind::WafBlocked,
                    bytes_in,
                    start,
                );
                return resp;
            }
            ctx.waf_tx = Some(waf_tx);
        }

        // Canonicalize `Accept-Encoding` after WAF Phase 1 passes so downstream cache `Vary` keys
        // remain compact without stripping malicious inbound header values before inspection.
        if waf_active && should_canon_ae {
            ctx.accepted_encodings = canonicalize_request_accept_encoding(req.headers_mut());
        }

        // 4c. Pre-upstream extension hooks
        if let Some(hooks) = &self.hooks
            && let HookDecision::Respond(mut resp) = hooks.before_upstream(&mut ctx, &mut req).await
        {
            finish_waf_phase5(&mut ctx);
            apply_extra_response_headers(&mut resp, &ctx.extra_response_headers);
            self.maybe_inject_alt_svc(site, conn_ctx, &mut resp);
            hooks.on_finish(&ctx, resp.status()).await;
            let kind = classify_ctx_outcome(&ctx);
            self.emit_ctx_telemetry(&ctx, orig_path, &resp, kind, bytes_in, start);
            return resp;
        }

        // 5. Select target upstream pool (Origin Shield with loop prevention vs weighted/direct origin)
        let (target_pool, next_hop) = if let Some(wp) = selected_weighted_pool {
            if self.any_shield_enabled.load(Ordering::Relaxed)
                && site.origin_shield.is_some()
                && incoming_hop == 0
            {
                self.select_target_pool(site, conn_ctx, incoming_hop)
            } else {
                (wp, None)
            }
        } else {
            self.select_target_pool(site, conn_ctx, incoming_hop)
        };

        // 6. WebSocket Upgrade detection & client OnUpgrade capture
        if !is_ws && let Some(cache) = &cache_engine_active {
            let mut resp = if let Some(hit) = try_serve_l1_fresh_hit_sync(
                cache,
                site,
                conn_ctx.is_tls,
                &ctx.host,
                &req,
                ctx.bypass_cache,
            ) {
                hit
            } else {
                Box::pin(handle_cached_request(
                    self,
                    cache,
                    &self.swr_tracker,
                    &mut ctx,
                    req,
                    target_pool,
                    next_hop,
                ))
                .await
            };
            let waf_interrupted = ctx
                .waf_tx
                .as_deref()
                .is_some_and(crate::waf::WafSession::is_interrupted);
            apply_extra_response_headers(&mut resp, &ctx.extra_response_headers);
            if !waf_interrupted {
                if !active_backend_filters.is_empty() {
                    apply_response_filters(
                        &mut resp,
                        active_backend_filters,
                        cors_req_origin.as_deref(),
                    );
                }
                if !active_route_filters.is_empty() {
                    apply_response_filters(
                        &mut resp,
                        active_route_filters,
                        cors_req_origin.as_deref(),
                    );
                }
            }
            self.maybe_inject_alt_svc(site, conn_ctx, &mut resp);
            if !waf_interrupted
                && (site.compression.gzip || site.compression.brotli)
                && (ctx.accepted_encodings.br || ctx.accepted_encodings.gzip)
            {
                maybe_compress_response(
                    &ctx.req_method,
                    &site.compression,
                    ctx.accepted_encodings,
                    &mut resp,
                )
                .await;
            }
            finish_waf_phase5(&mut ctx);
            if let Some(hooks) = &self.hooks {
                hooks.after_upstream(&mut ctx, &mut resp).await;
                hooks.on_finish(&ctx, resp.status()).await;
            }
            let kind = classify_ctx_outcome(&ctx);
            self.emit_ctx_telemetry(&ctx, orig_path, &resp, kind, bytes_in, start);
            return resp;
        }
        let client_upgrade = is_ws.then(|| hyper::upgrade::on(&mut req));

        // 7. Header cleanup, forwarding headers, and shield hop header
        let req_version = req.version();
        clean_hop_by_hop_headers(req.headers_mut(), is_ws);
        apply_forwarding_headers_with_xff(
            req.headers_mut(),
            conn_ctx.client_addr.ip(),
            precomputed_xff,
            conn_ctx.is_tls,
            (!ctx.host.is_empty()).then_some(ctx.host.as_str()),
            req_version,
        );
        if let Some(hop) = next_hop
            && let Ok(val) = HeaderValue::from_str(&hop.to_string())
        {
            req.headers_mut().insert(SHIELD_HOP_HEADER, val);
        }

        normalize_outbound_uri_in_place(&mut req);
        if req.version() == http::Version::HTTP_3 {
            *req.version_mut() = http::Version::HTTP_11;
        }

        if !is_ws && ctx.waf_tx.is_some() {
            let blocked_opt = if should_read_waf_request_body(&ctx, &req) {
                Box::pin(run_waf_phase2(&mut ctx, &mut req)).await
            } else {
                run_waf_phase2_no_body(&mut ctx)
            };
            if let Some(mut resp) = blocked_opt {
                finish_waf_phase5(&mut ctx);
                apply_extra_response_headers(&mut resp, &ctx.extra_response_headers);
                self.maybe_inject_alt_svc(site, conn_ctx, &mut resp);
                if let Some(hooks) = &self.hooks {
                    hooks.on_finish(&ctx, resp.status()).await;
                }
                self.emit_ctx_telemetry(
                    &ctx,
                    orig_path,
                    &resp,
                    RequestOutcomeKind::WafBlocked,
                    bytes_in,
                    start,
                );
                return resp;
            }
        }

        if let Some(hooks) = &self.hooks
            && let Some(mut resp) = hooks.on_upstream_send(&mut ctx, &mut req).await
        {
            finish_waf_phase5(&mut ctx);
            apply_extra_response_headers(&mut resp, &ctx.extra_response_headers);
            self.maybe_inject_alt_svc(site, conn_ctx, &mut resp);
            hooks.on_finish(&ctx, resp.status()).await;
            let kind = classify_ctx_outcome(&ctx);
            self.emit_ctx_telemetry(&ctx, orig_path, &resp, kind, bytes_in, start);
            return resp;
        }

        // 8. Dispatch to UpstreamPoolManager (with optional RequestMirror, Timeout & Retry)
        let send_opts = SendOptions {
            force_h1: is_ws,
            connect_timeout: active_timeouts
                .as_ref()
                .and_then(|t| t.backend_request_ms)
                .map(std::time::Duration::from_millis),
        };

        let overall_timeout = active_timeouts
            .as_ref()
            .and_then(|t| t.request_ms)
            .map(std::time::Duration::from_millis);
        let per_try_timeout = active_timeouts
            .as_ref()
            .and_then(|t| t.backend_request_ms)
            .map(std::time::Duration::from_millis);
        let max_attempts = active_retry
            .as_ref()
            .filter(|r| !is_ws && (r.retry_non_idempotent || is_method_idempotent(req.method())))
            .map_or(1, |r| r.max_attempts.clamp(1, 128));

        let send_res = if max_attempts > 1 || !mirror_targets.is_empty() {
            let (parts, body) = req.into_parts();
            let can_buffer = body.size_hint().upper().is_none_or(|u| u <= 64 * 1024);
            if can_buffer {
                use http_body_util::BodyExt as _;
                let body_bytes = match body.collect().await {
                    Ok(c) => c.to_bytes(),
                    Err(_) => bytes::Bytes::new(),
                };
                if !mirror_targets.is_empty() {
                    for (mirror_pool, _) in mirror_targets {
                        spawn_request_mirror(
                            Arc::clone(&self.upstreams),
                            mirror_pool,
                            parts.method.clone(),
                            parts.uri.clone(),
                            parts.headers.clone(),
                            ctx.host.clone(),
                            body_bytes.clone(),
                        );
                    }
                }
                let retry_statuses = active_retry
                    .as_ref()
                    .map_or(&[][..], |r| r.retry_on_statuses.as_slice());
                let retry_conn = active_retry
                    .as_ref()
                    .is_some_and(|r| r.retry_on_connect_error);
                let backoff_ms = active_retry.as_ref().map_or(0, |r| r.backoff_base_ms);
                let attempt_loop = async {
                    let mut last_res: Result<Response<BoxBody>, UpstreamError> =
                        Err(UpstreamError::Timeout);
                    for attempt in 0..max_attempts {
                        let attempt_req =
                            Request::from_parts(parts.clone(), full_body(body_bytes.clone()));
                        let fut = self.upstreams.send_request_fast(
                            &target_pool,
                            &ctx.host,
                            attempt_req,
                            send_opts,
                        );
                        let res = if let Some(dur) = per_try_timeout {
                            tokio::time::timeout(dur, fut)
                                .await
                                .unwrap_or(Err(UpstreamError::Timeout))
                        } else {
                            fut.await
                        };
                        let should_retry = attempt + 1 < max_attempts
                            && match &res {
                                Ok(r) => retry_statuses.contains(&r.status().as_u16()),
                                Err(UpstreamError::Timeout) => {
                                    retry_statuses.contains(&504) || retry_conn
                                }
                                Err(_) => retry_conn,
                            };
                        last_res = res;
                        if !should_retry {
                            break;
                        }
                        if backoff_ms > 0 {
                            let delay =
                                backoff_ms.saturating_mul(u64::from(attempt + 1)).min(2_000);
                            tokio::time::sleep(std::time::Duration::from_millis(delay)).await;
                        }
                    }
                    last_res
                };
                if let Some(dur) = overall_timeout {
                    tokio::time::timeout(dur, attempt_loop)
                        .await
                        .unwrap_or(Err(UpstreamError::Timeout))
                } else {
                    attempt_loop.await
                }
            } else {
                if !mirror_targets.is_empty() {
                    for (mirror_pool, _) in mirror_targets {
                        spawn_request_mirror(
                            Arc::clone(&self.upstreams),
                            mirror_pool,
                            parts.method.clone(),
                            parts.uri.clone(),
                            parts.headers.clone(),
                            ctx.host.clone(),
                            bytes::Bytes::new(),
                        );
                    }
                }
                let rebuilt = Request::from_parts(parts, body);
                let fut =
                    self.upstreams
                        .send_request_fast(&target_pool, &ctx.host, rebuilt, send_opts);
                let single_timeout = match (overall_timeout, per_try_timeout) {
                    (Some(a), Some(b)) => Some(a.min(b)),
                    (a, b) => a.or(b),
                };
                if let Some(dur) = single_timeout {
                    tokio::time::timeout(dur, fut)
                        .await
                        .unwrap_or(Err(UpstreamError::Timeout))
                } else {
                    fut.await
                }
            }
        } else {
            let fut = self
                .upstreams
                .send_request_fast(&target_pool, &ctx.host, req, send_opts);
            let single_timeout = match (overall_timeout, per_try_timeout) {
                (Some(a), Some(b)) => Some(a.min(b)),
                (a, b) => a.or(b),
            };
            if let Some(dur) = single_timeout {
                tokio::time::timeout(dur, fut)
                    .await
                    .unwrap_or(Err(UpstreamError::Timeout))
            } else {
                fut.await
            }
        };

        let mut resp = match send_res {
            Ok(res) => res,
            Err(err) => {
                let status = map_upstream_error(&err);
                let resp = plain_error(status, &err.to_string());
                finish_waf_phase5(&mut ctx);
                if let Some(hooks) = &self.hooks {
                    hooks.on_finish(&ctx, status).await;
                }
                self.emit_ctx_telemetry(
                    &ctx,
                    orig_path,
                    &resp,
                    RequestOutcomeKind::UpstreamError,
                    bytes_in,
                    start,
                );
                return resp;
            }
        };

        // 9. Handle WebSocket 101 Switching Protocols bidirectional tunnel
        if is_ws && resp.status() == StatusCode::SWITCHING_PROTOCOLS {
            if let Some(client_on_upgrade) = client_upgrade {
                spawn_websocket_tunnel(client_on_upgrade, hyper::upgrade::on(&mut resp));
            }
            finish_waf_phase5(&mut ctx);
            if let Some(hooks) = &self.hooks {
                hooks.on_finish(&ctx, resp.status()).await;
            }
            let kind = classify_ctx_outcome(&ctx);
            self.emit_ctx_telemetry(&ctx, orig_path, &resp, kind, bytes_in, start);
            return resp;
        }

        // 10. Clean hop-by-hop response headers, run WAF Phase 3/4, compress, apply hooks & Alt-Svc
        clean_hop_by_hop_headers(resp.headers_mut(), false);
        if ctx.waf_tx.is_some() {
            let blocked_opt = match try_run_waf_phase3_and_4_sync(&mut ctx, &resp) {
                Phase34SyncOutcome::AllowDone => None,
                Phase34SyncOutcome::Blocked(b) => Some(b),
                Phase34SyncOutcome::NeedAsyncBody => {
                    Box::pin(run_waf_phase4(&mut ctx, &mut resp)).await
                }
            };
            if let Some(mut blocked) = blocked_opt {
                finish_waf_phase5(&mut ctx);
                apply_extra_response_headers(&mut blocked, &ctx.extra_response_headers);
                self.maybe_inject_alt_svc(site, conn_ctx, &mut blocked);
                if let Some(hooks) = &self.hooks {
                    hooks.on_finish(&ctx, blocked.status()).await;
                }
                self.emit_ctx_telemetry(
                    &ctx,
                    orig_path,
                    &blocked,
                    RequestOutcomeKind::WafBlocked,
                    bytes_in,
                    start,
                );
                return blocked;
            }
        }
        apply_extra_response_headers(&mut resp, &ctx.extra_response_headers);
        if !active_backend_filters.is_empty() {
            apply_response_filters(
                &mut resp,
                active_backend_filters,
                cors_req_origin.as_deref(),
            );
        }
        if !active_route_filters.is_empty() {
            apply_response_filters(&mut resp, active_route_filters, cors_req_origin.as_deref());
        }
        self.maybe_inject_alt_svc(site, conn_ctx, &mut resp);
        if (site.compression.gzip || site.compression.brotli)
            && (ctx.accepted_encodings.br || ctx.accepted_encodings.gzip)
        {
            maybe_compress_response(
                &ctx.req_method,
                &site.compression,
                ctx.accepted_encodings,
                &mut resp,
            )
            .await;
        }
        finish_waf_phase5(&mut ctx);
        if let Some(hooks) = &self.hooks {
            hooks.after_upstream(&mut ctx, &mut resp).await;
            hooks.on_finish(&ctx, resp.status()).await;
        }
        let kind = classify_ctx_outcome(&ctx);
        self.emit_ctx_telemetry(&ctx, orig_path, &resp, kind, bytes_in, start);
        resp
    }

    async fn try_serve_http01<B>(&self, req: &Request<B>) -> Option<Response<BoxBody>> {
        let path = req.uri().path();
        let token = path.strip_prefix(WELL_KNOWN_PREFIX)?;
        if token.is_empty() || token.contains('/') {
            return None;
        }

        let host = extract_request_host(req)?;
        let key_auth = if let Some(ka) = self.challenges.http(&host, token) {
            Some(ka)
        } else if let Some(fallback) = &self.ctrl_http01_fallback {
            fallback.fetch_key_authorization(&host, token).await
        } else {
            None
        }?;

        let body = if req.method() == Method::HEAD {
            empty_body()
        } else {
            full_body(key_auth)
        };
        Response::builder()
            .status(StatusCode::OK)
            .header(CONTENT_TYPE, "text/plain; charset=utf-8")
            .body(body)
            .ok()
    }

    fn select_target_pool(
        &self,
        site: &EdgeSiteConfig,
        conn_ctx: &ConnContext,
        incoming_hop: u32,
    ) -> (UpstreamPoolId, Option<u32>) {
        if !self.any_shield_enabled.load(Ordering::Relaxed) {
            return (site.upstream_pool.clone(), None);
        }
        let Some(shield_id) = &site.origin_shield else {
            return (site.upstream_pool.clone(), None);
        };

        // Loop prevention: if request already traversed a shield hop, bypass shield to origin.
        if incoming_hop >= 1 {
            return (site.upstream_pool.clone(), None);
        }

        // Self-endpoint bypass: if the shield pool points to this node itself, go straight to origin.
        if let Some(pool) = self.upstreams.get(shield_id) {
            let self_eps = self.self_endpoints.load();
            let local_str = conn_ctx.local_addr.to_string();
            let points_to_self = pool.endpoint_addrs().iter().any(|addr| {
                addr == &local_str
                    || self_eps.contains(addr)
                    || addr
                        .rsplit_once(':')
                        .is_some_and(|(ip, _)| self_eps.contains(ip.trim_matches(['[', ']'])))
            });
            if points_to_self {
                return (site.upstream_pool.clone(), None);
            }
        }

        (shield_id.clone(), Some(incoming_hop.saturating_add(1)))
    }

    fn maybe_inject_alt_svc(
        &self,
        site: &EdgeSiteConfig,
        conn_ctx: &ConnContext,
        resp: &mut Response<BoxBody>,
    ) {
        if site.h3_alt_svc
            && conn_ctx.is_tls
            && matches!(
                conn_ctx.protocol,
                IngressProtocol::Http1 | IngressProtocol::Http2
            )
            && !resp.headers().contains_key(ALT_SVC)
            && let Some(val) = self.cached_alt_svc_value()
        {
            resp.headers_mut().insert(ALT_SVC, val);
        }
    }

    /// Zero-`BoxBody`, zero-`Arc`-clone synchronous fast path for local `Static` and bodyless
    /// `Module` routes on direct HTTP/2 and HTTP/3 engines.
    #[doc(hidden)]
    #[allow(clippy::too_many_lines)]
    pub fn try_handle_local_fast(
        &self,
        method: &Method,
        uri: &http::Uri,
        headers: &http::HeaderMap,
        body_is_empty: bool,
        conn_ctx: &ConnContext,
        scratch_mod_resp: &mut ModuleResponse,
    ) -> LocalFastOutcome {
        if self.hooks.is_some() {
            return LocalFastOutcome::NeedsFullPipeline;
        }
        if !conn_ctx.is_tls && uri.path().starts_with(WELL_KNOWN_PREFIX) {
            return LocalFastOutcome::NeedsFullPipeline;
        }
        if !self.is_data_plane_ready() {
            return LocalFastOutcome::DataPlaneNotReady;
        }
        if self.is_direct_h2_fast_eligible() && self.telemetry.is_none() {
            let raw_host = uri
                .authority()
                .map_or_else(
                    || {
                        headers
                            .get(http::header::HOST)
                            .and_then(|v| v.to_str().ok())
                            .unwrap_or("")
                    },
                    http::uri::Authority::as_str,
                )
                .as_bytes();
            let sni_bytes = conn_ctx.tls_sni.as_deref().unwrap_or("").as_bytes();
            let path_bytes = uri.path().as_bytes();
            let pipe_addr = std::ptr::from_ref(self).addr();
            let epoch = self.router_epoch();
            let port = conn_ctx.local_addr.port();

            if let Some(hit) = TL_LOCAL_FAST_CACHE.with(|cell| {
                let cache = cell.borrow();
                for entry in cache.entries.iter().flatten() {
                    if entry.pipeline_addr == pipe_addr
                        && entry.router_epoch == epoch
                        && entry.local_port == port
                        && entry.sni.as_slice() == sni_bytes
                        && entry.host.as_slice() == raw_host
                        && entry.path.matches(path_bytes)
                    {
                        return Some(exec_cached_local_fast(
                            &entry.target,
                            method,
                            uri,
                            headers,
                            body_is_empty,
                            conn_ctx,
                            scratch_mod_resp,
                        ));
                    }
                }
                None
            }) {
                return hit;
            }
        }
        if self
            .tls_router
            .as_ref()
            .and_then(|router| router.automatic_https())
            .is_some()
        {
            return LocalFastOutcome::NeedsFullPipeline;
        }
        let host_borrow = extract_request_host_parts(uri, headers);
        let sni_borrow = if host_borrow.is_none() {
            conn_ctx.tls_sni.as_deref()
        } else {
            None
        };
        let norm_host_lookup: std::borrow::Cow<'_, str> = match host_borrow.as_ref() {
            Some(h) => std::borrow::Cow::Borrowed(h.as_str()),
            None => match sni_borrow {
                Some(sni) if sni.bytes().any(|b| b.is_ascii_uppercase()) => {
                    std::borrow::Cow::Owned(sni.to_ascii_lowercase())
                }
                Some(sni) => std::borrow::Cow::Borrowed(sni),
                None => std::borrow::Cow::Borrowed(""),
            },
        };
        let has_telemetry = self.telemetry.is_some();
        let needs_path = self
            .telemetry
            .as_ref()
            .is_some_and(|t| t.needs_request_path());
        let start = if has_telemetry && (needs_path || should_sample_latency()) {
            Some(Instant::now())
        } else {
            None
        };

        self.with_router_snapshot(|router| {
            if conn_ctx.is_tls
                && conn_ctx.tls_sni.is_some()
                && router.is_misdirected_https(
                    Some(conn_ctx.local_addr.port()),
                    conn_ctx.tls_sni.as_deref(),
                    &norm_host_lookup,
                )
            {
                return LocalFastOutcome::Misdirected;
            }
            if router.is_single_catchall_host_only() {
                return LocalFastOutcome::NeedsFullPipeline;
            }
            let Some(m) = router.resolve_full_ref(
                Some(conn_ctx.local_addr.port()),
                &norm_host_lookup,
                method,
                uri,
                headers,
            ) else {
                return LocalFastOutcome::NotFound;
            };
            let site = &m.route.site_projection;
            let alt_svc = if site.h3_alt_svc
                && conn_ctx.is_tls
                && matches!(
                    conn_ctx.protocol,
                    IngressProtocol::Http1 | IngressProtocol::Http2
                ) {
                self.cached_alt_svc_value()
            } else {
                None
            };

            if m.route.spec.static_dir.is_some() {
                let accept_enc = headers
                    .get(http::header::ACCEPT_ENCODING)
                    .and_then(|v| v.to_str().ok());
                let range_hdr = headers
                    .get(http::header::RANGE)
                    .and_then(|v| v.to_str().ok());
                let Some(static_srv) = self.static_server_for_route(&m.route.spec.id) else {
                    return LocalFastOutcome::NeedsFullPipeline;
                };
                if self.is_direct_h2_fast_eligible() && self.telemetry.is_none() {
                    let sni_bytes = conn_ctx.tls_sni.as_deref().unwrap_or("").as_bytes();
                    let raw_host = uri
                        .authority()
                        .map_or_else(
                            || {
                                headers
                                    .get(http::header::HOST)
                                    .and_then(|v| v.to_str().ok())
                                    .unwrap_or("")
                            },
                            http::uri::Authority::as_str,
                        )
                        .as_bytes();
                    let path_bytes = uri.path().as_bytes();
                    if sni_bytes.len() <= 32 && raw_host.len() <= 32 {
                        let cp = if m.is_leaf_prefix {
                            let pfx = &path_bytes[..m.matched_prefix_len.min(path_bytes.len())];
                            (pfx.len() <= 64).then(|| {
                                CachedFastPath::Prefix(smallvec::SmallVec::from_slice(pfx))
                            })
                        } else {
                            (path_bytes.len() <= 64).then(|| {
                                CachedFastPath::Exact(smallvec::SmallVec::from_slice(path_bytes))
                            })
                        };
                        if let Some(path) = cp {
                            insert_local_fast_cache(
                                std::ptr::from_ref(self).addr(),
                                self.router_epoch(),
                                conn_ctx.local_addr.port(),
                                smallvec::SmallVec::from_slice(sni_bytes),
                                smallvec::SmallVec::from_slice(raw_host),
                                path,
                                CachedFastTarget::Static(Arc::clone(&static_srv)),
                            );
                        }
                    }
                }
                let sresp = static_srv.serve_raw(
                    method.as_str().as_bytes(),
                    uri.path(),
                    accept_enc,
                    range_hdr,
                );
                if let Some(ref telemetry) = self.telemetry {
                    let duration_us =
                        start.map(|s| u64::try_from(s.elapsed().as_micros()).unwrap_or(u64::MAX));
                    if needs_path {
                        let orig_path = uri
                            .path_and_query()
                            .map_or("/", http::uri::PathAndQuery::as_str)
                            .to_owned();
                        telemetry.record_request(RequestTelemetryEvent {
                            site_id: site.id.clone(),
                            client_ip: conn_ctx.client_addr.ip(),
                            method: method.clone(),
                            host: norm_host_lookup.into_owned(),
                            path: orig_path,
                            protocol: conn_ctx.protocol,
                            status: sresp.status,
                            cache_status: None,
                            cache_revalidated: false,
                            outcome: RequestOutcomeKind::Normal,
                            bytes_in: 0,
                            bytes_out: sresp.content_length as u64,
                            duration_us: duration_us.unwrap_or(0),
                            trace_id: None,
                        });
                    } else {
                        telemetry.record_request_borrowed_sampled(
                            &site.id,
                            conn_ctx.client_addr.ip(),
                            method,
                            conn_ctx.protocol,
                            sresp.status,
                            None,
                            false,
                            RequestOutcomeKind::Normal,
                            0,
                            sresp.content_length as u64,
                            duration_us,
                        );
                    }
                }
                let content_range = sresp
                    .content_range
                    .as_deref()
                    .and_then(|r| HeaderValue::from_str(r).ok());
                let accept_ranges =
                    matches!(sresp.status, StatusCode::OK | StatusCode::PARTIAL_CONTENT);
                return LocalFastOutcome::Handled(LocalFastResponse {
                    status: sresp.status,
                    content_type: Some(HeaderValue::from_static(sresp.content_type)),
                    content_encoding: sresp.content_encoding,
                    vary_accept_encoding: sresp.vary_accept_encoding,
                    accept_ranges,
                    content_range,
                    allow: sresp.allow,
                    extra_headers: smallvec::SmallVec::new(),
                    alt_svc,
                    omit_content_length: false,
                    content_length: sresp.content_length,
                    body: sresp.body,
                });
            }

            if let Some(ref mod_name) = m.route.spec.module {
                let Some(module) = self.modules.get(mod_name) else {
                    return LocalFastOutcome::NeedsFullPipeline;
                };
                let caps = module.capabilities();
                if self.is_direct_h2_fast_eligible() && self.telemetry.is_none() {
                    let sni_bytes = conn_ctx.tls_sni.as_deref().unwrap_or("").as_bytes();
                    let raw_host = uri
                        .authority()
                        .map_or_else(
                            || {
                                headers
                                    .get(http::header::HOST)
                                    .and_then(|v| v.to_str().ok())
                                    .unwrap_or("")
                            },
                            http::uri::Authority::as_str,
                        )
                        .as_bytes();
                    let path_bytes = uri.path().as_bytes();
                    if sni_bytes.len() <= 32 && raw_host.len() <= 32 {
                        let cp = if m.is_leaf_prefix {
                            let pfx = &path_bytes[..m.matched_prefix_len.min(path_bytes.len())];
                            (pfx.len() <= 64).then(|| {
                                CachedFastPath::Prefix(smallvec::SmallVec::from_slice(pfx))
                            })
                        } else {
                            (path_bytes.len() <= 64).then(|| {
                                CachedFastPath::Exact(smallvec::SmallVec::from_slice(path_bytes))
                            })
                        };
                        if let Some(path) = cp {
                            insert_local_fast_cache(
                                std::ptr::from_ref(self).addr(),
                                self.router_epoch(),
                                conn_ctx.local_addr.port(),
                                smallvec::SmallVec::from_slice(sni_bytes),
                                smallvec::SmallVec::from_slice(raw_host),
                                path,
                                CachedFastTarget::Module {
                                    module: Arc::clone(module),
                                    caps,
                                },
                            );
                        }
                    }
                }
                if caps.accepts_body && !body_is_empty {
                    return LocalFastOutcome::NeedsFullPipeline;
                }
                if let Some(cl_val) = headers.get(CONTENT_LENGTH) {
                    let Ok(cl_str) = cl_val.to_str() else {
                        return LocalFastOutcome::NeedsFullPipeline;
                    };
                    let Ok(cl) = cl_str.trim().parse::<u64>() else {
                        return LocalFastOutcome::NeedsFullPipeline;
                    };
                    if cl > caps.max_body_bytes as u64 {
                        return LocalFastOutcome::NeedsFullPipeline;
                    }
                }
                let is_head = *method == Method::HEAD;
                let header_pairs: smallvec::SmallVec<[(&[u8], &[u8]); 16]> = if caps.needs_headers {
                    headers
                        .iter()
                        .map(|(k, v)| (k.as_str().as_bytes(), v.as_bytes()))
                        .collect()
                } else {
                    smallvec::SmallVec::new()
                };
                let mreq = ModuleRequest {
                    method: method.as_str().as_bytes(),
                    path: uri.path().as_bytes(),
                    query: uri.query().map_or(b"", str::as_bytes),
                    headers: &header_pairs,
                    body: b"",
                    protocol: conn_ctx.protocol,
                    is_tls: conn_ctx.is_tls,
                };
                scratch_mod_resp.clear();
                if scratch_mod_resp.body.capacity() < 4096 {
                    scratch_mod_resp.body.reserve(64 * 1024);
                }
                module.handle(&mreq, scratch_mod_resp);
                let len = scratch_mod_resp.body_len();
                let payload = if is_head {
                    scratch_mod_resp.clear_active_body();
                    bytes::Bytes::new()
                } else if !scratch_mod_resp.vec_body_is_empty() {
                    let b = bytes::Bytes::copy_from_slice(scratch_mod_resp.body_bytes());
                    scratch_mod_resp.clear_active_body();
                    b
                } else {
                    scratch_mod_resp.body.split().freeze()
                };
                let status = scratch_mod_resp.status;
                let content_type = scratch_mod_resp.content_type.take();
                let mut extra_headers = std::mem::take(&mut scratch_mod_resp.headers);
                let has_alt_svc = extra_headers.iter().any(|(k, _)| *k == ALT_SVC);
                let final_alt_svc = if has_alt_svc { None } else { alt_svc };
                scratch_mod_resp.status = StatusCode::OK;
                if let Some(ref telemetry) = self.telemetry {
                    let duration_us =
                        start.map(|s| u64::try_from(s.elapsed().as_micros()).unwrap_or(u64::MAX));
                    if needs_path {
                        let orig_path = uri
                            .path_and_query()
                            .map_or("/", http::uri::PathAndQuery::as_str)
                            .to_owned();
                        telemetry.record_request(RequestTelemetryEvent {
                            site_id: site.id.clone(),
                            client_ip: conn_ctx.client_addr.ip(),
                            method: method.clone(),
                            host: norm_host_lookup.into_owned(),
                            path: orig_path,
                            protocol: conn_ctx.protocol,
                            status,
                            cache_status: None,
                            cache_revalidated: false,
                            outcome: RequestOutcomeKind::Normal,
                            bytes_in: 0,
                            bytes_out: len as u64,
                            duration_us: duration_us.unwrap_or(0),
                            trace_id: None,
                        });
                    } else {
                        telemetry.record_request_borrowed_sampled(
                            &site.id,
                            conn_ctx.client_addr.ip(),
                            method,
                            conn_ctx.protocol,
                            status,
                            None,
                            false,
                            RequestOutcomeKind::Normal,
                            0,
                            len as u64,
                            duration_us,
                        );
                    }
                }
                let _ = &mut extra_headers;
                return LocalFastOutcome::Handled(LocalFastResponse {
                    status,
                    content_type,
                    content_encoding: None,
                    vary_accept_encoding: false,
                    accept_ranges: false,
                    content_range: None,
                    allow: None,
                    extra_headers,
                    alt_svc: final_alt_svc,
                    omit_content_length: !is_head
                        && matches!(
                            conn_ctx.protocol,
                            IngressProtocol::Http2 | IngressProtocol::Http3
                        ),
                    content_length: len,
                    body: payload,
                });
            }

            LocalFastOutcome::NeedsFullPipeline
        })
    }

    #[allow(clippy::too_many_arguments)]
    fn emit_simple_telemetry(
        &self,
        site_id: &str,
        conn_ctx: &ConnContext,
        method: &Method,
        host: String,
        path: String,
        resp: &Response<BoxBody>,
        outcome: RequestOutcomeKind,
        bytes_in: u64,
        start: Option<Instant>,
    ) {
        let Some(telemetry) = &self.telemetry else {
            return;
        };
        let duration_us = start.map_or(0, |s| {
            u64::try_from(s.elapsed().as_micros()).unwrap_or(u64::MAX)
        });
        telemetry.record_request(RequestTelemetryEvent {
            site_id: SiteId::new(site_id),
            client_ip: conn_ctx.client_addr.ip(),
            method: method.clone(),
            host,
            path,
            protocol: conn_ctx.protocol,
            status: resp.status(),
            cache_status: parse_cache_status(resp),
            cache_revalidated: false,
            outcome,
            bytes_in,
            bytes_out: estimate_response_bytes(resp),
            duration_us,
            trace_id: None,
        });
    }

    #[allow(clippy::too_many_arguments)]
    fn emit_borrowed_or_full_telemetry(
        &self,
        site_id: &SiteId,
        conn_ctx: &ConnContext,
        method: &Method,
        host_slice: &str,
        path: String,
        resp: &Response<BoxBody>,
        outcome: RequestOutcomeKind,
        bytes_in: u64,
        start: Option<Instant>,
    ) {
        let Some(telemetry) = &self.telemetry else {
            return;
        };
        let duration_us = start.map(|s| u64::try_from(s.elapsed().as_micros()).unwrap_or(u64::MAX));
        let cache_status = if self.any_cache_enabled.load(Ordering::Relaxed) {
            parse_cache_status(resp)
        } else {
            None
        };
        if telemetry.needs_request_path() {
            telemetry.record_request(RequestTelemetryEvent {
                site_id: site_id.clone(),
                client_ip: conn_ctx.client_addr.ip(),
                method: method.clone(),
                host: host_slice.to_owned(),
                path,
                protocol: conn_ctx.protocol,
                status: resp.status(),
                cache_status,
                cache_revalidated: false,
                outcome,
                bytes_in,
                bytes_out: estimate_response_bytes(resp),
                duration_us: duration_us.unwrap_or(0),
                trace_id: None,
            });
            return;
        }
        telemetry.record_request_borrowed_sampled(
            site_id,
            conn_ctx.client_addr.ip(),
            method,
            conn_ctx.protocol,
            resp.status(),
            cache_status,
            false,
            outcome,
            bytes_in,
            estimate_response_bytes(resp),
            duration_us,
        );
    }

    fn emit_ctx_telemetry(
        &self,
        ctx: &PipelineContext<'_>,
        path: String,
        resp: &Response<BoxBody>,
        outcome: RequestOutcomeKind,
        bytes_in: u64,
        start: Option<Instant>,
    ) {
        let Some(telemetry) = &self.telemetry else {
            return;
        };
        let duration_us = start.map(|s| u64::try_from(s.elapsed().as_micros()).unwrap_or(u64::MAX));
        let cache_status = if self.any_cache_enabled.load(Ordering::Relaxed) {
            parse_cache_status(resp)
        } else {
            None
        };
        if telemetry.needs_request_path() {
            telemetry.record_request(RequestTelemetryEvent {
                site_id: ctx.site.id.clone(),
                client_ip: ctx.client_ip,
                method: ctx.req_method.clone(),
                host: ctx.host.clone(),
                path,
                protocol: ctx.conn.protocol,
                status: resp.status(),
                cache_status,
                cache_revalidated: ctx.cache_revalidated,
                outcome,
                bytes_in,
                bytes_out: estimate_response_bytes(resp),
                duration_us: duration_us.unwrap_or(0),
                trace_id: ctx.trace_id.clone(),
            });
            return;
        }
        telemetry.record_request_borrowed_sampled(
            &ctx.site.id,
            ctx.client_ip,
            &ctx.req_method,
            ctx.conn.protocol,
            resp.status(),
            cache_status,
            ctx.cache_revalidated,
            outcome,
            bytes_in,
            estimate_response_bytes(resp),
            duration_us,
        );
    }
}

fn headers_host_str<'a>(hb: &'a crate::headers::HostBorrow<'a>) -> &'a str {
    hb.as_str()
}

fn classify_ctx_outcome(ctx: &PipelineContext<'_>) -> RequestOutcomeKind {
    if let Some(waf_tx) = &ctx.waf_tx {
        if waf_tx.is_interrupted() {
            return RequestOutcomeKind::WafBlocked;
        }
        if waf_tx.has_detection_match() {
            return RequestOutcomeKind::WafDetected;
        }
    }
    if ctx.upstream_error {
        return RequestOutcomeKind::UpstreamError;
    }
    RequestOutcomeKind::Normal
}

fn estimate_request_bytes<B: hyper::body::Body>(req: &Request<B>) -> u64 {
    if let Some(len) = req
        .headers()
        .get(CONTENT_LENGTH)
        .and_then(|v| v.to_str().ok())
        .and_then(|s| s.trim().parse::<u64>().ok())
    {
        return len;
    }
    req.body()
        .size_hint()
        .exact()
        .unwrap_or_else(|| req.body().size_hint().lower())
}

fn estimate_response_bytes(resp: &Response<BoxBody>) -> u64 {
    if let Some(len) = resp
        .headers()
        .get(CONTENT_LENGTH)
        .and_then(|v| v.to_str().ok())
        .and_then(|s| s.trim().parse::<u64>().ok())
    {
        return len;
    }
    resp.body()
        .size_hint()
        .exact()
        .unwrap_or_else(|| resp.body().size_hint().lower())
}

fn parse_cache_status(resp: &Response<BoxBody>) -> Option<CacheStatus> {
    let val = resp.headers().get(X_CACHE_HEADER)?.to_str().ok()?;
    match val {
        "HIT" => Some(CacheStatus::Hit),
        "MISS" => Some(CacheStatus::Miss),
        "STALE" => Some(CacheStatus::Stale),
        "EXPIRED" => Some(CacheStatus::Expired),
        "BYPASS" => Some(CacheStatus::Bypass),
        _ => None,
    }
}

fn spawn_websocket_tunnel(
    client_on_upgrade: hyper::upgrade::OnUpgrade,
    upstream_on_upgrade: hyper::upgrade::OnUpgrade,
) {
    tokio::spawn(async move {
        match tokio::try_join!(client_on_upgrade, upstream_on_upgrade) {
            Ok((client_upgraded, upstream_upgraded)) => {
                let mut client_io = TokioIo::new(client_upgraded);
                let mut upstream_io = TokioIo::new(upstream_upgraded);
                if let Err(err) =
                    tokio::io::copy_bidirectional(&mut client_io, &mut upstream_io).await
                {
                    tracing::debug!(error = %err, "websocket tunnel closed with error");
                }
            }
            Err(err) => {
                tracing::debug!(error = %err, "websocket upgrade handshake failed");
            }
        }
    });
}

fn parse_shield_hop<B>(req: &Request<B>) -> u32 {
    req.headers()
        .get(&SHIELD_HOP_HEADER)
        .and_then(|v| v.to_str().ok())
        .and_then(|s| s.trim().parse::<u32>().ok())
        .unwrap_or(0)
}

fn apply_extra_response_headers(resp: &mut Response<BoxBody>, extra: &[(HeaderName, HeaderValue)]) {
    for (name, value) in extra {
        resp.headers_mut().insert(name.clone(), value.clone());
    }
}

fn map_upstream_error(err: &UpstreamError) -> StatusCode {
    match err {
        UpstreamError::NoHealthyEndpoints(_) | UpstreamError::PoolNotFound(_) => {
            StatusCode::SERVICE_UNAVAILABLE
        }
        UpstreamError::Timeout => StatusCode::GATEWAY_TIMEOUT,
        _ => StatusCode::BAD_GATEWAY,
    }
}

fn detect_max_client_conns() -> u64 {
    const RESERVE_FDS: u64 = 512;
    const MIN_CLIENT_CONNS: u64 = 256;
    const FALLBACK_NOFILE: u64 = 65_536;

    let soft = std::fs::read_to_string("/proc/self/limits")
        .ok()
        .and_then(|text| {
            text.lines().find_map(|line| {
                let rest = line.strip_prefix("Max open files")?;
                let token = rest.split_whitespace().next()?;
                if token == "unlimited" {
                    Some(1_048_576)
                } else {
                    token.parse::<u64>().ok()
                }
            })
        })
        .unwrap_or(FALLBACK_NOFILE);
    soft.saturating_sub(RESERVE_FDS).max(MIN_CLIENT_CONNS)
}

enum FastLocalOutcome {
    Done(Response<BoxBody>),
    AsyncModule {
        module: Arc<dyn crate::module::EdgeModule>,
        site: Arc<EdgeSiteConfig>,
    },
    Misdirected,
    NoMatch,
    ContinueProxy,
}

fn invoke_module_with_slab(
    module: &dyn crate::module::EdgeModule,
    mreq: &ModuleRequest<'_>,
    is_head: bool,
) -> Response<BoxBody> {
    thread_local! {
        static TL_MOD_RESP: RefCell<ModuleResponse> = RefCell::new(ModuleResponse::new());
    }
    TL_MOD_RESP.with(|cell| {
        if let Ok(mut mresp) = cell.try_borrow_mut() {
            mresp.clear();
            if mresp.body.capacity() < 4096 {
                mresp.body.reserve(64 * 1024);
            }
            module.handle(mreq, &mut mresp);
            mresp.take_http_response(is_head)
        } else {
            let mut mresp = ModuleResponse::new();
            module.handle(mreq, &mut mresp);
            mresp.into_http_response(is_head)
        }
    })
}

fn execute_module_request_sync(
    module: &dyn crate::module::EdgeModule,
    req: &Request<BoxBody>,
    conn_ctx: &ConnContext,
) -> Response<BoxBody> {
    let caps = module.capabilities();
    let is_head = *req.method() == Method::HEAD;

    if let Some(cl_val) = req.headers().get(CONTENT_LENGTH) {
        let Ok(cl_str) = cl_val.to_str() else {
            return plain_error(StatusCode::BAD_REQUEST, "invalid content-length");
        };
        let Ok(cl) = cl_str.trim().parse::<u64>() else {
            return plain_error(StatusCode::BAD_REQUEST, "invalid content-length");
        };
        if cl > caps.max_body_bytes as u64 {
            return plain_error(StatusCode::PAYLOAD_TOO_LARGE, "request body too large");
        }
    }

    let header_pairs: smallvec::SmallVec<[(&[u8], &[u8]); 16]> = if caps.needs_headers {
        req.headers()
            .iter()
            .map(|(k, v)| (k.as_str().as_bytes(), v.as_bytes()))
            .collect()
    } else {
        smallvec::SmallVec::new()
    };

    let mreq = ModuleRequest {
        method: req.method().as_str().as_bytes(),
        path: req.uri().path().as_bytes(),
        query: req.uri().query().map_or(b"", str::as_bytes),
        headers: &header_pairs,
        body: b"",
        protocol: conn_ctx.protocol,
        is_tls: conn_ctx.is_tls,
    };
    invoke_module_with_slab(module, &mreq, is_head)
}

async fn execute_module_request(
    module: &dyn crate::module::EdgeModule,
    req: Request<BoxBody>,
    conn_ctx: &ConnContext,
) -> Response<BoxBody> {
    let caps = module.capabilities();
    let (parts, mut body) = req.into_parts();
    let is_head = parts.method == Method::HEAD;

    // Never preallocate from Content-Length; enforce max_body_bytes upfront and incrementally.
    if let Some(cl_val) = parts.headers.get(CONTENT_LENGTH) {
        let Ok(cl_str) = cl_val.to_str() else {
            return plain_error(StatusCode::BAD_REQUEST, "invalid content-length");
        };
        let Ok(cl) = cl_str.trim().parse::<u64>() else {
            return plain_error(StatusCode::BAD_REQUEST, "invalid content-length");
        };
        if cl > caps.max_body_bytes as u64 {
            return plain_error(StatusCode::PAYLOAD_TOO_LARGE, "request body too large");
        }
    }

    let mut body_bytes = Vec::new();
    if caps.accepts_body && !body.is_end_stream() {
        let max_bytes = caps.max_body_bytes;
        let read_res = tokio::time::timeout(std::time::Duration::from_secs(15), async {
            while let Some(frame_res) = body.frame().await {
                let frame = frame_res.map_err(|_| StatusCode::BAD_REQUEST)?;
                if let Ok(chunk) = frame.into_data() {
                    if body_bytes.len().saturating_add(chunk.len()) > max_bytes {
                        return Err(StatusCode::PAYLOAD_TOO_LARGE);
                    }
                    body_bytes.extend_from_slice(&chunk);
                }
            }
            Ok::<(), StatusCode>(())
        })
        .await;
        match read_res {
            Ok(Ok(())) => {}
            Ok(Err(StatusCode::PAYLOAD_TOO_LARGE)) => {
                return plain_error(StatusCode::PAYLOAD_TOO_LARGE, "request body too large");
            }
            Ok(Err(_)) => return plain_error(StatusCode::BAD_REQUEST, "malformed request body"),
            Err(_) => return plain_error(StatusCode::REQUEST_TIMEOUT, "request body timeout"),
        }
    }

    let header_pairs: smallvec::SmallVec<[(&[u8], &[u8]); 16]> = if caps.needs_headers {
        parts
            .headers
            .iter()
            .map(|(k, v)| (k.as_str().as_bytes(), v.as_bytes()))
            .collect()
    } else {
        smallvec::SmallVec::new()
    };

    let mreq = ModuleRequest {
        method: parts.method.as_str().as_bytes(),
        path: parts.uri.path().as_bytes(),
        query: parts.uri.query().map_or(b"", str::as_bytes),
        headers: &header_pairs,
        body: &body_bytes,
        protocol: conn_ctx.protocol,
        is_tls: conn_ctx.is_tls,
    };
    invoke_module_with_slab(module, &mreq, is_head)
}

/// Returns a 1-second thread-local cached RFC 7231 `Date` header value without formatting per
/// request (shared by direct HTTP/2 and HTTP/3 engines).
#[doc(hidden)]
#[must_use]
pub fn cached_http_date_header_value() -> HeaderValue {
    thread_local! {
        static TL_DATE_VAL: RefCell<(u64, HeaderValue)> = const {
            RefCell::new((
                0,
                HeaderValue::from_static("Thu, 01 Jan 1970 00:00:00 GMT"),
            ))
        };
    }
    let secs = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs();
    TL_DATE_VAL.with(|cell| {
        let mut guard = cell.borrow_mut();
        if guard.0 != secs {
            let mut full = [0u8; 37];
            crate::direct_ingress_h1::format_http_date_header(secs, &mut full);
            if let Ok(val) = HeaderValue::from_bytes(&full[6..35]) {
                guard.0 = secs;
                guard.1 = val;
            }
        }
        guard.1.clone()
    })
}

fn plain_error(status: StatusCode, msg: &str) -> Response<BoxBody> {
    Response::builder()
        .status(status)
        .header(CONTENT_TYPE, "text/plain; charset=utf-8")
        .body(full_body(msg.to_owned()))
        .unwrap_or_else(|_| Response::new(empty_body()))
}

fn redirect_response(status: StatusCode, location: &str) -> Response<BoxBody> {
    let mut builder = Response::builder().status(status);
    if let Ok(val) = HeaderValue::from_str(location) {
        builder = builder.header(LOCATION, val);
    }
    builder
        .body(empty_body())
        .unwrap_or_else(|_| Response::new(empty_body()))
}

impl nozdormu_edge_upstream::MeshTerminalL7Handler for ProxyPipeline {
    fn handle_terminal_l7<'a>(
        &'a self,
        pool_id: &'a UpstreamPoolId,
        host: &'a str,
        mut req: Request<BoxBody>,
        opts: SendOptions,
    ) -> nozdormu_edge_upstream::BoxMeshFuture<'a, Result<Response<BoxBody>, UpstreamError>> {
        Box::pin(async move {
            strip_public_mesh_headers(req.headers_mut());
            Box::pin(nozdormu_edge_upstream::with_mesh_direct_only(async move {
                let can_use_cache = self.is_cache_active()
                    && self
                        .sites_snapshot()
                        .resolve(host)
                        .is_some_and(|s| s.upstream_pool == *pool_id && s.cache_policy.enabled);
                if can_use_cache {
                    if !host.is_empty()
                        && !req.headers().contains_key(http::header::HOST)
                        && let Ok(val) = HeaderValue::from_str(host)
                    {
                        req.headers_mut().insert(http::header::HOST, val);
                    }
                    let conn_ctx = ConnContext {
                        client_addr: SocketAddr::from(([127, 0, 0, 1], 0)),
                        local_addr: SocketAddr::from(([127, 0, 0, 1], 0)),
                        is_tls: true,
                        tls_sni: (!host.is_empty()).then(|| host.to_owned()),
                        protocol: IngressProtocol::Http2,
                    };
                    return Ok(self.handle(req, &conn_ctx).await);
                }
                self.upstreams
                    .send_request_with_host_direct(pool_id, host, req, opts)
                    .await
                    .map(|u| u.response)
            }))
            .await
        })
    }
}

#[cfg(test)]
mod tests {
    use nozdormu_proto::{
        CachePolicyConfig, CompressionConfig, IpAclConfig, SiteWafBinding, TenantId,
    };

    use super::*;

    fn test_site(h3_alt_svc: bool) -> EdgeSiteConfig {
        EdgeSiteConfig {
            automatic_https: std::collections::BTreeMap::new(),
            id: SiteId::new("test-site"),
            tenant_id: TenantId::new("t1"),
            hosts: vec!["h3.example.com".to_owned()],
            upstream_pool: UpstreamPoolId::new("origin"),
            origin_shield: None,
            cache_policy: CachePolicyConfig::default(),
            rules: Vec::new(),
            acl: IpAclConfig::default(),
            rate_limit: None,
            url_auth: None,
            compression: CompressionConfig::default(),
            waf: SiteWafBinding::default(),
            h3_alt_svc,
        }
    }

    fn conn_ctx(is_tls: bool, protocol: IngressProtocol) -> ConnContext {
        ConnContext {
            client_addr: SocketAddr::from(([127, 0, 0, 1], 40000)),
            local_addr: SocketAddr::from(([127, 0, 0, 1], 8443)),
            is_tls,
            tls_sni: is_tls.then(|| "h3.example.com".to_owned()),
            protocol,
        }
    }

    #[test]
    fn alt_svc_injected_only_on_h1_h2_https_and_preserves_existing() {
        let upstreams = Arc::new(UpstreamPoolManager::new());
        let pipeline = ProxyPipeline::new(upstreams, Challenges::default());
        pipeline.set_h3_alt_svc_port(Some(8443));
        assert_eq!(pipeline.h3_alt_svc_port(), Some(8443));

        let enabled_site = test_site(true);
        let disabled_site = test_site(false);

        // H1 HTTPS -> injected
        let mut resp = Response::new(empty_body());
        pipeline.maybe_inject_alt_svc(
            &enabled_site,
            &conn_ctx(true, IngressProtocol::Http1),
            &mut resp,
        );
        assert_eq!(
            resp.headers().get(ALT_SVC).and_then(|v| v.to_str().ok()),
            Some("h3=\":8443\"; ma=86400")
        );

        // H2 HTTPS -> injected
        let mut resp = Response::new(empty_body());
        pipeline.maybe_inject_alt_svc(
            &enabled_site,
            &conn_ctx(true, IngressProtocol::Http2),
            &mut resp,
        );
        assert_eq!(
            resp.headers().get(ALT_SVC).and_then(|v| v.to_str().ok()),
            Some("h3=\":8443\"; ma=86400")
        );

        // Existing Alt-Svc preserved
        let mut resp = Response::new(empty_body());
        resp.headers_mut()
            .insert(ALT_SVC, HeaderValue::from_static("h3=\":9443\"; ma=60"));
        pipeline.maybe_inject_alt_svc(
            &enabled_site,
            &conn_ctx(true, IngressProtocol::Http2),
            &mut resp,
        );
        assert_eq!(
            resp.headers().get(ALT_SVC).and_then(|v| v.to_str().ok()),
            Some("h3=\":9443\"; ma=60")
        );

        // Plain HTTP -> not injected
        let mut resp = Response::new(empty_body());
        pipeline.maybe_inject_alt_svc(
            &enabled_site,
            &conn_ctx(false, IngressProtocol::Http1),
            &mut resp,
        );
        assert!(!resp.headers().contains_key(ALT_SVC));

        // HTTP/3 -> not injected
        let mut resp = Response::new(empty_body());
        pipeline.maybe_inject_alt_svc(
            &enabled_site,
            &conn_ctx(true, IngressProtocol::Http3),
            &mut resp,
        );
        assert!(!resp.headers().contains_key(ALT_SVC));

        // Site h3_alt_svc = false -> not injected
        let mut resp = Response::new(empty_body());
        pipeline.maybe_inject_alt_svc(
            &disabled_site,
            &conn_ctx(true, IngressProtocol::Http2),
            &mut resp,
        );
        assert!(!resp.headers().contains_key(ALT_SVC));
    }
}
