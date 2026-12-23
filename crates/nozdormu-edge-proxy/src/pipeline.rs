//! Protocol-agnostic HTTP/WebSocket proxy pipeline.

use std::cell::{Cell, RefCell};
use std::collections::HashSet;
use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::time::Instant;

use arc_swap::ArcSwap;
use http::header::{
    ALT_SVC, CONTENT_LENGTH, CONTENT_TYPE, HeaderName, HeaderValue, LOCATION, RETRY_AFTER,
};
use http::{Method, Request, Response, StatusCode};
use hyper::body::Body as _;
use hyper_util::rt::TokioIo;
use lers_solver::Http01Responder;
use nozdormu_edge_cache::{CacheEngine, CacheStatus, PrefetchFetcher, X_CACHE_HEADER};
use nozdormu_edge_rules::{
    AcceptedEncodings, RateLimitDecision, SiteGovernanceTable, canonicalize_request_accept_encoding,
};
use nozdormu_edge_upstream::{
    BoxBody, SendOptions, UpstreamError, UpstreamPoolManager, empty_body, full_body,
};
use nozdormu_edge_waf::{WafAuditSink, WafConnInfo, WafProfilePool, noop_audit_sink};
use nozdormu_proto::{EdgeSiteConfig, SiteId, UpstreamPoolId, WafMode};

use crate::body_spool::{WafSpoolConfig, WafSpoolGovernor};
use crate::cache_fsm::{
    PipelinePrefetchFetcher, SwrTracker, handle_cached_request, try_serve_l1_fresh_hit_sync,
};
use crate::compression::maybe_compress_response;
use crate::headers::{
    apply_forwarding_headers_with_xff, clean_hop_by_hop_headers, extract_request_host,
    extract_request_host_fast, is_websocket_upgrade, normalize_outbound_uri_in_place,
};
use crate::hooks::{
    HookDecision, Http01FallbackClient, PipelineContext, ProxyHooks, ProxyTelemetry,
    RequestOutcomeKind, RequestTelemetryEvent,
};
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

/// Protocol-agnostic CDN proxy pipeline.
pub struct ProxyPipeline {
    pipeline_id: u64,
    sites_epoch: AtomicU64,
    sites: ArcSwap<SiteTable>,
    governance: Arc<SiteGovernanceTable>,
    waf_pool: Option<Arc<WafProfilePool>>,
    waf_audit_sink: Arc<dyn WafAuditSink>,
    waf_spool: Arc<WafSpoolGovernor>,
    upstreams: Arc<UpstreamPoolManager>,
    http01_responder: Http01Responder,
    ctrl_http01_fallback: Option<Arc<dyn Http01FallbackClient>>,
    self_endpoints: ArcSwap<HashSet<String>>,
    hooks: Option<Arc<dyn ProxyHooks>>,
    cache: Option<Arc<CacheEngine>>,
    swr_tracker: Arc<SwrTracker>,
    h3_alt_svc_port: ArcSwap<Option<u16>>,
    telemetry: Option<Arc<dyn ProxyTelemetry>>,
    active_conns: AtomicU64,
    data_plane_ready: AtomicBool,
    skip_waf_on_cache_hit: AtomicBool,
    pure_passthrough_mode: AtomicBool,
    direct_h1_eligible: AtomicBool,
}

impl std::fmt::Debug for ProxyPipeline {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ProxyPipeline")
            .field("upstreams", &self.upstreams)
            .field("http01_responder", &self.http01_responder)
            .finish_non_exhaustive()
    }
}

impl ProxyPipeline {
    /// Creates a new [`ProxyPipeline`] with no-op Stage 1 hooks.
    #[must_use]
    pub fn new(upstreams: Arc<UpstreamPoolManager>, http01_responder: Http01Responder) -> Self {
        Self {
            pipeline_id: NEXT_PIPELINE_ID.fetch_add(1, Ordering::Relaxed),
            sites_epoch: AtomicU64::new(0),
            sites: ArcSwap::from_pointee(SiteTable::new()),
            governance: Arc::new(SiteGovernanceTable::new()),
            waf_pool: None,
            waf_audit_sink: noop_audit_sink(),
            waf_spool: Arc::new(WafSpoolGovernor::new(WafSpoolConfig::default())),
            upstreams,
            http01_responder,
            ctrl_http01_fallback: None,
            self_endpoints: ArcSwap::from_pointee(HashSet::new()),
            hooks: None,
            cache: None,
            swr_tracker: Arc::new(SwrTracker::default()),
            h3_alt_svc_port: ArcSwap::from_pointee(None),
            telemetry: None,
            active_conns: AtomicU64::new(0),
            data_plane_ready: AtomicBool::new(true),
            skip_waf_on_cache_hit: AtomicBool::new(false),
            pure_passthrough_mode: AtomicBool::new(false),
            direct_h1_eligible: AtomicBool::new(false),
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
    }

    fn recompute_pure_passthrough(&self, table: &SiteTable) {
        let hooks_none = self.hooks.is_none();
        let cache_off = !self.cache.as_ref().is_some_and(|c| c.is_enabled());
        let no_path_log = !self
            .telemetry
            .as_ref()
            .is_some_and(|t| t.needs_request_path());
        let sites = table.all_sites();
        let base_ok = hooks_none && cache_off && no_path_log && !sites.is_empty();
        let all_plain_sites = base_ok && sites.iter().all(|s| self.is_site_pure_passthrough(s));
        let all_direct_h1_sites = base_ok && sites.iter().all(|s| self.is_site_direct_h1_eligible(s));
        self.pure_passthrough_mode
            .store(all_plain_sites, Ordering::Release);
        self.direct_h1_eligible
            .store(all_direct_h1_sites, Ordering::Release);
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

    /// Attaches a shared content-hashed [`WafProfilePool`] to this pipeline (Stage 3).
    #[must_use]
    pub fn with_waf_pool(mut self, waf_pool: Arc<WafProfilePool>) -> Self {
        self.waf_pool = Some(waf_pool);
        let t = self.sites.load();
        self.recompute_pure_passthrough(&t);
        self
    }

    /// Returns the attached [`WafProfilePool`], if configured.
    #[must_use]
    pub fn waf_pool(&self) -> Option<&Arc<WafProfilePool>> {
        self.waf_pool.as_ref()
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
        self.cache = Some(cache);
        let t = self.sites.load();
        self.recompute_pure_passthrough(&t);
        self
    }

    /// Returns the attached [`CacheEngine`], if configured.
    #[must_use]
    pub fn cache(&self) -> Option<&Arc<CacheEngine>> {
        self.cache.as_ref()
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
        let waf_off = self.waf_pool.is_none()
            || site.waf.mode == WafMode::Off
            || site.waf.profile_id.is_none();
        waf_off
            && site.origin_shield.is_none()
            && !site.compression.gzip
            && !site.compression.brotli
            && self
                .governance
                .with_site(&site.id, |gov| gov.is_none_or(|g| g.is_noop))
    }

    #[must_use]
    pub(crate) fn is_site_direct_h1_eligible(&self, site: &EdgeSiteConfig) -> bool {
        let waf_ok = self.waf_pool.as_ref().is_none_or(|pool| {
            site.waf.mode == WafMode::Off
                || site
                    .waf
                    .profile_id
                    .as_ref()
                    .is_none_or(|id| pool.is_inbound_only_profile(id))
        });
        waf_ok
            && site.origin_shield.is_none()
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
        self.waf_pool.as_deref().map_or(0, WafProfilePool::epoch)
    }

    /// Returns the current number of active downstream connections.
    #[must_use]
    pub fn active_connections(&self) -> u64 {
        self.active_conns.load(Ordering::Relaxed)
    }

    /// Records a newly accepted downstream connection.
    pub fn connection_opened(&self) {
        self.active_conns.fetch_add(1, Ordering::Relaxed);
        if let Some(t) = &self.telemetry {
            t.on_connection_open();
        }
    }

    /// Records a closed downstream connection.
    pub fn connection_closed(&self) {
        self.active_conns.fetch_sub(1, Ordering::Relaxed);
        if let Some(t) = &self.telemetry {
            t.on_connection_close();
        }
    }

    /// Atomically replaces the active [`SiteTable`] and reloads per-site governance rules.
    pub fn reload_sites(&self, table: SiteTable) {
        let sites = table.all_sites();
        let table_arc = Arc::new(table);
        if let Err(err) = self.governance.reload_from_sites(&sites) {
            tracing::warn!(error = %err, "failed to compile governance rules during site reload");
        }
        self.recompute_pure_passthrough(&table_arc);
        self.sites.store(table_arc);
        self.sites_epoch.fetch_add(1, Ordering::Release);
    }

    /// Atomically replaces the set of local node endpoint strings (`ip:port`) used for
    /// Origin Shield self-endpoint bypass.
    pub fn set_self_endpoints(&self, endpoints: HashSet<String>) {
        self.self_endpoints.store(Arc::new(endpoints));
    }

    /// Sets the advertised HTTP/3 `Alt-Svc` UDP port for sites with `h3_alt_svc = true`.
    pub fn set_h3_alt_svc_port(&self, port: Option<u16>) {
        self.h3_alt_svc_port.store(Arc::new(port));
    }

    /// Returns the currently configured HTTP/3 `Alt-Svc` UDP port, if any.
    #[must_use]
    pub fn h3_alt_svc_port(&self) -> Option<u16> {
        *self.h3_alt_svc_port.load().as_ref()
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
    #[allow(clippy::too_many_lines)]
    pub async fn handle(
        &self,
        req: Request<BoxBody>,
        conn_ctx: &ConnContext,
    ) -> Response<BoxBody> {
        self.handle_with_xff(req, conn_ctx, None).await
    }

    /// Handles a single HTTP request reusing a connection-invariant `X-Forwarded-For` header
    /// value when available.
    #[allow(clippy::too_many_lines)]
    pub(crate) async fn handle_with_xff(
        &self,
        mut req: Request<BoxBody>,
        conn_ctx: &ConnContext,
        precomputed_xff: Option<&HeaderValue>,
    ) -> Response<BoxBody> {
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
        if (req.method() == Method::GET || req.method() == Method::HEAD)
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

        // 2. Site resolution (thread-local snapshot + zero-alloc host borrowing)
        let site_table = self.sites_snapshot();
        let host_borrow = extract_request_host_fast(&req);
        let sni_borrow = if host_borrow.is_none() {
            conn_ctx.tls_sni.as_deref()
        } else {
            None
        };
        let site_arc_fallback = if !site_table.is_wildcard_only() && host_borrow.is_none() {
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
            let host = host_borrow
                .as_ref()
                .map(|h| h.as_str().to_owned())
                .or_else(|| sni_borrow.map(str::to_ascii_lowercase))
                .unwrap_or_default();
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

        // 3. Origin Shield loop detection before forwarding
        let incoming_hop = if req.headers().contains_key(&SHIELD_HOP_HEADER) {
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
        let waf_active = self.waf_pool.is_some()
            && site.waf.mode != WafMode::Off
            && site.waf.profile_id.is_some();
        let cache_enabled = self.cache.as_ref().is_some_and(|c| c.is_enabled());
        let is_ws = is_websocket_upgrade(&req);

        if self.hooks.is_none() && !waf_active && !cache_enabled && !is_ws {
            let gov_noop = self
                .governance
                .with_site(&site.id, |gov_opt| gov_opt.is_none_or(|g| g.is_noop));
            if gov_noop && site.origin_shield.is_none() {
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
        };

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

        ctx.accepted_encodings = if cache_enabled || site.compression.gzip || site.compression.brotli
        {
            canonicalize_request_accept_encoding(req.headers_mut())
        } else {
            AcceptedEncodings::default()
        };

        // 4a-bis. Optional CDN L1 cache hit fast bypass (safe GET/HEAD before WAF transaction).
        if self.skip_waf_on_cache_hit.load(Ordering::Acquire)
            && !is_ws
            && (req.method() == Method::GET || req.method() == Method::HEAD)
            && let Some(cache) = &self.cache
            && cache.is_enabled()
            && let Some(mut hit) = try_serve_l1_fresh_hit_sync(
                cache,
                site,
                conn_ctx.is_tls,
                &ctx.host,
                &req,
                ctx.bypass_cache,
            )
        {
            apply_extra_response_headers(&mut hit, &ctx.extra_response_headers);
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

        // 4b. Zephrys WAF Phase 1 (request line + headers + per-site exemption overlay)
        if let Some(pool) = &self.waf_pool
            && let Some(mut waf_tx) =
                pool.begin_transaction(&site.id, &site.waf, Arc::clone(&self.waf_audit_sink))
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

        // 5. Select target upstream pool (Origin Shield with loop prevention vs direct origin)
        let (target_pool, next_hop) = self.select_target_pool(site, conn_ctx, incoming_hop);

        // 6. WebSocket Upgrade detection & client OnUpgrade capture
        if !is_ws
            && let Some(cache) = &self.cache
            && cache.is_enabled()
        {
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
                .as_ref()
                .is_some_and(nozdormu_edge_waf::WafTransaction::is_interrupted);
            apply_extra_response_headers(&mut resp, &ctx.extra_response_headers);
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

        // 8. Dispatch to UpstreamPoolManager
        let send_opts = SendOptions {
            force_h1: is_ws,
            connect_timeout: None,
        };

        let mut resp = match self
            .upstreams
            .send_request_fast(&target_pool, &ctx.host, req, send_opts)
            .await
        {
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

        let key_auth = if let Some(ka) = self.http01_responder.respond(path) {
            Some(ka.as_str().to_owned())
        } else if let Some(fallback) = &self.ctrl_http01_fallback {
            fallback.fetch_key_authorization(token).await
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
            let points_to_self = pool
                .endpoint_addrs()
                .iter()
                .any(|addr| addr == &local_str || self_eps.contains(addr));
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
            && let Some(port) = *self.h3_alt_svc_port.load().as_ref()
            && !resp.headers().contains_key(ALT_SVC)
            && let Ok(val) = HeaderValue::from_str(&format!("h3=\":{port}\"; ma=86400"))
        {
            resp.headers_mut().insert(ALT_SVC, val);
        }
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
        let duration_us = start
            .map_or(0, |s| u64::try_from(s.elapsed().as_micros()).unwrap_or(u64::MAX));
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
        let duration_us = start
            .map(|s| u64::try_from(s.elapsed().as_micros()).unwrap_or(u64::MAX));
        let cache_status = if self.cache.as_ref().is_some_and(|c| c.is_enabled()) {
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
        let duration_us = start
            .map(|s| u64::try_from(s.elapsed().as_micros()).unwrap_or(u64::MAX));
        let cache_status = if self.cache.as_ref().is_some_and(|c| c.is_enabled()) {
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

#[cfg(test)]
mod tests {
    use nozdormu_proto::{
        CachePolicyConfig, CompressionConfig, IpAclConfig, SiteWafBinding, TenantId,
    };

    use super::*;

    fn test_site(h3_alt_svc: bool) -> EdgeSiteConfig {
        EdgeSiteConfig {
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
        let pipeline = ProxyPipeline::new(upstreams, Http01Responder::new());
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
