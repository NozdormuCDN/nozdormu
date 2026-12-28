//! Extension hooks and optional control-plane HTTP-01 fallback interfaces for
//! [`ProxyPipeline`](crate::ProxyPipeline).

use std::future::Future;
use std::net::IpAddr;
use std::pin::Pin;

use http::{HeaderName, HeaderValue, Method, Request, Response, StatusCode};
use nozdormu_edge_cache::CacheStatus;
use nozdormu_edge_rules::AcceptedEncodings;
use nozdormu_edge_upstream::BoxBody;
use nozdormu_edge_waf::WafTransaction;
use nozdormu_proto::{EdgeSiteConfig, SiteId};

use crate::body_spool::WafSpoolGovernor;
use crate::pipeline::{ConnContext, IngressProtocol};

/// Boxed future alias used by object-safe [`ProxyHooks`] and [`Http01FallbackClient`].
pub type BoxFuture<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

/// High-level outcome classification for a proxied request.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RequestOutcomeKind {
    /// Normal request completion (origin or cache).
    Normal,
    /// Denied by IPv4/IPv6 CIDR ACL.
    AclDenied,
    /// Rejected by GCRA rate limiter.
    RateLimited,
    /// Rejected by URL Auth signature verification.
    UrlAuthDenied,
    /// Short-circuited by an edge rule redirect.
    RuleRedirect,
    /// Blocked by `zephrys` WAF.
    WafBlocked,
    /// Allowed by `zephrys` WAF in `DetectionOnly` mode after rule match.
    WafDetected,
    /// Upstream connection or pool selection failure.
    UpstreamError,
    /// Request did not match any configured site.
    UnknownSite,
    /// Served an ACME HTTP-01 challenge response.
    Http01Challenge,
}

/// Immutable telemetry record emitted once per handled request.
#[derive(Debug, Clone)]
pub struct RequestTelemetryEvent {
    /// Matched site identifier (or `"_unknown"` when unmatched).
    pub site_id: SiteId,
    /// Client remote IP address.
    pub client_ip: IpAddr,
    /// HTTP method string.
    pub method: Method,
    /// Normalized request hostname.
    pub host: String,
    /// Request path and query string.
    pub path: String,
    /// Ingress HTTP protocol (`Http1`, `Http2`, `Http3`).
    pub protocol: IngressProtocol,
    /// Final HTTP status code returned to the client.
    pub status: StatusCode,
    /// Cache status (`Hit`, `Miss`, `Expired`, `Stale`, `Bypass`), if evaluated.
    pub cache_status: Option<CacheStatus>,
    /// Whether conditional `304 Not Modified` revalidation succeeded.
    pub cache_revalidated: bool,
    /// Outcome classification.
    pub outcome: RequestOutcomeKind,
    /// Estimated ingress request payload bytes.
    pub bytes_in: u64,
    /// Estimated egress response payload bytes.
    pub bytes_out: u64,
    /// Total request processing duration in microseconds.
    pub duration_us: u64,
    /// Optional W3C Trace Context `trace-id` extracted from or synthesized for `traceparent`.
    pub trace_id: Option<String>,
}

/// Optional telemetry sink receiving per-request events and connection counts.
pub trait ProxyTelemetry: Send + Sync {
    /// Returns `true` when the sink consumes per-request `path` and `host` strings (e.g. access
    /// logs). Returning `false` avoids per-request string allocations on metrics-only hot paths.
    fn needs_request_path(&self) -> bool {
        true
    }

    /// Records a completed request event (must be lock-free / non-blocking).
    fn record_request(&self, _event: RequestTelemetryEvent) {}

    /// Records a completed request event using borrowed identifiers to avoid per-request
    /// `String` clones when [`Self::needs_request_path`] is `false`.
    #[allow(clippy::too_many_arguments)]
    fn record_request_borrowed(
        &self,
        site_id: &SiteId,
        client_ip: IpAddr,
        method: &Method,
        protocol: IngressProtocol,
        status: StatusCode,
        cache_status: Option<CacheStatus>,
        cache_revalidated: bool,
        outcome: RequestOutcomeKind,
        bytes_in: u64,
        bytes_out: u64,
        duration_us: u64,
    ) {
        self.record_request(RequestTelemetryEvent {
            site_id: site_id.clone(),
            client_ip,
            method: method.clone(),
            host: String::new(),
            path: String::new(),
            protocol,
            status,
            cache_status,
            cache_revalidated,
            outcome,
            bytes_in,
            bytes_out,
            duration_us,
            trace_id: None,
        });
    }

    /// Records a completed request event using borrowed identifiers and optional sampled latency
    /// observation (`None` skips latency counters while keeping request/byte/status totals exact).
    #[allow(clippy::too_many_arguments)]
    fn record_request_borrowed_sampled(
        &self,
        site_id: &SiteId,
        client_ip: IpAddr,
        method: &Method,
        protocol: IngressProtocol,
        status: StatusCode,
        cache_status: Option<CacheStatus>,
        cache_revalidated: bool,
        outcome: RequestOutcomeKind,
        bytes_in: u64,
        bytes_out: u64,
        duration_us: Option<u64>,
    ) {
        self.record_request_borrowed(
            site_id,
            client_ip,
            method,
            protocol,
            status,
            cache_status,
            cache_revalidated,
            outcome,
            bytes_in,
            bytes_out,
            duration_us.unwrap_or(0),
        );
    }

    /// Increments the active downstream connection gauge.
    fn on_connection_open(&self) {}

    /// Decrements the active downstream connection gauge.
    fn on_connection_close(&self) {}
}

/// Per-request mutable state shared across [`ProxyHooks`] pipeline stages.
#[derive(Debug)]
pub struct PipelineContext<'a> {
    /// Matched site configuration.
    pub site: &'a EdgeSiteConfig,
    /// Underlying connection metadata.
    pub conn: &'a ConnContext,
    /// Normalized request hostname.
    pub host: String,
    /// Client source IP address.
    pub client_ip: IpAddr,
    /// Whether downstream stages should bypass edge caching.
    pub bypass_cache: bool,
    /// Optional per-request cache TTL override from rules.
    pub override_cache_ttl_secs: Option<u64>,
    /// Extra response headers queued by pre-upstream rules.
    pub extra_response_headers: Vec<(HeaderName, HeaderValue)>,
    /// Original request HTTP method (used for compression eligibility).
    pub(crate) req_method: Method,
    /// Client `Accept-Encoding` preferences captured prior to canonicalization.
    pub(crate) accepted_encodings: AcceptedEncodings,
    /// Active per-request `zephrys` WAF transaction (when WAF mode is `On` or `DetectionOnly`).
    pub(crate) waf_tx: Option<WafTransaction>,
    /// Shared 3-tier WAF Phase 2 request-body spooling governor.
    pub(crate) waf_spool: &'a std::sync::Arc<WafSpoolGovernor>,
    /// Set to `true` when conditional `304 Not Modified` cache revalidation occurred.
    pub(crate) cache_revalidated: bool,
    /// Set to `true` when an upstream failure occurred inside cache FSM.
    pub(crate) upstream_error: bool,
    /// Propagated W3C Trace Context `trace-id`, if present on this request.
    pub(crate) trace_id: Option<String>,
}

impl PipelineContext<'_> {
    /// Returns the matched [`SiteId`].
    #[must_use]
    pub fn site_id(&self) -> &SiteId {
        &self.site.id
    }
}

/// Decision returned by [`ProxyHooks::before_upstream`].
#[derive(Debug)]
pub enum HookDecision {
    /// Continue pipeline execution toward cache/upstream.
    Continue,
    /// Short-circuit the request and immediately return the supplied response.
    Respond(Response<BoxBody>),
}

/// Extension trait allowing later stages (Cache, Rules, Compression, WAF, Metrics) to attach
/// cleanly to [`ProxyPipeline`](crate::ProxyPipeline) without breaking Stage 1 APIs.
pub trait ProxyHooks: Send + Sync {
    /// Executed after site matching and before upstream selection/forwarding.
    fn before_upstream<'call>(
        &'call self,
        _ctx: &'call mut PipelineContext<'_>,
        _req: &'call mut Request<BoxBody>,
    ) -> BoxFuture<'call, HookDecision> {
        Box::pin(async { HookDecision::Continue })
    }

    /// Executed right before dispatching the outbound request to an upstream pool.
    fn on_upstream_send<'call>(
        &'call self,
        _ctx: &'call mut PipelineContext<'_>,
        _req: &'call mut Request<BoxBody>,
    ) -> BoxFuture<'call, Option<Response<BoxBody>>> {
        Box::pin(async { None })
    }

    /// Executed after receiving an upstream response and before returning it to the client.
    fn after_upstream<'call>(
        &'call self,
        _ctx: &'call mut PipelineContext<'_>,
        _resp: &'call mut Response<BoxBody>,
    ) -> BoxFuture<'call, ()> {
        Box::pin(async {})
    }

    /// Executed after final response status is known (logging/metrics/WAF Phase 5).
    fn on_finish<'call>(
        &'call self,
        _ctx: &'call PipelineContext<'_>,
        _status: StatusCode,
    ) -> BoxFuture<'call, ()> {
        Box::pin(async {})
    }
}

/// Default no-op [`ProxyHooks`] implementation used in Stage 1.
#[derive(Debug, Default)]
pub struct NoopProxyHooks;

impl ProxyHooks for NoopProxyHooks {}

/// Optional control-plane HTTP-01 fallback lookup for distributed ACME issuance (Stage 4).
pub trait Http01FallbackClient: Send + Sync {
    /// Queries the control plane for a key authorization matching `token`.
    fn fetch_key_authorization<'a>(
        &'a self,
        host: &'a str,
        token: &'a str,
    ) -> BoxFuture<'a, Option<String>>;
}
