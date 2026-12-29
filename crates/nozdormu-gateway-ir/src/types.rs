//! Core immutable L4/L7 Gateway IR types (`GatewaySnapshot`, listeners, routes, upstreams, deltas).

use std::collections::{BTreeMap, HashMap};
use std::path::PathBuf;

use nozdormu_proto::{
    CachePolicyConfig, CertId, CompressionConfig, EdgeCertificateBundle, EdgeOriginMtls,
    EdgeRuleConfig, EdgeUrlAuthConfig, IpAclConfig, PurgeRequest, RateLimitConfig, SiteId,
    SiteWafBinding, UpstreamPoolId, WafMode, WafProfileConfig,
};
use serde::{Deserialize, Serialize};

use crate::features::{
    FeatureOverride, GatewayFeatureDefaults, GlobalFeatureGates, RouteFeatureFlags,
    resolve_three_tier,
};

macro_rules! string_id {
    ($name:ident, $doc:expr) => {
        #[doc = $doc]
        #[derive(
            Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Default, Serialize, Deserialize,
        )]
        pub struct $name(pub String);

        impl $name {
            /// Creates a new strongly typed identifier.
            #[must_use]
            pub fn new(value: impl Into<String>) -> Self {
                Self(value.into())
            }

            /// Borrows the underlying identifier string.
            #[must_use]
            pub fn as_str(&self) -> &str {
                self.0.as_str()
            }
        }
    };
}

string_id!(GatewayId, "Unique logical Gateway identifier.");
string_id!(ListenerId, "Unique Listener identifier within a Gateway.");
string_id!(RouteId, "Unique L4/L7 Route identifier.");

/// Transport and application protocol bound by a listener.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ListenerProtocol {
    /// Plaintext HTTP/1.1 (or `h2c`).
    #[default]
    Http,
    /// TLS-terminated HTTP/1.1 + HTTP/2.
    Https,
    /// QUIC HTTP/3 over UDP.
    H3,
    /// Raw L4 TCP stream proxying (`TCPRoute`).
    Tcp,
    /// L4 TLS stream listener (`TLSRoute` passthrough or TLS-terminated TCP).
    Tls,
    /// Raw L4 UDP datagram proxying (`UDPRoute`).
    Udp,
}

/// TLS handling mode for TLS/HTTPS listeners.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum TlsMode {
    /// Terminate TLS using configured certificates.
    #[default]
    Terminate,
    /// Peek SNI only and forward encrypted bytes untouched (`TLSRoute`).
    Passthrough,
}

/// Verification mode for downstream client mTLS on a TLS-terminating listener.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum ClientMtlsVerifyMode {
    /// Do not request client certificates.
    #[default]
    None,
    /// Verify client certificate if presented by the peer.
    Optional,
    /// Require and verify a valid client certificate for every handshake.
    Require,
}

/// Downstream client mTLS configuration.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct ClientMtlsSpec {
    /// Verification strictness.
    #[serde(default)]
    pub verify_mode: ClientMtlsVerifyMode,
    /// Optional PEM root/intermediate CA bundle used to verify client certificates.
    #[serde(default)]
    pub ca_pem: Option<String>,
}

/// Declarative listener specification consumed by `ListenerManager`.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct ListenerSpec {
    /// Unique listener identifier.
    pub id: ListenerId,
    /// Bind IP address string (e.g. `"0.0.0.0"` or `"::"`).
    pub bind_addr: String,
    /// Bind port.
    pub port: u16,
    /// Listener protocol.
    pub protocol: ListenerProtocol,
    /// Optional hostname filters associated with this listener.
    #[serde(default)]
    pub hostnames: Vec<String>,
    /// TLS handling mode (`Terminate` vs `Passthrough`).
    #[serde(default)]
    pub tls_mode: TlsMode,
    /// Enforce strict post-quantum ML-KEM key exchange.
    #[serde(default)]
    pub pqc_strict: bool,
    /// Optional downstream client mTLS configuration.
    #[serde(default)]
    pub client_mtls: ClientMtlsSpec,
    /// Enable inbound PROXY Protocol v1/v2 parsing on this listener.
    #[serde(default)]
    pub proxy_protocol: bool,
    /// CIDR prefixes allowed to supply PROXY Protocol headers.
    #[serde(default)]
    pub trusted_proxy_cidrs: Vec<String>,
    /// Optional listener-scoped certificate IDs (empty uses the global certificate table).
    #[serde(default)]
    pub cert_ids: Vec<CertId>,
    /// Optional explicit ALPN protocol tokens (empty uses protocol defaults).
    #[serde(default)]
    pub alpn_protocols: Vec<String>,
    /// Gateway-tier default overrides for routes bound to this listener.
    #[serde(default)]
    pub feature_defaults: GatewayFeatureDefaults,
}

/// HTTP path match rule aligned with Kubernetes Gateway API.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(tag = "type", content = "value")]
pub enum PathMatch {
    /// Exact full-path byte match.
    Exact(String),
    /// Segment-boundary path prefix match (`/foo` matches `/foo` and `/foo/bar`, not `/foobar`).
    PathPrefix(String),
    /// Regular expression path match (evaluated via `dredge`).
    RegularExpression(String),
}

/// HTTP header match rule.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct HeaderMatch {
    /// Lowercase header name.
    pub name: String,
    /// Expected value or regex pattern.
    pub value: String,
    /// When `true`, `value` is treated as a regular expression.
    #[serde(default)]
    pub is_regex: bool,
}

/// HTTP query parameter match rule.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct QueryParamMatch {
    /// Query parameter name.
    pub name: String,
    /// Expected value or regex pattern.
    pub value: String,
    /// When `true`, `value` is treated as a regular expression.
    #[serde(default)]
    pub is_regex: bool,
}

/// Combined match predicate for an L7 route rule.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct RouteMatch {
    /// Allowed hostnames (exact, single-label wildcard `*.example.com`, or `*`).
    #[serde(default)]
    pub hostnames: Vec<String>,
    /// Original route hostname precedence ranks parallel to `hostnames` (used for
    /// `GatewayRouteHostnameIntersectionPrecedence`; empty computes rank from `hostnames`).
    #[serde(default)]
    pub host_precedence_ranks: Vec<u32>,
    /// Optional path match condition.
    #[serde(default)]
    pub path: Option<PathMatch>,
    /// Optional HTTP method match (e.g. `"GET"`, `"POST"`).
    #[serde(default)]
    pub method: Option<String>,
    /// Header match conditions (logical AND).
    #[serde(default)]
    pub headers: Vec<HeaderMatch>,
    /// Query parameter match conditions (logical AND).
    #[serde(default)]
    pub query_params: Vec<QueryParamMatch>,
}

/// Computes Gateway API hostname specificity rank (exact > longer wildcard > shorter wildcard >
/// catch-all).
#[must_use]
pub fn hostname_precedence_rank(raw_host: &str) -> u32 {
    let trimmed = raw_host
        .trim()
        .strip_suffix('.')
        .unwrap_or_else(|| raw_host.trim());
    if trimmed.is_empty() || trimmed == "*" {
        0
    } else if trimmed.starts_with("*.") {
        1_000_000 + u32::try_from(trimmed.len()).unwrap_or(0)
    } else {
        2_000_000 + u32::try_from(trimmed.len()).unwrap_or(0)
    }
}

/// Header mutation directives for request/response modifier filters.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct HeaderOp {
    /// Replace or insert `(name, value)` pairs.
    #[serde(default)]
    pub set: Vec<(String, String)>,
    /// Append `(name, value)` pairs.
    #[serde(default)]
    pub add: Vec<(String, String)>,
    /// Remove header names.
    #[serde(default)]
    pub remove: Vec<String>,
}

/// Path rewrite directive for `UrlRewrite` and `RequestRedirect` filters.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", content = "value")]
pub enum PathRewrite {
    /// Replace the entire request path.
    ReplaceFullPath(String),
    /// Replace the matched prefix portion of the request path.
    ReplacePrefixMatch(String),
}

/// CORS policy applied by a `RouteFilter::Cors` filter.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct CorsPolicy {
    /// Allowed `Origin` values (`*` permits all).
    #[serde(default)]
    pub allow_origins: Vec<String>,
    /// Allowed HTTP methods.
    #[serde(default)]
    pub allow_methods: Vec<String>,
    /// Allowed request headers.
    #[serde(default)]
    pub allow_headers: Vec<String>,
    /// Response headers exposed to browser callers.
    #[serde(default)]
    pub expose_headers: Vec<String>,
    /// Emit `Access-Control-Allow-Credentials: true`.
    #[serde(default)]
    pub allow_credentials: bool,
    /// Optional preflight cache duration in seconds.
    #[serde(default)]
    pub max_age_secs: Option<u64>,
}

/// L7 route filter aligned with Kubernetes Gateway API Core/Extended filters.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum RouteFilter {
    /// Mutate outbound request headers before forwarding upstream.
    RequestHeaderModifier(HeaderOp),
    /// Mutate response headers before returning to client.
    ResponseHeaderModifier(HeaderOp),
    /// Rewrite request host and/or path prior to forwarding upstream.
    UrlRewrite {
        /// Optional replacement hostname.
        hostname: Option<String>,
        /// Optional path rewrite rule.
        path: Option<PathRewrite>,
    },
    /// Return an immediate HTTP redirect response.
    RequestRedirect {
        /// Optional redirect scheme (`http` / `https`).
        scheme: Option<String>,
        /// Optional redirect hostname.
        hostname: Option<String>,
        /// Optional path rewrite rule.
        path: Option<PathRewrite>,
        /// Optional redirect port.
        port: Option<u16>,
        /// HTTP redirect status code (e.g. `301`, `302`, `307`, `308`).
        status_code: u16,
    },
    /// Enforce CORS headers and preflight handling.
    Cors(CorsPolicy),
    /// Asynchronously mirror a fraction of requests (per-mille, `0..=1000`) to a shadow pool.
    RequestMirror {
        /// Shadow target upstream pool identifier.
        backend_pool: UpstreamPoolId,
        /// Sampling fraction in parts per thousand (`0..=1000`).
        fraction_per_mille: u32,
    },
}

/// Weighted backend target for canary/blue-green traffic splitting.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WeightedBackendRef {
    /// Target upstream pool identifier.
    pub pool_id: UpstreamPoolId,
    /// Relative scheduling weight (`0` disables selection).
    pub weight: u32,
    /// Optional backend-specific filters.
    #[serde(default)]
    pub filters: Vec<RouteFilter>,
}

/// Per-route timeout settings.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct TimeoutPolicy {
    /// End-to-end request timeout in milliseconds.
    #[serde(default)]
    pub request_ms: Option<u64>,
    /// Per-attempt upstream backend timeout in milliseconds.
    #[serde(default)]
    pub backend_request_ms: Option<u64>,
    /// Idle connection/stream timeout in milliseconds.
    #[serde(default)]
    pub idle_ms: Option<u64>,
}

/// Per-route bounded retry policy.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RetryPolicy {
    /// Maximum total attempts including the initial request (`>= 1`).
    pub max_attempts: u32,
    /// HTTP status codes eligible for retry (e.g. `[502, 503, 504]`).
    #[serde(default)]
    pub retry_on_statuses: Vec<u16>,
    /// Retry on connect or connection-reset errors.
    #[serde(default = "default_true")]
    pub retry_on_connect_error: bool,
    /// Allow retrying non-idempotent methods (`POST`, `PATCH`).
    #[serde(default)]
    pub retry_non_idempotent: bool,
    /// Base backoff delay between retries in milliseconds.
    #[serde(default = "default_backoff_ms")]
    pub backoff_base_ms: u64,
}

impl Default for RetryPolicy {
    fn default() -> Self {
        Self {
            max_attempts: 2,
            retry_on_statuses: vec![502, 503, 504],
            retry_on_connect_error: true,
            retry_non_idempotent: false,
            backoff_base_ms: default_backoff_ms(),
        }
    }
}

/// Session affinity mode for sticky upstream routing.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub enum SessionAffinityPolicy {
    /// Stateless load balancing.
    #[default]
    None,
    /// Sticky cookie affinity.
    Cookie {
        /// Cookie name.
        name: String,
        /// Cookie `Max-Age` in seconds.
        ttl_secs: u64,
    },
    /// Sticky hash based on client IP address.
    ClientIp,
    /// Sticky hash based on a request header value.
    Header(String),
}

/// Explicit upstream transport protocol.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum UpstreamProtocol {
    /// Auto-select based on `tls` flag and ALPN negotiation.
    #[default]
    Auto,
    /// Force HTTP/1.1.
    Http1,
    /// Cleartext HTTP/2 prior knowledge (`h2c`, e.g. in-cluster gRPC Pods).
    H2c,
    /// TLS-encrypted HTTP/2.
    H2Tls,
    /// Forced HTTP/3 (QUIC + `windlord-quinn` `SSCP-PROB`) origin transport.
    #[serde(alias = "http3")]
    H3,
    /// Prefer HTTP/3 over UDP with fast blackhole failback to TCP HTTP/2/HTTP/1.1.
    #[serde(alias = "auto-h3", alias = "autoh3")]
    AutoH3,
    /// Raw L4 TCP stream.
    Tcp,
    /// Raw L4 UDP datagrams.
    Udp,
}

impl UpstreamProtocol {
    #[doc = "Whether the selected transport always uses TLS, even when no custom roots are configured."]
    #[must_use]
    pub const fn requires_tls(self) -> bool {
        matches!(self, Self::H2Tls | Self::H3 | Self::AutoH3)
    }
}

/// Endpoint lifecycle status mapped from Kubernetes `EndpointSlice` conditions.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum EndpointStatus {
    /// Eligible for new connections and requests.
    #[default]
    Ready,
    /// Draining (`terminating && serving`): excluded from new selections while Ready peers exist.
    Draining,
}

/// Load-balancing policy for upstream pools.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum GatewayLbPolicy {
    /// Power-of-two choices with EWMA latency tracking.
    #[default]
    P2cEwma,
    /// Consistent Ketama ring hashing.
    KetamaHash,
    /// Deterministic round-robin.
    RoundRobin,
    /// Least active in-flight connections.
    LeastConn,
}

/// Active health check protocol.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum HealthCheckProtocol {
    /// HTTP probe checking response status codes.
    Http {
        /// Request path.
        path: String,
        /// Accepted HTTP status codes.
        expected_statuses: Vec<u16>,
    },
    /// Raw TCP connect probe.
    Tcp,
    /// Standard gRPC health checking (`grpc.health.v1.Health/Check`).
    Grpc {
        /// Optional gRPC service name (empty string checks overall server health).
        service: String,
    },
}

/// Active health check specification for an upstream pool.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GatewayHealthCheckSpec {
    /// Whether active probing is enabled.
    pub enabled: bool,
    /// Probe protocol definition.
    pub protocol: HealthCheckProtocol,
    /// Probe interval in seconds.
    pub interval_secs: u64,
    /// Per-probe timeout in seconds.
    pub timeout_secs: u64,
    /// Consecutive failures before marking unhealthy.
    pub unhealthy_threshold: u32,
    /// Consecutive successes before marking healthy.
    pub healthy_threshold: u32,
}

impl Default for GatewayHealthCheckSpec {
    fn default() -> Self {
        Self {
            enabled: false,
            protocol: HealthCheckProtocol::Tcp,
            interval_secs: 10,
            timeout_secs: 3,
            unhealthy_threshold: 3,
            healthy_threshold: 2,
        }
    }
}

/// Passive outlier detection settings for automatic endpoint ejection.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OutlierDetectionSpec {
    /// Consecutive 5xx responses triggering ejection (`0` disables).
    pub consecutive_5xx: u32,
    /// Consecutive connect failures triggering ejection (`0` disables).
    pub consecutive_connect_errors: u32,
    /// Base ejection cooldown in seconds.
    pub base_ejection_secs: u64,
    /// Maximum percentage of pool endpoints that may be ejected simultaneously.
    pub max_ejection_percent: u8,
}

/// Single upstream endpoint entry with lifecycle status.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GatewayEndpointSpec {
    /// Socket address (`ip:port` or `host:port`).
    pub addr: String,
    /// Relative scheduling weight (`>= 1`).
    pub weight: u32,
    /// Whether TLS is negotiated to this endpoint.
    pub tls: bool,
    /// Lifecycle status (`Ready` vs `Draining`).
    #[serde(default)]
    pub status: EndpointStatus,
}

/// Complete upstream pool specification in the Gateway IR.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct UpstreamPoolSpec {
    /// Unique upstream pool identifier.
    pub id: UpstreamPoolId,
    /// Backend endpoints.
    pub endpoints: Vec<GatewayEndpointSpec>,
    /// Transport/application protocol.
    #[serde(default)]
    pub protocol: UpstreamProtocol,
    /// Load-balancing algorithm.
    #[serde(default)]
    pub lb_policy: GatewayLbPolicy,
    /// Active health check settings.
    #[serde(default)]
    pub health_check: GatewayHealthCheckSpec,
    /// Optional TLS SNI override sent to upstream.
    #[serde(default)]
    pub origin_sni: Option<String>,
    /// Optional origin client mTLS credentials.
    #[serde(default)]
    pub origin_mtls: Option<EdgeOriginMtls>,
    /// Enforce strict post-quantum ML-KEM key exchange on outbound TLS.
    #[serde(default)]
    pub pqc_strict: bool,
    /// Optional passive outlier detection policy.
    #[serde(default)]
    pub outlier_detection: Option<OutlierDetectionSpec>,
    /// Sticky session affinity policy.
    #[serde(default)]
    pub session_affinity: SessionAffinityPolicy,
    /// Emit outbound PROXY Protocol v2 headers to upstream backends.
    #[serde(default)]
    pub proxy_protocol_v2_outbound: bool,
}

fn default_disabled_cache_policy() -> CachePolicyConfig {
    CachePolicyConfig {
        enabled: false,
        ..CachePolicyConfig::default()
    }
}

/// Per-route feature overrides and subsystem policy bindings.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RouteFeaturePolicy {
    #[doc = "Accepted hostnames and their automatic HTTPS certificate IDs."]
    #[serde(default)]
    pub automatic_https: BTreeMap<String, CertId>,
    /// Route-tier WAF override.
    #[serde(default)]
    pub waf_override: FeatureOverride,
    /// WAF profile binding and runtime rule exemptions.
    #[serde(default)]
    pub waf: SiteWafBinding,
    /// Route-tier L1 cache override.
    #[serde(default)]
    pub cache_l1_override: FeatureOverride,
    /// Route-tier L2 `NVMe` cache override.
    #[serde(default)]
    pub cache_l2_override: FeatureOverride,
    /// HTTP cache policy parameters (defaults to `enabled = false` for `OnDemand` gateways).
    #[serde(default = "default_disabled_cache_policy")]
    pub cache_policy: CachePolicyConfig,
    /// Route-tier Origin Shield override.
    #[serde(default)]
    pub origin_shield_override: FeatureOverride,
    /// Optional Origin Shield pool identifier.
    #[serde(default)]
    pub origin_shield_pool: Option<UpstreamPoolId>,
    /// Pure-Rust Gzip/Brotli compression configuration (disabled by default for Gateway routes).
    #[serde(default = "default_disabled_compression")]
    pub compression: CompressionConfig,
    /// IPv4/IPv6 CIDR access control list.
    #[serde(default)]
    pub acl: IpAclConfig,
    /// Optional GCRA rate limit configuration.
    #[serde(default)]
    pub rate_limit: Option<RateLimitConfig>,
    /// Optional signed URL authentication configuration.
    #[serde(default)]
    pub url_auth: Option<EdgeUrlAuthConfig>,
    /// Legacy/edge `dredge` rewrite/redirect/header rules.
    #[serde(default)]
    pub edge_rules: Vec<EdgeRuleConfig>,
    /// Emit HTTP/3 `Alt-Svc` header on HTTPS H1/H2 responses.
    #[serde(default)]
    pub h3_alt_svc: bool,
}

fn default_disabled_compression() -> CompressionConfig {
    CompressionConfig {
        gzip: false,
        brotli: false,
        min_bytes: 1024,
        level: 5,
    }
}

impl Default for RouteFeaturePolicy {
    fn default() -> Self {
        Self {
            automatic_https: BTreeMap::new(),
            waf_override: FeatureOverride::default(),
            waf: SiteWafBinding::default(),
            cache_l1_override: FeatureOverride::default(),
            cache_l2_override: FeatureOverride::default(),
            cache_policy: default_disabled_cache_policy(),
            origin_shield_override: FeatureOverride::default(),
            origin_shield_pool: None,
            compression: default_disabled_compression(),
            acl: IpAclConfig::default(),
            rate_limit: None,
            url_auth: None,
            edge_rules: Vec::new(),
            h3_alt_svc: false,
        }
    }
}

/// Sentinel backend pool identifier attached when a Gateway API `backendRef` is invalid (unknown
/// kind, missing `ReferenceGrant`, or nonexistent `Service`/port) so the data plane returns `500`.
pub const INVALID_BACKEND_POOL_ID: &str = "__nozdormu_invalid_backend__";

/// Declarative native static directory serving target attached to an [`L7RouteSpec`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StaticDirSpec {
    /// Filesystem root directory from which static assets are served.
    pub root: PathBuf,
    /// Optional URL path prefix stripped on a segment boundary before resolving under `root`.
    #[serde(default)]
    pub strip_prefix: Option<String>,
    /// Serve sibling `.br` / `.gz` pre-compressed assets according to `Accept-Encoding`.
    #[serde(default = "default_true")]
    pub precompressed: bool,
    /// Optional bounded cache budget in bytes (`None` uses the server default of `64 MiB`).
    #[serde(default)]
    pub max_cache_bytes: Option<usize>,
    /// Optional metadata revalidation interval in milliseconds (`None` or `0` revalidates on every
    /// request; e.g. `1000` caches verified disk metadata for 1 second before re-statting).
    #[serde(default)]
    pub revalidate_interval_ms: Option<u64>,
}

/// Compiled L7 HTTP/gRPC route specification.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct L7RouteSpec {
    /// Unique route identifier.
    pub id: RouteId,
    /// Logical site identifier for telemetry and cache scoping.
    pub site_id: SiteId,
    /// Owning Gateway identifier (if attached to a Gateway).
    #[serde(default)]
    pub gateway_id: Option<GatewayId>,
    /// Internal listener bind port this route is scoped to (`None` for global/legacy routes).
    #[serde(default)]
    pub listener_port: Option<u16>,
    /// Kubernetes namespace (or `"default"` / `"standalone"` outside K8s).
    #[serde(default)]
    pub namespace: String,
    /// Route resource name.
    #[serde(default)]
    pub name: String,
    /// Creation timestamp (Unix seconds) used as Gateway API tie-breaker.
    #[serde(default)]
    pub creation_timestamp_unix: i64,
    /// Whether this route originates from a `GRPCRoute`.
    #[serde(default)]
    pub is_grpc: bool,
    /// Route matching rules.
    #[serde(default)]
    pub matches: Vec<RouteMatch>,
    /// Route filters executed on matching traffic.
    #[serde(default)]
    pub filters: Vec<RouteFilter>,
    /// Target upstream backends with weights.
    #[serde(default)]
    pub backends: Vec<WeightedBackendRef>,
    /// Optional native static file directory target (mutually exclusive with `backends`/`module`).
    #[serde(default)]
    pub static_dir: Option<StaticDirSpec>,
    /// Optional registered in-process module name (mutually exclusive with `backends`/`static_dir`).
    #[serde(default)]
    pub module: Option<String>,
    /// Optional timeout policy.
    #[serde(default)]
    pub timeouts: Option<TimeoutPolicy>,
    /// Optional retry policy.
    #[serde(default)]
    pub retry: Option<RetryPolicy>,
    /// Feature toggles and subsystem policies attached to this route.
    #[serde(default)]
    pub policy: RouteFeaturePolicy,
    /// Pre-computed feature bitmask populated by [`GatewaySnapshot::recompute_all_route_flags`].
    #[serde(default)]
    pub flags: RouteFeatureFlags,
}

/// L4 route forwarding mode.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum L4RouteKind {
    /// Raw TCP stream forwarding.
    Tcp,
    /// Non-terminating TLS SNI passthrough.
    TlsPassthrough {
        /// SNI hostnames matched by this passthrough route.
        sni_hostnames: Vec<String>,
    },
    /// Raw UDP datagram forwarding with 5-tuple NAT session tracking.
    Udp,
}

/// L4 route specification (`TCPRoute`, `TLSRoute`, `UDPRoute`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct L4RouteSpec {
    /// Unique route identifier.
    pub id: RouteId,
    /// Listener port this route attaches to.
    pub listener_port: u16,
    /// L4 forwarding kind.
    pub kind: L4RouteKind,
    /// Weighted target upstream pools.
    pub backends: Vec<WeightedBackendRef>,
    /// Optional IP CIDR ACL.
    #[serde(default)]
    pub acl: IpAclConfig,
    /// Optional concurrent connection cap per client IP (`0` = unlimited).
    #[serde(default)]
    pub max_connections_per_ip: u32,
    /// Session idle timeout in seconds (`0` uses engine default).
    #[serde(default)]
    pub idle_timeout_secs: u64,
}

/// Origin Shield deployment topology mode.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum ShieldMode {
    /// Separate dedicated Shield service tier.
    #[default]
    Dedicated,
    /// Self-sharded consistent-hash ring across peer Gateway Pods.
    PeerRing,
}

/// Origin Shield ring configuration.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ShieldRingSpec {
    /// Shield topology mode.
    pub mode: ShieldMode,
    /// Upstream pool representing Shield peers.
    pub pool_id: UpstreamPoolId,
    /// Maximum allowed `x-nozdormu-shield-hop` count.
    #[serde(default = "default_max_shield_hops")]
    pub max_hops: u32,
    /// Local node/Pod endpoint addresses bypassed straight to origin.
    #[serde(default)]
    pub self_endpoints: Vec<String>,
}

/// Embedded `lers-core` automatic HTTPS (`Auto-TLS`) specification.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct AutoTlsSpec {
    #[cfg(feature = "local-automation")]
    #[doc = "Validated local automation plan, never accepted from a remote snapshot."]
    #[serde(skip)]
    pub local: Option<std::sync::Arc<zilliax::gateway::Gateway>>,
    /// Enable automatic ACME issuance and ARI renewal.
    pub enabled: bool,
    /// ACME directory URL (e.g. Let's Encrypt production or staging).
    #[serde(default)]
    pub directory_url: String,
    /// Contact email addresses registered with the ACME account.
    #[serde(default)]
    pub contact_emails: Vec<String>,
    /// Managed domain names.
    #[serde(default)]
    pub domains: Vec<String>,
    #[doc = "Directory holding local certificate state."]
    #[serde(default)]
    pub storage_dir: Option<PathBuf>,
    /// Request post-quantum `ML-DSA` certificates when supported by the ACME CA.
    #[serde(default)]
    pub use_ml_dsa: bool,
}

#[cfg(feature = "local-automation")]
impl AutoTlsSpec {
    #[doc = "Compile a local plan from terminating routes. An explicit domain list is one SAN group.

# Errors
Rejects unauthorized names, ambiguous ownership, invalid challenges and missing listeners."]
    pub fn compile_local<'a>(
        &mut self,
        http: Option<std::net::SocketAddr>,
        https: Option<std::net::SocketAddr>,
        hosts: impl Iterator<Item = &'a String>,
        external: impl Iterator<Item = &'a String>,
    ) -> Result<(), zilliax::Error> {
        use zilliax::{Algorithm, Error, Identity, acme::Config, gateway::Gateway, normalize_name};
        let https = https.ok_or(Error::Policy(
            "automatic TLS requires a terminating HTTPS listener",
        ))?;
        let mut accepted = hosts
            .filter(|name| name.as_str() != "*" && !name.is_empty())
            .map(|host| normalize_name(host))
            .collect::<Result<std::collections::BTreeSet<_>, _>>()?;
        for name in external {
            if name == "*" {
                continue;
            }
            let name = normalize_name(name)?;
            accepted.retain(|host| {
                host != &name
                    && !name.strip_prefix("*.").is_some_and(|suffix| {
                        host.split_once('.').is_some_and(|(_, base)| base == suffix)
                    })
            });
        }
        let mut groups = if self.domains.is_empty() {
            accepted
                .iter()
                .map(|name| Identity::server([name]))
                .collect::<Result<Vec<_>, _>>()?
        } else {
            let group = Identity::server(&self.domains)?;
            if !group.names.is_subset(&accepted) {
                return Err(Error::Policy(
                    "SAN must be an accepted terminating hostname without an external owner",
                ));
            }
            vec![group]
        };
        if groups.is_empty() {
            self.enabled = false;
            return Ok(());
        }
        if self.use_ml_dsa {
            for group in &mut groups {
                group.algorithm = Algorithm::MlDsa65;
            }
        }
        let mut acme = Config::default();
        if !self.directory_url.is_empty() {
            acme.directory.clone_from(&self.directory_url);
        }
        acme.contacts = self
            .contact_emails
            .iter()
            .map(|email| {
                if email.starts_with("mailto:") {
                    email.clone()
                } else {
                    format!("mailto:{email}")
                }
            })
            .collect();
        self.local = Some(std::sync::Arc::new(Gateway::for_listener(
            "standalone",
            http,
            https,
            acme,
            groups,
        )?));
        self.storage_dir
            .get_or_insert_with(|| PathBuf::from(".zilliax"));
        Ok(())
    }
}

#[doc = "Public ACME proofs and HTTPS ports observed by the elected gateway controller."]
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct HttpsProjection {
    #[doc = "Live listener proofs, bounded by their issuer deadlines."]
    #[serde(default)]
    pub proofs: Vec<zilliax::Proof>,
    #[doc = "Verified serving identities and their advertised HTTPS ports."]
    #[serde(default)]
    pub verified: BTreeMap<CertId, u16>,
}

/// Immutable, versioned gateway snapshot pushed by any configuration provider into the data plane.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct GatewaySnapshot {
    #[doc = "Controller-provided HTTPS activation data."]
    #[serde(default)]
    pub https: HttpsProjection,
    /// Monotonic IR generation number.
    pub generation: u64,
    /// Source configuration revision (e.g. K8s resource version hash or CDN revision).
    pub revision: u64,
    /// Global master toggles for optional lazy subsystems.
    #[serde(default)]
    pub features: GlobalFeatureGates,
    /// Desired active listeners.
    #[serde(default)]
    pub listeners: Vec<ListenerSpec>,
    /// L7 HTTP/gRPC routes.
    #[serde(default)]
    pub http_routes: Vec<L7RouteSpec>,
    /// L4 TCP/TLS/UDP routes.
    #[serde(default)]
    pub l4_routes: Vec<L4RouteSpec>,
    /// Upstream backend pools.
    #[serde(default)]
    pub upstreams: Vec<UpstreamPoolSpec>,
    /// TLS certificate bundles.
    #[serde(default)]
    pub certificates: Vec<EdgeCertificateBundle>,
    /// Shared content-addressed WAF profile bundles.
    #[serde(default)]
    pub waf_profiles: Vec<WafProfileConfig>,
    /// Optional Origin Shield ring configuration.
    #[serde(default)]
    pub shield_ring: Option<ShieldRingSpec>,
    /// Optional embedded `lers-core` Auto-TLS configuration.
    #[serde(default)]
    pub auto_tls: Option<AutoTlsSpec>,
    /// Retained cache purge watermarks.
    #[serde(default)]
    pub purge_watermarks: Vec<PurgeRequest>,
}

impl GatewaySnapshot {
    /// Resolves `Global -> Gateway -> Route` toggles for every L7 route and writes its
    /// pre-computed [`RouteFeatureFlags`] bitmask.
    pub fn recompute_all_route_flags(&mut self) {
        self.recompute_all_route_flags_with_waf(|_| false);
    }

    /// Resolves `Global -> Gateway -> Route` toggles for every L7 route, consulting
    /// `is_waf_inbound_only` so strictly inbound-only WAF profiles can unlock the zero-`HeaderMap`
    /// `direct_ingress_h1` fast path.
    #[allow(clippy::too_many_lines)]
    pub fn recompute_all_route_flags_with_waf(
        &mut self,
        mut is_waf_inbound_only: impl FnMut(&nozdormu_proto::WafProfileId) -> bool,
    ) {
        let mut gateway_defaults: HashMap<&str, GatewayFeatureDefaults> =
            HashMap::with_capacity(self.listeners.len());
        for listener in &self.listeners {
            gateway_defaults.insert(listener.id.as_str(), listener.feature_defaults);
        }

        let global = &self.features;
        for route in &mut self.http_routes {
            let gw = route
                .gateway_id
                .as_ref()
                .and_then(|gid| gateway_defaults.get(gid.as_str()))
                .copied()
                .unwrap_or_default();

            let mut flags = RouteFeatureFlags::empty();

            let waf_requested =
                route.policy.waf.mode != WafMode::Off && route.policy.waf.profile_id.is_some();
            let waf_route_ov = match route.policy.waf_override {
                FeatureOverride::Inherit if waf_requested => FeatureOverride::Enabled,
                other => other,
            };
            let waf_on = waf_requested && resolve_three_tier(global.waf, gw.waf, waf_route_ov);
            if waf_on {
                flags = flags.with(RouteFeatureFlags::WAF_ACTIVE);
                if route
                    .policy
                    .waf
                    .profile_id
                    .as_ref()
                    .is_some_and(&mut is_waf_inbound_only)
                {
                    flags = flags.with(RouteFeatureFlags::WAF_INBOUND_ONLY);
                }
            }

            let cache_l1_route_ov = match route.policy.cache_l1_override {
                FeatureOverride::Inherit if route.policy.cache_policy.enabled => {
                    FeatureOverride::Enabled
                }
                other => other,
            };
            let cache_l1_on = resolve_three_tier(global.cache_l1, gw.cache_l1, cache_l1_route_ov);
            if cache_l1_on {
                flags = flags.with(RouteFeatureFlags::CACHE_L1);
            }

            let cache_l2_on = cache_l1_on
                && resolve_three_tier(
                    global.cache_l2_nvme,
                    gw.cache_l2_nvme,
                    route.policy.cache_l2_override,
                );
            if cache_l2_on {
                flags = flags.with(RouteFeatureFlags::CACHE_L2_NVME);
            }

            let shield_available =
                route.policy.origin_shield_pool.is_some() || self.shield_ring.is_some();
            let shield_route_ov = match route.policy.origin_shield_override {
                FeatureOverride::Inherit if route.policy.origin_shield_pool.is_some() => {
                    FeatureOverride::Enabled
                }
                other => other,
            };
            let shield_on = shield_available
                && resolve_three_tier(global.origin_shield, gw.origin_shield, shield_route_ov);
            if shield_on {
                flags = flags.with(RouteFeatureFlags::ORIGIN_SHIELD);
            }

            let compression_on = route.policy.compression.gzip || route.policy.compression.brotli;
            if compression_on {
                flags = flags.with(RouteFeatureFlags::COMPRESSION);
            }

            let acl_active = !route.policy.acl.allow_cidrs.is_empty()
                || !route.policy.acl.deny_cidrs.is_empty()
                || !route.policy.acl.default_allow;
            let gov_on = acl_active
                || route.policy.rate_limit.is_some()
                || route.policy.url_auth.is_some()
                || !route.policy.edge_rules.is_empty();
            if gov_on {
                flags = flags.with(RouteFeatureFlags::GOVERNANCE_ACTIVE);
            }

            let has_filters =
                !route.filters.is_empty() || route.backends.iter().any(|b| !b.filters.is_empty());
            if has_filters {
                flags = flags.with(RouteFeatureFlags::HAS_FILTERS);
            }

            let active_backends = route.backends.iter().filter(|b| b.weight > 0).count();
            if active_backends > 1 {
                flags = flags.with(RouteFeatureFlags::HAS_WEIGHTED_SPLIT);
            }

            if route.timeouts.is_some() || route.retry.is_some() {
                flags = flags.with(RouteFeatureFlags::HAS_RETRY_TIMEOUT);
            }

            if route.is_grpc {
                flags = flags.with(RouteFeatureFlags::IS_GRPC);
            }

            let is_local_target = route.static_dir.is_some() || route.module.is_some();
            let has_invalid_backend = if is_local_target {
                false
            } else {
                route.backends.is_empty()
                    || route
                        .backends
                        .iter()
                        .any(|b| b.weight == 0 || b.pool_id.as_str() == INVALID_BACKEND_POOL_ID)
            };
            let waf_blocks_direct = flags.contains(RouteFeatureFlags::WAF_ACTIVE)
                && !flags.contains(RouteFeatureFlags::WAF_INBOUND_ONLY);
            let direct_ok = route.policy.automatic_https.is_empty()
                && !has_invalid_backend
                && !waf_blocks_direct
                && !flags.contains(RouteFeatureFlags::CACHE_L1)
                && !flags.contains(RouteFeatureFlags::ORIGIN_SHIELD)
                && !flags.contains(RouteFeatureFlags::COMPRESSION)
                && !flags.contains(RouteFeatureFlags::GOVERNANCE_ACTIVE)
                && !flags.contains(RouteFeatureFlags::HAS_FILTERS)
                && !flags.contains(RouteFeatureFlags::HAS_WEIGHTED_SPLIT)
                && !flags.contains(RouteFeatureFlags::HAS_RETRY_TIMEOUT)
                && !flags.contains(RouteFeatureFlags::IS_GRPC);
            if direct_ok {
                flags = flags.with(RouteFeatureFlags::DIRECT_H1_ELIGIBLE);
            }

            route.flags = flags;
        }
    }

    /// Returns `true` if any route in this snapshot requires the WAF subsystem.
    #[must_use]
    pub fn any_waf_active(&self) -> bool {
        self.features.waf.allows_activation()
            && self
                .http_routes
                .iter()
                .any(|r| r.flags.contains(RouteFeatureFlags::WAF_ACTIVE))
    }

    /// Returns `true` if any route requires L1 in-memory caching.
    #[must_use]
    pub fn any_cache_l1_active(&self) -> bool {
        self.features.cache_l1.allows_activation()
            && self
                .http_routes
                .iter()
                .any(|r| r.flags.contains(RouteFeatureFlags::CACHE_L1))
    }

    /// Returns `true` if any route requires L2 `NVMe` caching.
    #[must_use]
    pub fn any_cache_l2_active(&self) -> bool {
        self.features.cache_l1.allows_activation()
            && self.features.cache_l2_nvme.allows_activation()
            && self
                .http_routes
                .iter()
                .any(|r| r.flags.contains(RouteFeatureFlags::CACHE_L2_NVME))
    }

    /// Returns `true` if any route requires Origin Shield routing.
    #[must_use]
    pub fn any_shield_active(&self) -> bool {
        self.features.origin_shield.allows_activation()
            && self
                .http_routes
                .iter()
                .any(|r| r.flags.contains(RouteFeatureFlags::ORIGIN_SHIELD))
    }

    /// Returns `true` if embedded `lers-core` Auto-TLS should be active.
    #[must_use]
    pub fn any_auto_tls_active(&self) -> bool {
        self.features.auto_tls.allows_activation()
            && (self.auto_tls.as_ref().is_some_and(|cfg| cfg.enabled)
                || self
                    .http_routes
                    .iter()
                    .any(|r| !r.policy.automatic_https.is_empty()))
    }

    /// Returns `true` when at least one route is eligible for `direct_ingress_h1`.
    #[must_use]
    pub fn any_direct_h1_eligible(&self) -> bool {
        self.http_routes
            .iter()
            .any(|r| r.flags.contains(RouteFeatureFlags::DIRECT_H1_ELIGIBLE))
    }
}

/// Lightweight incremental event for high-churn Kubernetes `EndpointSlice` updates.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum EndpointDelta {
    /// Replace the endpoint list for an existing upstream pool without rebuilding routes/WAF/certs.
    UpsertPoolEndpoints {
        /// Target upstream pool identifier.
        pool_id: UpstreamPoolId,
        /// Updated endpoints including `Ready` / `Draining` status.
        endpoints: Vec<GatewayEndpointSpec>,
    },
    /// Remove an upstream pool entirely.
    RemovePool(UpstreamPoolId),
    /// Update local node/Pod endpoints used for Peer-Ring Origin Shield self-bypass.
    UpdateSelfEndpoints(Vec<String>),
}

const fn default_true() -> bool {
    true
}

const fn default_backoff_ms() -> u64 {
    25
}

const fn default_max_shield_hops() -> u32 {
    4
}
