//! Control-plane domain models, RBAC roles, and observability DTOs.

use serde::{Deserialize, Serialize};

use crate::ids::{CertId, NodeId, Revision, SiteId, TenantId, UpstreamPoolId, WafProfileId};
use crate::secret::SealedBlob;

/// Multi-tenant RBAC role assigned to a control-plane API token.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
pub enum ApiTokenRole {
    /// Full cluster-wide administrative privileges across all tenants and nodes.
    Admin,
    /// Read/write privileges scoped to a single [`TenantId`].
    TenantOperator,
    /// Read-only privileges scoped to a single [`TenantId`] or cluster-wide when `tenant_id` is `None`.
    #[default]
    ReadOnly,
}

/// Control-plane tenant record.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TenantConfig {
    #[doc = "Administrator-approved issuance and delivery scope."]
    #[serde(default)]
    pub certificates: Option<CertificatePolicy>,
    /// Unique tenant identifier.
    pub id: TenantId,
    /// Human-readable tenant name.
    pub name: String,
    /// Whether sites belonging to this tenant are active.
    pub enabled: bool,
    /// Creation timestamp in Unix milliseconds.
    pub created_at_ms: u64,
}

#[doc = "Tenant certificate authority limits."]
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CertificatePolicy {
    #[doc = "Authorized DNS suffixes and exact IP addresses."]
    pub domains: std::collections::BTreeSet<String>,
    #[doc = "Authorized Edge nodes. Omission assigns all enrolled Edge nodes."]
    #[serde(default)]
    pub targets: Option<std::collections::BTreeSet<String>>,
}

impl CertificatePolicy {
    #[doc = "Check a normalized DNS name, wildcard or IP against the tenant grants."]
    #[must_use]
    pub fn allows(&self, name: &str) -> bool {
        let name = name.strip_prefix("*.").unwrap_or(name);
        self.domains.contains(name)
            || (name.parse::<std::net::IpAddr>().is_err()
                && self.domains.iter().any(|domain| {
                    name.strip_suffix(domain)
                        .is_some_and(|prefix| prefix.ends_with('.'))
                        && domain.parse::<std::net::IpAddr>().is_err()
                }))
    }
}

/// Public summary of a control-plane API token (never exposes the raw secret or hash).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ApiTokenDto {
    /// Unique token identifier.
    pub id: String,
    /// Human-readable token label.
    pub name: String,
    /// RBAC role granted by this token.
    pub role: ApiTokenRole,
    /// Optional tenant scope (`None` for global `Admin` or global `ReadOnly`).
    pub tenant_id: Option<TenantId>,
    /// Creation timestamp in Unix milliseconds.
    pub created_at_ms: u64,
    /// Optional expiration timestamp in Unix milliseconds.
    pub expires_at_ms: Option<u64>,
}

#[doc = "The type of agent permitted to use a node identity."]
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum NodeRole {
    #[doc = "CDN Edge configuration and certificate distribution."]
    #[default]
    Edge,
    #[doc = "Authoritative DNS replication and DNS-01 proofs."]
    Dns,
}

impl std::fmt::Display for NodeRole {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::Edge => "edge",
            Self::Dns => "dns",
        })
    }
}

impl std::str::FromStr for NodeRole {
    type Err = &'static str;

    fn from_str(role: &str) -> Result<Self, Self::Err> {
        match role {
            "edge" => Ok(Self::Edge),
            "dns" => Ok(Self::Dns),
            _ => Err("expected edge or dns"),
        }
    }
}

/// Single-use node enrollment join token metadata.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct JoinTokenInfo {
    #[doc = "The WatchHub stream authorized by this enrollment."]
    #[serde(default)]
    pub role: NodeRole,
    /// Token identifier.
    pub token_id: String,
    /// Optional expected [`NodeId`] bound to this token.
    pub node_id: Option<NodeId>,
    /// Creation timestamp in Unix milliseconds.
    pub created_at_ms: u64,
    /// Expiration timestamp in Unix milliseconds.
    pub expires_at_ms: u64,
    /// Whether this single-use token has already been consumed.
    pub consumed: bool,
}

/// Control-plane representation of a CDN site configuration.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SiteConfig {
    /// Unique site identifier.
    pub id: SiteId,
    /// Owning tenant identifier.
    pub tenant_id: TenantId,
    /// Hostnames matched by this site (exact or wildcard `*.example.com`).
    pub hosts: Vec<String>,
    /// Primary origin upstream pool identifier.
    pub upstream_pool: UpstreamPoolId,
    /// Optional mid-tier Origin Shield upstream pool identifier.
    pub origin_shield: Option<UpstreamPoolId>,
    /// Edge caching policy.
    pub cache_policy: CachePolicyConfig,
    /// Ordered edge request/response rewrite and routing rules.
    pub rules: Vec<EdgeRuleConfig>,
    /// IPv4/IPv6 CIDR allow/deny access control configuration.
    pub acl: IpAclConfig,
    /// Optional GCRA rate limit configuration.
    pub rate_limit: Option<RateLimitConfig>,
    /// Optional signed URL authentication configuration (encrypted at rest).
    pub url_auth: Option<UrlAuthConfig>,
    /// Response compression configuration.
    pub compression: CompressionConfig,
    /// Per-site WAF profile binding and runtime rule exemptions.
    pub waf: SiteWafBinding,
    /// Whether to advertise HTTP/3 via `Alt-Svc` response headers.
    pub h3_alt_svc: bool,
    #[doc = "Accepted automatic HTTPS host bindings."]
    #[serde(default)]
    pub automatic_https: std::collections::BTreeMap<String, CertId>,
}

/// Control-plane representation of an upstream pool.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UpstreamPoolConfig {
    /// Unique upstream pool identifier.
    pub id: UpstreamPoolId,
    /// Owning tenant identifier.
    #[serde(default)]
    pub tenant_id: TenantId,
    /// Upstream backend endpoints.
    pub endpoints: Vec<UpstreamEndpoint>,
    /// Load-balancing algorithm.
    pub lb_policy: LbPolicy,
    /// Active health check configuration.
    pub health_check: HealthCheckConfig,
    /// Optional SNI override sent during origin TLS handshakes.
    pub origin_sni: Option<String>,
    /// Optional origin client mTLS credentials (key sealed at rest).
    pub origin_mtls: Option<EncryptedOriginMtls>,
    /// When `true`, restrict outbound origin TLS handshakes strictly to post-quantum key exchange.
    #[serde(default)]
    pub pqc_strict: bool,
}

/// A single origin or shield endpoint inside an upstream pool.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UpstreamEndpoint {
    /// Socket address (`ip:port` or `host:port`).
    pub addr: String,
    /// Relative scheduling weight (`>= 1`).
    pub weight: u32,
    /// Whether to connect to this endpoint over TLS.
    pub tls: bool,
}

/// Upstream load-balancing strategy.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
pub enum LbPolicy {
    /// Power-of-two-choices with exponentially weighted moving average latency scoring.
    #[default]
    P2cEwma,
    /// Consistent Ketama ring hashing (recommended for Origin Shield pools).
    KetamaHash,
}

/// Active upstream health probing configuration.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HealthCheckConfig {
    /// Whether active health probing is enabled.
    pub enabled: bool,
    /// HTTP request path probed on each endpoint.
    pub path: String,
    /// Probe interval in seconds.
    pub interval_secs: u64,
    /// Per-probe timeout in seconds.
    pub timeout_secs: u64,
    /// Consecutive failures before marking an endpoint unhealthy.
    pub unhealthy_threshold: u32,
    /// Consecutive successes before marking an unhealthy endpoint healthy.
    pub healthy_threshold: u32,
    /// HTTP status codes considered healthy (defaults to `[200]` when empty).
    pub expected_statuses: Vec<u16>,
}

impl Default for HealthCheckConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            path: "/healthz".to_owned(),
            interval_secs: 10,
            timeout_secs: 3,
            unhealthy_threshold: 3,
            healthy_threshold: 2,
            expected_statuses: vec![200],
        }
    }
}

/// Control-plane origin client mTLS bundle with sealed private key.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EncryptedOriginMtls {
    /// Client certificate chain in PEM format.
    pub client_cert_pem: String,
    /// Client private key encrypted with the control-plane KEK.
    pub encrypted_client_key: SealedBlob,
    /// Optional custom root CA bundle in PEM format for verifying the origin certificate.
    pub ca_pem: Option<String>,
}

/// Edge cache policy for a site.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CachePolicyConfig {
    /// Whether caching is enabled for this site.
    pub enabled: bool,
    /// Default fresh TTL in seconds when origin omits explicit cache directives.
    pub default_ttl_secs: u64,
    /// `stale-while-revalidate` grace window in seconds.
    pub swr_secs: u64,
    /// `stale-if-error` grace window in seconds.
    pub sie_secs: u64,
    /// Whether origin `Vary` response headers partition cache variants.
    pub respect_vary: bool,
    /// Additional request header names that always participate in cache variance.
    pub vary_headers: Vec<String>,
    /// Cookie names whose presence bypasses cache lookup and storage.
    pub bypass_cookies: Vec<String>,
    /// Maximum cacheable object payload size in bytes.
    pub max_object_bytes: u64,
}

impl Default for CachePolicyConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            default_ttl_secs: 60,
            swr_secs: 0,
            sie_secs: 0,
            respect_vary: true,
            vary_headers: Vec::new(),
            bypass_cookies: Vec::new(),
            max_object_bytes: 64 * 1024 * 1024,
        }
    }
}

/// A regex-driven edge governance rule evaluated in priority order.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EdgeRuleConfig {
    /// Stable rule identifier (unique within a site).
    pub id: u32,
    /// Evaluation priority (lower values run first).
    pub priority: i32,
    /// Optional exact/wildcard host filter; `None` matches all hosts on the site.
    pub match_host: Option<String>,
    /// Regular expression matched against the request URI path.
    pub path_regex: String,
    /// Whether `path_regex` matching is case-insensitive.
    pub caseless: bool,
    /// Action executed when the rule matches.
    pub action: EdgeRuleAction,
}

/// Action taken when an [`EdgeRuleConfig`] matches a request.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum EdgeRuleAction {
    /// Rewrite the request path using `$0`/`$1`..`$9` regex capture templates.
    RewritePath {
        /// Replacement path template.
        template: String,
    },
    /// Return an immediate HTTP redirect response.
    Redirect {
        /// HTTP status code (e.g. `301`, `302`, `307`, `308`).
        status: u16,
        /// Redirect `Location` template supporting regex captures.
        location_template: String,
    },
    /// Set or overwrite a request header before upstream forwarding.
    SetRequestHeader {
        /// Header name.
        name: String,
        /// Header value.
        value: String,
    },
    /// Set or overwrite a response header returned to the client.
    SetResponseHeader {
        /// Header name.
        name: String,
        /// Header value.
        value: String,
    },
    /// Override the site's default cache TTL for matching requests.
    OverrideCacheTtl {
        /// Override TTL in seconds.
        ttl_secs: u64,
    },
    /// Bypass the edge cache for matching requests.
    BypassCache,
}

/// IPv4/IPv6 CIDR access control configuration.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct IpAclConfig {
    /// CIDR prefixes explicitly permitted.
    pub allow_cidrs: Vec<String>,
    /// CIDR prefixes explicitly denied (evaluated with longest-prefix precedence).
    pub deny_cidrs: Vec<String>,
    /// Fallback action when a client IP matches neither `allow_cidrs` nor `deny_cidrs`.
    pub default_allow: bool,
}

impl Default for IpAclConfig {
    fn default() -> Self {
        Self {
            allow_cidrs: Vec::new(),
            deny_cidrs: Vec::new(),
            default_allow: true,
        }
    }
}

/// Key selector for GCRA rate limiting.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
pub enum RateLimitKey {
    /// Rate limit per client source IP address.
    #[default]
    ClientIp,
    /// Rate limit per normalized value of the named HTTP request header.
    Header(String),
}

/// GCRA rate limiting configuration for a site.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RateLimitConfig {
    /// Sustained allowed request rate per second.
    pub requests_per_sec: u64,
    /// Allowed burst capacity above the steady-state rate.
    pub burst: u64,
    /// Dimension used to bucket incoming requests.
    pub key_by: RateLimitKey,
}

/// Signature encoding mode for URL Auth verification.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
pub enum UrlAuthMode {
    /// Lowercase hexadecimal HMAC-SHA256 signature with expiration timestamp query parameter.
    #[default]
    HmacSha256Hex,
    /// Unpadded URL-safe Base64 HMAC-SHA256 signature with expiration timestamp query parameter.
    HmacSha256Base64Url,
}

/// Control-plane URL Auth configuration (HMAC secret sealed at rest).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UrlAuthConfig {
    /// Identifier of the signing secret (used for rotation/auditing).
    pub secret_id: String,
    /// HMAC signing secret encrypted with the control-plane KEK.
    pub encrypted_secret: SealedBlob,
    /// Maximum allowed token validity window in seconds.
    pub ttl_secs: u64,
    /// Query parameter name carrying the signature token.
    pub param_name: String,
    /// Signature format and verification algorithm.
    pub sign_mode: UrlAuthMode,
}

/// Pure-Rust response compression settings.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CompressionConfig {
    /// Enable Gzip (`flate2` `rust_backend`) compression.
    pub gzip: bool,
    /// Enable Brotli (`brotli`) compression.
    pub brotli: bool,
    /// Minimum response payload length in bytes before compressing.
    pub min_bytes: usize,
    /// Compression quality level.
    pub level: u32,
}

impl Default for CompressionConfig {
    fn default() -> Self {
        Self {
            gzip: true,
            brotli: true,
            min_bytes: 1024,
            level: 5,
        }
    }
}

/// Shared content-addressed WAF rule bundle for `zephrys::MemoryFs`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WafProfileConfig {
    /// Unique profile identifier.
    pub id: WafProfileId,
    /// Optional owning tenant (`None` for cluster-wide shared profiles).
    #[serde(default)]
    pub tenant_id: Option<TenantId>,
    /// SHA-256 digest of the canonical `directives_bundle` contents for cross-site dedup.
    pub content_sha256: [u8; 32],
    /// Virtual filesystem `(path, bytes)` entries (`.conf` / `.data` files).
    pub directives_bundle: Vec<(String, Vec<u8>)>,
}

/// Per-site WAF enforcement mode.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
pub enum WafMode {
    /// WAF inspection disabled for this site.
    #[default]
    Off,
    /// Evaluate WAF rules and emit OCSF audit logs without blocking requests.
    DetectionOnly,
    /// Evaluate WAF rules, block matching traffic, and emit OCSF audit logs.
    On,
}

/// Per-site WAF profile reference and runtime transaction exemptions.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct SiteWafBinding {
    /// Shared WAF profile identifier, if any.
    pub profile_id: Option<WafProfileId>,
    /// Enforcement mode applied per transaction.
    pub mode: WafMode,
    /// Individual rule IDs disabled for this site.
    pub disabled_rule_ids: Vec<u32>,
    /// Inclusive `(start, end)` rule ID ranges disabled for this site.
    pub disabled_rule_ranges: Vec<(u32, u32)>,
    /// Rule tags disabled for this site.
    pub disabled_tags: Vec<String>,
}

/// Provenance of a TLS certificate bundle.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
pub enum CertSource {
    /// Automatically issued and renewed via ACME (`lers`).
    #[default]
    Acme,
    /// Explicitly uploaded by an operator or tenant.
    Custom,
    #[doc = "A privately issued certificate."]
    Private,
}

/// Control-plane TLS certificate bundle with sealed private key.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CertificateBundleDto {
    /// Unique certificate identifier.
    pub id: CertId,
    /// Owning tenant identifier.
    pub tenant_id: TenantId,
    /// Subject DNS names or IP strings covered by this certificate.
    pub subjects: Vec<String>,
    /// Leaf + intermediate certificate chain in PEM format.
    pub chain_pem: String,
    /// Private key encrypted with the control-plane KEK.
    pub encrypted_key: SealedBlob,
    /// Certificate `notAfter` timestamp in Unix seconds.
    pub not_after_unix: i64,
    /// Origin of this certificate bundle.
    pub source: CertSource,
    #[doc = "Managed deployment scope and activation identity."]
    #[serde(default)]
    pub delivery: Option<CertificateDelivery>,
}

#[doc = "Identifies a single rollout and its authorized recipients."]
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CertificateDelivery {
    #[doc = "Issuance operation identifier."]
    pub operation: String,
    #[doc = "Monotonic deployment within a binding."]
    pub deployment: u64,
    #[doc = "Authorized node identifiers."]
    pub targets: std::collections::BTreeSet<String>,
}

/// Target selector for an O(1) edge cache invalidation watermark.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum PurgeKind {
    /// Invalidate a single exact URL.
    ExactUrl(String),
    /// Invalidate all URLs matching a path/URL prefix.
    Prefix(String),
    /// Invalidate all objects tagged with the given `Cache-Tag`.
    CacheTag(String),
    /// Invalidate all cached objects belonging to the site.
    EntireSite,
}

/// Semantics of a cache purge operation.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
pub enum PurgeMode {
    /// Hard-delete matching entries (cannot be served stale).
    #[default]
    Delete,
    /// Mark matching entries stale so conditional revalidation (`304`) or `SWR` applies.
    Expire,
}

/// Cache purge request propagated to edge nodes.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PurgeRequest {
    /// Monotonic or unique purge request identifier.
    pub id: u64,
    /// Target site identifier.
    pub site_id: SiteId,
    /// Selector identifying which cached entries are invalidated.
    pub kind: PurgeKind,
    /// Whether matching entries are deleted or marked expired.
    pub mode: PurgeMode,
    /// Wall-clock issuance timestamp in Unix milliseconds.
    pub issued_at_ms: u64,
}

/// Compatibility alias matching [`PurgeRequest`].
pub type PurgeRule = PurgeRequest;

/// Background cache warmup prefetch request propagated to edge nodes.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PrefetchRequest {
    /// Unique prefetch request identifier.
    pub id: u64,
    /// Target site identifier.
    pub site_id: SiteId,
    /// URLs to warm into edge cache storage.
    pub urls: Vec<String>,
}

/// Aggregated per-site traffic, cache, and security counters reported by an edge node.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct SiteMetricsSummary {
    /// Site identifier.
    pub site_id: SiteId,
    /// Total HTTP/HTTPS/H3 requests handled during the reporting window.
    pub requests_total: u64,
    /// Requests served from L1/L2 edge cache.
    pub cache_hits: u64,
    /// Requests that missed edge cache and fetched from origin.
    pub cache_misses: u64,
    /// Requests revalidated via conditional `304 Not Modified`.
    pub cache_revalidated: u64,
    /// Total ingress request bytes.
    pub bytes_in: u64,
    /// Total egress response bytes.
    pub bytes_out: u64,
    /// Count of `2xx` responses.
    pub status_2xx: u64,
    /// Count of `3xx` responses.
    pub status_3xx: u64,
    /// Count of `4xx` responses.
    pub status_4xx: u64,
    /// Count of `5xx` responses.
    pub status_5xx: u64,
    /// Requests blocked by WAF.
    pub waf_blocked: u64,
    /// Requests flagged by WAF in `DetectionOnly` mode.
    pub waf_detected: u64,
    /// Requests rejected by GCRA rate limiting.
    pub rate_limited: u64,
    /// Requests denied by IP CIDR ACL.
    pub acl_denied: u64,
}

/// Live status summary of an enrolled edge node tracked by the control plane.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NodeStatusDto {
    #[doc = "The WatchHub stream authorized by this enrollment."]
    #[serde(default)]
    pub role: NodeRole,
    /// Enrolled node identifier.
    pub node_id: NodeId,
    /// Latest configuration revision applied by the node.
    pub applied_rev: Revision,
    /// Edge process uptime in seconds.
    pub uptime_secs: u64,
    /// Active downstream connections on the node.
    pub active_conns: u64,
    /// Timestamp of the last received heartbeat or frame in Unix milliseconds.
    pub last_seen_ms: u64,
    /// Whether the node currently maintains an active `WatchHub` H2 stream.
    pub connected: bool,
    /// Optional leaf mTLS certificate expiration in Unix seconds.
    pub cert_not_after_unix: Option<i64>,
    #[doc = "SHA-256 of the active node certificate after authenticated registration."]
    #[serde(default)]
    pub certificate_fingerprint: Option<String>,
    #[doc = "Whether a manual rotation still needs a verified replacement stream."]
    #[serde(default)]
    pub renewal_requested: bool,
    #[doc = "The registered credential has been withdrawn and requires a new bound enrollment."]
    #[serde(default)]
    pub certificate_revoked: bool,
    /// Capabilities advertised by the edge node in `Hello`.
    pub capabilities: Vec<String>,
}
