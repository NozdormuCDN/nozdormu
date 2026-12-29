//! Edge-plane projection DTOs delivered over the mTLS `WatchHub` stream.
//!
//! These types never carry control-plane [`SealedBlob`](crate::SealedBlob) envelopes or KEK
//! identifiers. Sensitive fields are carried as [`SecretText`] over the mTLS-authenticated
//! channel and re-sealed locally on the edge into `snapshot.enc` using `snapshot.key`.

use serde::{Deserialize, Serialize};

use crate::domain::{
    CachePolicyConfig, CertSource, CompressionConfig, EdgeRuleConfig, HealthCheckConfig,
    IpAclConfig, LbPolicy, PrefetchRequest, PurgeRequest, RateLimitConfig, SiteWafBinding,
    UpstreamEndpoint, UrlAuthMode, WafProfileConfig,
};
use crate::ids::{CertId, Revision, SiteId, TenantId, UpstreamPoolId, WafProfileId};
use crate::secret::SecretText;

#[doc = "Origin trust and optional client identity projected to an authorized Edge."]
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum EdgeOriginMtls {
    #[doc = "Authenticate the server against a custom CA bundle."]
    ServerAuth(String),
    #[doc = "Present a client chain and authenticate the server."]
    Mutual {
        #[doc = "Client leaf and intermediates in PEM format."]
        client_cert_pem: String,
        #[doc = "Matching private key passed over the authenticated control channel."]
        client_key_pem: SecretText,
        #[doc = "Custom server roots. Omission selects public trust."]
        ca_pem: Option<String>,
    },
    #[doc = "Present the client identity bound to this pool and report its deployment."]
    Managed {
        #[doc = "The tenant's authorized client certificate and delivery metadata."]
        certificate: Box<EdgeCertificateBundle>,
        #[doc = "Custom trust for the origin server."]
        ca_pem: Option<String>,
    },
}

/// Edge-ready upstream pool configuration.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EdgeUpstreamPoolConfig {
    /// Unique upstream pool identifier.
    pub id: UpstreamPoolId,
    /// Upstream backend endpoints.
    pub endpoints: Vec<UpstreamEndpoint>,
    /// Load-balancing algorithm.
    pub lb_policy: LbPolicy,
    /// Active health check configuration.
    pub health_check: HealthCheckConfig,
    /// Optional origin TLS SNI override.
    pub origin_sni: Option<String>,
    /// Optional unwrapped origin client mTLS credentials.
    pub origin_mtls: Option<EdgeOriginMtls>,
    /// When `true`, restrict outbound origin TLS handshakes strictly to post-quantum key exchange.
    #[serde(default)]
    pub pqc_strict: bool,
}

/// Edge-ready URL Auth verification configuration with unwrapped HMAC secret.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EdgeUrlAuthConfig {
    /// Identifier of the signing secret.
    pub secret_id: String,
    /// Plaintext HMAC signing key (redacted in `Debug`, zeroized on drop).
    pub secret: SecretText,
    /// Maximum token lifetime in seconds.
    pub ttl_secs: u64,
    /// Query parameter name carrying the signature.
    pub param_name: String,
    /// Signature format and verification mode.
    pub sign_mode: UrlAuthMode,
}

/// Edge-ready CDN site configuration.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EdgeSiteConfig {
    /// Unique site identifier.
    pub id: SiteId,
    /// Owning tenant identifier.
    pub tenant_id: TenantId,
    /// Hostnames matched by this site.
    pub hosts: Vec<String>,
    /// Primary origin upstream pool identifier.
    pub upstream_pool: UpstreamPoolId,
    /// Optional mid-tier Origin Shield upstream pool identifier.
    pub origin_shield: Option<UpstreamPoolId>,
    /// Edge caching policy.
    pub cache_policy: CachePolicyConfig,
    /// Ordered edge request/response rewrite and routing rules.
    pub rules: Vec<EdgeRuleConfig>,
    /// IPv4/IPv6 CIDR access control rules.
    pub acl: IpAclConfig,
    /// Optional GCRA rate limiting configuration.
    pub rate_limit: Option<RateLimitConfig>,
    /// Optional unwrapped URL Auth configuration.
    pub url_auth: Option<EdgeUrlAuthConfig>,
    /// Response compression settings.
    pub compression: CompressionConfig,
    /// Per-site WAF profile binding and exemptions.
    pub waf: SiteWafBinding,
    /// Whether to inject HTTP/3 `Alt-Svc` headers.
    pub h3_alt_svc: bool,
    #[doc = "Accepted automatic HTTPS host bindings."]
    #[serde(default)]
    pub automatic_https: std::collections::BTreeMap<String, CertId>,
}

/// Edge-ready TLS certificate bundle with plaintext PEM private key.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EdgeCertificateBundle {
    /// Unique certificate identifier.
    pub id: CertId,
    /// Owning tenant identifier.
    pub tenant_id: TenantId,
    /// Subject DNS names or IP strings covered by this certificate.
    pub subjects: Vec<String>,
    /// Leaf + intermediate certificate chain in PEM format.
    pub chain_pem: String,
    /// Plaintext private key in PEM format (redacted in `Debug`, zeroized on drop).
    pub key_pem: SecretText,
    /// Certificate `notAfter` timestamp in Unix seconds.
    pub not_after_unix: i64,
    /// Certificate provenance.
    pub source: CertSource,
    #[doc = "Managed deployment scope and activation identity."]
    #[serde(default)]
    pub delivery: Option<crate::CertificateDelivery>,
}

/// Complete consistent cluster configuration snapshot projected for edge nodes.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EdgeClusterSnapshot {
    /// Control-plane revision represented by this snapshot.
    pub revision: Revision,
    /// All active sites.
    pub sites: Vec<EdgeSiteConfig>,
    /// All active upstream pools.
    pub upstreams: Vec<EdgeUpstreamPoolConfig>,
    /// All shared WAF rule profiles.
    pub waf_profiles: Vec<WafProfileConfig>,
    /// All active TLS certificate bundles.
    pub certificates: Vec<EdgeCertificateBundle>,
    /// Active cache purge watermarks retained for offline/restart consistency.
    pub purge_watermarks: Vec<PurgeRequest>,
    /// Cluster-wide node authentication epoch.
    pub node_auth_epoch: u64,
}

/// Epoch-aware edge snapshot used after `D3` `migration_committed` is active.
///
/// Wraps [`EdgeClusterSnapshot`] without altering `O`'s `postcard` wire/storage layout.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EdgeClusterSnapshotV2 {
    /// Base `O`-compatible edge snapshot payload.
    pub snapshot: EdgeClusterSnapshot,
    /// Monotonic control-plane cache epoch (`>= 1` post-migration).
    pub cache_epoch: u64,
    /// Earliest cache epoch whose purge watermarks and L2 caches remain valid to serve.
    pub earliest_valid_cache_epoch: u64,
}

/// Atomic incremental mutation projected to edge nodes.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum EdgeConfigDeltaOp {
    /// Create or replace an edge site configuration.
    UpsertSite(Box<EdgeSiteConfig>),
    /// Remove a site configuration by identifier.
    DeleteSite(SiteId),
    /// Create or replace an upstream pool configuration.
    UpsertUpstream(Box<EdgeUpstreamPoolConfig>),
    /// Remove an upstream pool configuration by identifier.
    DeleteUpstream(UpstreamPoolId),
    /// Create or replace a shared WAF profile bundle.
    UpsertWafProfile(Box<WafProfileConfig>),
    /// Remove a shared WAF profile by identifier.
    DeleteWafProfile(WafProfileId),
    /// Create or replace a TLS certificate bundle.
    UpsertCert(Box<EdgeCertificateBundle>),
    /// Remove a TLS certificate bundle by identifier.
    DeleteCert(CertId),
    /// Apply an O(1) cache purge watermark.
    Purge(PurgeRequest),
    /// Enqueue URLs for background cache warmup prefetching.
    Prefetch(PrefetchRequest),
}

/// A single revision-stamped delta event delivered on the `WatchHub` stream.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EdgeRevisionEvent {
    /// Revision assigned when this mutation committed.
    pub revision: Revision,
    /// Event commit timestamp in Unix milliseconds.
    pub timestamp_ms: u64,
    /// Projected delta operation.
    pub op: EdgeConfigDeltaOp,
}
