//! Control-plane REST API request, response, error, and query DTOs shared between
//! `nozdormu-cli` and the Farsight unified control plane.

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

use crate::{
    ApiTokenDto, ApiTokenRole, CachePolicyConfig, CertId, CertSource, CertificatePolicy,
    CompressionConfig, DnsRecordData, DnsRecordId, DnsZoneConfig, DnsZoneId, EdgeRuleConfig,
    GslbEndpoint, GslbPoolId, HealthCheckConfig, IpAclConfig, JoinTokenInfo, LbPolicy, NodeId,
    NodeRole, PrefetchRequest, PurgeKind, PurgeMode, PurgeRequest, RateLimitConfig, Revision,
    SecretText, SiteConfig, SiteId, SiteMetricsSummary, SiteWafBinding, TenantId, UpstreamEndpoint,
    UpstreamPoolId, UrlAuthMode, WafProfileId,
};

const fn default_true() -> bool {
    true
}

/// JSON body returned for control-plane API error responses.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ApiErrorBody {
    /// Machine-readable error code.
    pub code: String,
    /// Human-readable error message.
    pub error: String,
}

/// Per-site automatic HTTPS preference.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum SiteHttps {
    /// Use tenant trust even for a publicly routable DNS name.
    Private,
    /// Select trust by hostname when enabled.
    #[serde(untagged)]
    Enabled(bool),
}

/// A tenant-authorized operation on one certificate binding.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "action", rename_all = "kebab-case", deny_unknown_fields)]
pub enum CertificateAction {
    /// Enqueue at most one renewal for the given caller request.
    Renew {
        /// Stable retry identity.
        request_id: String,
    },
    /// Exclude a version immediately and request issuer revocation.
    Revoke {
        /// SHA-256 of the leaf DER.
        fingerprint: String,
    },
    /// Republish an eligible prior version.
    Rollback,
    /// Supply a missing new-order receipt for the suspended operation.
    Resolve {
        /// Original operation identifier.
        operation: String,
        /// Issuer order URL.
        order_url: String,
    },
    /// Accept custody of an ACME identity with verified provenance.
    Adopt {
        /// Expected SHA-256 of the existing leaf DER.
        fingerprint: String,
        /// Proof type for subsequent orders.
        #[serde(default)]
        challenge: zilliax::Challenge,
        /// Previously registered account algorithm.
        #[serde(default)]
        account_key_algorithm: Option<String>,
    },
}

/// Committed issuance and rollout counters for a single certificate binding.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct CertificateActivity {
    /// Accepted ACME orders with a saved issuer URL.
    pub orders: u64,
    /// Successful claims of scheduled work.
    pub claims: u64,
    /// Total milliseconds from scheduled availability to claim.
    pub queue_delay_ms: u64,
    /// Claims resuming a pending operation or following a failure.
    pub retries: u64,
    /// Deployments with a fresh observation from the last outstanding recipient.
    pub deliveries: u64,
    /// Total milliseconds from publication to the final observation.
    pub delivery_lag_ms: u64,
}

/// Health probe response returned by `GET /healthz`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HealthResponse {
    /// Service status string (`"ok"`).
    pub status: String,
    /// Current committed configuration revision.
    pub revision: Revision,
}

/// Request body for `POST /api/v1/tenants`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UpsertTenantRequest {
    /// Administrator-approved certificate domains and recipients.
    #[serde(default)]
    pub certificates: Option<CertificatePolicy>,
    /// Unique tenant identifier.
    pub id: TenantId,
    /// Human-readable tenant name.
    pub name: String,
    /// Whether sites owned by this tenant are enabled (defaults to `true`).
    #[serde(default = "default_true")]
    pub enabled: bool,
}

/// Response body returned when deleting a non-revisioned resource.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeleteResponse {
    /// Whether the resource existed and was removed or revoked.
    pub deleted: bool,
    /// Identifier of the target resource.
    pub id: String,
}

/// Response body returned when deleting a revisioned resource.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeleteRevisionResponse {
    /// Whether the resource existed and was deleted.
    pub deleted: bool,
    /// Identifier of the target resource.
    pub id: String,
    /// Committed configuration revision when `deleted` is `true`.
    pub revision: Option<Revision>,
}

/// Request body for `POST /api/v1/tokens`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CreateTokenRequest {
    /// Human-readable token label.
    pub name: String,
    /// RBAC role granted to this token.
    pub role: ApiTokenRole,
    /// Optional tenant scope (required for `TenantOperator`).
    #[serde(default)]
    pub tenant_id: Option<TenantId>,
    /// Optional token lifetime in seconds from creation time.
    #[serde(default)]
    pub ttl_secs: Option<u64>,
}

/// Response body for `POST /api/v1/tokens`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CreateTokenResponse {
    /// Stored token metadata (never includes secret material).
    pub token: ApiTokenDto,
    /// Newly generated bearer token secret (shown once at creation).
    pub raw_token: SecretText,
}

/// Plaintext URL authentication input sealed at rest by the control plane.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UrlAuthInput {
    /// Signing secret identifier.
    pub secret_id: String,
    /// Plaintext HMAC signing key.
    pub secret: SecretText,
    /// Maximum token lifetime in seconds.
    pub ttl_secs: u64,
    /// Query parameter name carrying the signature.
    pub param_name: String,
    /// Signature format and verification algorithm.
    #[serde(default)]
    pub sign_mode: UrlAuthMode,
}

/// Public URL authentication metadata returned by site read endpoints.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UrlAuthSummary {
    /// Signing secret identifier.
    pub secret_id: String,
    /// Maximum token lifetime in seconds.
    pub ttl_secs: u64,
    /// Query parameter name carrying the signature.
    pub param_name: String,
    /// Signature format and verification algorithm.
    pub sign_mode: UrlAuthMode,
    /// Always `true` when configured (raw secret and sealed ciphertext are withheld).
    pub has_secret: bool,
}

/// Request body for `POST /api/v1/sites`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SiteUpsertRequest {
    /// Enable automatic bindings, explicitly select private trust, or opt out.
    #[serde(default)]
    pub automatic_https: Option<SiteHttps>,
    /// Unique site identifier.
    pub id: SiteId,
    /// Owning tenant identifier (defaults to caller tenant for `TenantOperator`).
    #[serde(default)]
    pub tenant_id: Option<TenantId>,
    /// Hostnames matched by this site.
    pub hosts: Vec<String>,
    /// Primary origin upstream pool identifier.
    pub upstream_pool: UpstreamPoolId,
    /// Optional Origin Shield upstream pool identifier.
    #[serde(default)]
    pub origin_shield: Option<UpstreamPoolId>,
    /// Edge cache policy.
    #[serde(default)]
    pub cache_policy: CachePolicyConfig,
    /// Ordered edge governance rules.
    #[serde(default)]
    pub rules: Vec<EdgeRuleConfig>,
    /// IP CIDR access control rules.
    #[serde(default)]
    pub acl: IpAclConfig,
    /// Optional GCRA rate limit configuration.
    #[serde(default)]
    pub rate_limit: Option<RateLimitConfig>,
    /// Optional URL authentication configuration (sealed with control-plane KEK).
    #[serde(default)]
    pub url_auth: Option<UrlAuthInput>,
    /// Response compression configuration.
    #[serde(default)]
    pub compression: CompressionConfig,
    /// Per-site WAF profile binding and exemptions.
    #[serde(default)]
    pub waf: SiteWafBinding,
    /// Whether to advertise HTTP/3 via `Alt-Svc`.
    #[serde(default)]
    pub h3_alt_svc: bool,
}

/// Public site representation returned by `GET` and `POST /api/v1/sites`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SiteResponse {
    /// Accepted names and their certificate status identifiers.
    pub automatic_https: BTreeMap<String, CertId>,
    /// Unique site identifier.
    pub id: SiteId,
    /// Owning tenant identifier.
    pub tenant_id: TenantId,
    /// Hostnames matched by this site.
    pub hosts: Vec<String>,
    /// Primary origin upstream pool identifier.
    pub upstream_pool: UpstreamPoolId,
    /// Optional Origin Shield upstream pool identifier.
    pub origin_shield: Option<UpstreamPoolId>,
    /// Edge cache policy.
    pub cache_policy: CachePolicyConfig,
    /// Ordered edge governance rules.
    pub rules: Vec<EdgeRuleConfig>,
    /// IP CIDR access control rules.
    pub acl: IpAclConfig,
    /// Optional GCRA rate limit configuration.
    pub rate_limit: Option<RateLimitConfig>,
    /// Public URL authentication metadata (without secret material).
    pub url_auth: Option<UrlAuthSummary>,
    /// Response compression configuration.
    pub compression: CompressionConfig,
    /// Per-site WAF profile binding and exemptions.
    pub waf: SiteWafBinding,
    /// Whether to advertise HTTP/3 via `Alt-Svc`.
    pub h3_alt_svc: bool,
}

impl From<&SiteConfig> for SiteResponse {
    fn from(site: &SiteConfig) -> Self {
        Self {
            automatic_https: site.automatic_https.clone(),
            id: site.id.clone(),
            tenant_id: site.tenant_id.clone(),
            hosts: site.hosts.clone(),
            upstream_pool: site.upstream_pool.clone(),
            origin_shield: site.origin_shield.clone(),
            cache_policy: site.cache_policy.clone(),
            rules: site.rules.clone(),
            acl: site.acl.clone(),
            rate_limit: site.rate_limit.clone(),
            url_auth: site.url_auth.as_ref().map(|u| UrlAuthSummary {
                secret_id: u.secret_id.clone(),
                ttl_secs: u.ttl_secs,
                param_name: u.param_name.clone(),
                sign_mode: u.sign_mode,
                has_secret: true,
            }),
            compression: site.compression.clone(),
            waf: site.waf.clone(),
            h3_alt_svc: site.h3_alt_svc,
        }
    }
}

/// Issuer selected for a controller-owned upstream client.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum OriginIssuer {
    /// Use the tenant's dedicated client authority.
    Private,
}

/// Authentication for TLS connections to the upstream pool.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(untagged, deny_unknown_fields)]
pub enum OriginMtlsInput {
    /// Create or reuse a managed client for this pool.
    Managed {
        /// Authority for mutual TLS.
        issuer: OriginIssuer,
        /// Request an explicit handoff from a supplied client credential.
        #[serde(default)]
        takeover: bool,
        /// Custom trust for the origin server.
        ca_pem: Option<String>,
    },
    /// Provide a client identity managed by an external issuer.
    External {
        /// Client leaf and intermediate certificates in PEM format.
        client_cert_pem: String,
        /// Matching private key, sealed at ingestion.
        client_key_pem: SecretText,
        /// Custom trust for the upstream server.
        ca_pem: Option<String>,
    },
    /// Verify a private server without sending a client identity.
    ServerAuth {
        /// PEM roots for the upstream server.
        ca_pem: String,
    },
}

/// Public origin client mTLS metadata returned by upstream read endpoints.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OriginMtlsSummary {
    /// Use this id with the certificate status and operation endpoints.
    pub managed: Option<CertId>,
    /// Client certificate chain when the origin requests mutual TLS.
    pub client_cert_pem: Option<String>,
    /// Optional custom root CA bundle in PEM format.
    pub ca_pem: Option<String>,
    /// Always `true` when client mTLS key is stored.
    pub has_client_key: bool,
}

/// Request body for `POST /api/v1/upstreams`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UpstreamPoolUpsertRequest {
    /// Unique upstream pool identifier.
    pub id: UpstreamPoolId,
    /// Owning tenant identifier (defaults to caller tenant for `TenantOperator`).
    #[serde(default)]
    pub tenant_id: Option<TenantId>,
    /// Upstream backend endpoints.
    pub endpoints: Vec<UpstreamEndpoint>,
    /// Load-balancing algorithm.
    #[serde(default)]
    pub lb_policy: LbPolicy,
    /// Active health check configuration.
    #[serde(default)]
    pub health_check: HealthCheckConfig,
    /// Optional SNI override sent during origin TLS handshakes.
    #[serde(default)]
    pub origin_sni: Option<String>,
    /// Optional origin client mTLS credentials (key sealed with control-plane KEK).
    #[serde(default)]
    pub origin_mtls: Option<OriginMtlsInput>,
    /// When `true`, restrict outbound origin TLS handshakes strictly to post-quantum key exchange.
    #[serde(default)]
    pub pqc_strict: bool,
}

/// Public upstream pool representation returned by `GET` and `POST /api/v1/upstreams`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UpstreamPoolResponse {
    /// Unique upstream pool identifier.
    pub id: UpstreamPoolId,
    /// Owning tenant identifier.
    pub tenant_id: TenantId,
    /// Upstream backend endpoints.
    pub endpoints: Vec<UpstreamEndpoint>,
    /// Load-balancing algorithm.
    pub lb_policy: LbPolicy,
    /// Active health check configuration.
    pub health_check: HealthCheckConfig,
    /// Optional SNI override sent during origin TLS handshakes.
    pub origin_sni: Option<String>,
    /// Public origin client mTLS metadata (without private key).
    pub origin_mtls: Option<OriginMtlsSummary>,
    /// When `true`, outbound origin TLS handshakes are restricted strictly to post-quantum key exchange.
    #[serde(default)]
    pub pqc_strict: bool,
}

/// Request body for `POST /api/v1/waf-profiles`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WafProfileUpsertRequest {
    /// Unique WAF profile identifier.
    pub id: WafProfileId,
    /// Optional owning tenant (`None` creates a cluster-wide profile, `Admin`-only).
    #[serde(default)]
    pub tenant_id: Option<TenantId>,
    /// Optional explicit SHA-256 digest; computed canonically from `directives_bundle` when omitted.
    #[serde(default)]
    pub content_sha256: Option<[u8; 32]>,
    /// Virtual filesystem `(path, bytes)` entries (`.conf` / `.data` files).
    pub directives_bundle: Vec<(String, Vec<u8>)>,
}

/// Generic response wrapper pairing an upserted resource with its committed revision.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UpsertRevisionResponse<T> {
    /// Committed configuration revision.
    pub revision: Revision,
    /// Upserted resource representation.
    pub item: T,
}

/// Public certificate summary returned by certificate endpoints (never includes key material).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CertSummaryDto {
    /// Unique certificate identifier.
    pub id: CertId,
    /// Owning tenant identifier.
    pub tenant_id: TenantId,
    /// Subject DNS names or IP strings covered by this certificate.
    pub subjects: Vec<String>,
    /// Leaf + intermediate certificate chain in PEM format.
    pub chain_pem: String,
    /// Certificate `notAfter` timestamp in Unix seconds.
    pub not_after_unix: i64,
    /// Provenance (`Acme` or `Custom`).
    pub source: CertSource,
    /// Detected leaf certificate key algorithm label (e.g. `"ml-dsa-65"`, `"ec-p256"`, `"rsa2048"`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub key_algorithm: Option<String>,
}

/// Request body for `POST /api/v1/certs/issue`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct IssueCertRequest {
    /// Use tenant trust for every subject, including public DNS names.
    #[serde(default)]
    pub private: bool,
    /// Owning tenant identifier (defaults to caller tenant for `TenantOperator`).
    #[serde(default)]
    pub tenant_id: Option<TenantId>,
    /// Optional certificate identifier (auto-generated when omitted).
    #[serde(default)]
    pub cert_id: Option<CertId>,
    /// Subject DNS names or IP address strings to include in the certificate.
    pub subjects: Vec<String>,
    /// Optional ACME directory URL override (defaults to server configuration).
    #[serde(default)]
    pub directory_url: Option<String>,
    /// Challenge type (`"http-01"`, `"tls-alpn-01"`, or `"dns-01"`, defaults to `"http-01"`).
    #[serde(default)]
    pub challenge_type: Option<String>,
    /// Optional certificate key algorithm (e.g. `"ml-dsa-65"`, `"ec-p384"`, `"rsa2048"`).
    #[serde(default)]
    pub key_algorithm: Option<String>,
    /// Optional ACME account key algorithm (e.g. `"ml-dsa-65"`, `"ec-p256"`).
    #[serde(default)]
    pub account_key_algorithm: Option<String>,
}

/// Request body for `POST /api/v1/certs/upload`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UploadCertRequest {
    /// Owning tenant identifier (defaults to caller tenant for `TenantOperator`).
    #[serde(default)]
    pub tenant_id: Option<TenantId>,
    /// Optional certificate identifier (auto-generated when omitted).
    #[serde(default)]
    pub cert_id: Option<CertId>,
    /// Optional subject override list (extracted from leaf X.509 SANs/CN when empty).
    #[serde(default)]
    pub subjects: Vec<String>,
    /// Certificate chain in PEM format.
    pub chain_pem: String,
    /// Plaintext private key in PEM format (validated and sealed with control-plane KEK).
    pub key_pem: SecretText,
}

/// Response body returned by `POST /api/v1/certs/issue` and `POST /api/v1/certs/upload`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CertMutationResponse {
    /// Committed configuration revision.
    pub revision: Revision,
    /// Public metadata of the stored certificate.
    pub certificate: CertSummaryDto,
}

/// Request body for `POST /api/v1/purge`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PurgeApiRequest {
    /// Target site identifier.
    pub site_id: SiteId,
    /// Selector identifying cached entries to invalidate.
    pub kind: PurgeKind,
    /// Whether matching entries are deleted or marked expired.
    #[serde(default)]
    pub mode: PurgeMode,
}

/// Response body for `POST /api/v1/purge`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PurgeApiResponse {
    /// Committed configuration revision.
    pub revision: Revision,
    /// Recorded purge request.
    pub purge: PurgeRequest,
}

/// Request body for `POST /api/v1/prefetch`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PrefetchApiRequest {
    /// Target site identifier.
    pub site_id: SiteId,
    /// URLs to warm into edge caches.
    pub urls: Vec<String>,
}

/// Response body for `POST /api/v1/prefetch`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PrefetchApiResponse {
    /// Committed configuration revision.
    pub revision: Revision,
    /// Recorded prefetch request.
    pub prefetch: PrefetchRequest,
}

/// Request body for `POST /api/v1/nodes/join-tokens`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CreateJoinTokenRequest {
    /// The WatchHub stream authorized by this enrollment.
    #[serde(default)]
    pub role: NodeRole,
    /// Optional expected `NodeId` bound to this single-use token.
    #[serde(default)]
    pub node_id: Option<NodeId>,
    /// Token lifetime in seconds (defaults to `3600`).
    #[serde(default)]
    pub ttl_secs: Option<u64>,
}

/// Response body for `POST /api/v1/nodes/join-tokens`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CreateJoinTokenResponse {
    /// Public join token metadata.
    pub info: JoinTokenInfo,
    /// Single-use raw join token secret (shown once).
    pub join_token: SecretText,
}

/// Response body for `POST /api/v1/nodes/{id}/renew-cert`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RenewNodeCertResponse {
    /// Enrolled node identifier.
    pub node_id: NodeId,
    /// The rotation is durable and awaits the replacement connection.
    pub renewal_requested: bool,
}

/// WAF audit log entry returned by `GET /api/v1/audit/waf`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WafAuditEventDto {
    /// Edge node identifier that emitted the event.
    pub node_id: NodeId,
    /// Control-plane reception timestamp in Unix milliseconds.
    pub received_at_ms: u64,
    /// Parsed OCSF `class_uid: 4002` JSON event payload.
    pub event: serde_json::Value,
}

/// Response body returned by `GET /api/v1/metrics/summary`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MetricsSummaryResponse {
    /// Aggregated per-site traffic, cache, and security summaries.
    pub sites: Vec<SiteMetricsSummary>,
}

/// Optional `tenant_id` query filter.
#[derive(Debug, Clone, Default, Deserialize)]
pub struct TenantFilterQuery {
    /// Filter results to the specified tenant identifier.
    pub tenant_id: Option<TenantId>,
}

/// Optional `site_id` query filter for metrics.
#[derive(Debug, Clone, Default, Deserialize)]
pub struct MetricsQuery {
    /// Filter metrics to the specified site identifier.
    pub site_id: Option<SiteId>,
}

/// Query parameters for `GET /api/v1/audit/waf`.
#[derive(Debug, Clone, Default, Deserialize)]
pub struct WafAuditQuery {
    /// Filter audit events by site identifier.
    pub site_id: Option<SiteId>,
    /// Filter audit events by edge node identifier.
    pub node_id: Option<NodeId>,
    /// Maximum number of events returned (defaults to `100`).
    pub limit: Option<usize>,
}

const fn default_soa_serial() -> u32 {
    1
}

const fn default_refresh_secs() -> u32 {
    3600
}

const fn default_retry_secs() -> u32 {
    600
}

const fn default_expire_secs() -> u32 {
    86_400
}

const fn default_minimum_ttl_secs() -> u32 {
    60
}

const fn default_record_ttl() -> u32 {
    300
}

const fn default_gslb_max_answers() -> usize {
    2
}

const fn default_gslb_ttl_secs() -> u32 {
    30
}

const fn default_gslb_overload_bps() -> u32 {
    9000
}

const fn default_gslb_error_5xx_bps() -> u32 {
    1000
}

/// Request body for `POST /api/v1/dns/zones`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DnsZoneUpsertRequest {
    /// Unique authoritative zone identifier.
    pub id: DnsZoneId,
    /// Owning tenant identifier (defaults to caller tenant for `TenantOperator`).
    #[serde(default)]
    pub tenant_id: Option<TenantId>,
    /// Zone origin domain name (e.g. `"example.com"`).
    pub origin: String,
    /// Primary authoritative nameserver hostname for `SOA` `MNAME`.
    pub primary_ns: String,
    /// Administrator mailbox in DNS `RNAME` format for `SOA`.
    pub admin_mbox: String,
    /// `SOA` serial number.
    #[serde(default = "default_soa_serial")]
    pub soa_serial: u32,
    /// `SOA` refresh interval in seconds.
    #[serde(default = "default_refresh_secs")]
    pub refresh_secs: u32,
    /// `SOA` retry interval in seconds.
    #[serde(default = "default_retry_secs")]
    pub retry_secs: u32,
    /// `SOA` expire limit in seconds.
    #[serde(default = "default_expire_secs")]
    pub expire_secs: u32,
    /// `SOA` minimum / negative caching TTL in seconds.
    #[serde(default = "default_minimum_ttl_secs")]
    pub minimum_ttl_secs: u32,
    /// Authoritative `NS` target hostnames synthesized at the zone apex.
    #[serde(default)]
    pub ns_records: Vec<String>,
    /// Whether online `DNSSEC` signing is enabled for this zone.
    #[serde(default)]
    pub dnssec_enabled: bool,
    /// Whether this zone is actively served (defaults to `true`).
    #[serde(default = "default_true")]
    pub enabled: bool,
}

/// Request body for `POST /api/v1/dns/zones/{zone_id}/records`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DnsRecordUpsertRequest {
    /// Unique DNS record identifier.
    pub id: DnsRecordId,
    /// Owning tenant identifier (defaults to zone tenant / caller tenant).
    #[serde(default)]
    pub tenant_id: Option<TenantId>,
    /// Owner name (`"@"`, `"*"`, relative label such as `"www"`, or FQDN).
    pub name: String,
    /// Record TTL in seconds (defaults to `300`).
    #[serde(default = "default_record_ttl")]
    pub ttl: u32,
    /// Optional geo-view tag for split-horizon / routing override selection.
    #[serde(default)]
    pub geo_view: Option<String>,
    /// Optional client ASN filter list; empty matches any ASN.
    #[serde(default)]
    pub asn_filter: Vec<u32>,
    /// Whether this record is active (defaults to `true`).
    #[serde(default = "default_true")]
    pub enabled: bool,
    /// Typed resource record payload.
    pub data: DnsRecordData,
}

/// Optional request body for `POST /api/v1/dns/zones/{zone_id}/dnssec/enable`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct EnableDnssecRequest {
    /// When `true`, generate and activate a fresh `KSK` + `ZSK` pair even if keys already exist.
    #[serde(default)]
    pub rotate: bool,
}

/// Public `DS` (`Digest Type 2` SHA-256) delegation signer representation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DnssecDsRecordDto {
    /// Canonical key identifier (`"{zone_id}:ksk:{key_tag}"`).
    pub key_id: String,
    /// RFC 4034 key tag.
    pub key_tag: u16,
    /// DNSSEC algorithm number (`13` for `ECDSAP256SHA256`).
    pub algorithm: u8,
    /// Digest type (`2` for `SHA-256`).
    pub digest_type: u8,
    /// Lowercase hex-encoded SHA-256 digest.
    pub digest_hex: String,
    /// Standard zone-file `DS` `RDATA` text (`"<key_tag> 13 2 <digest_hex>"`).
    pub ds_rdata_text: String,
}

/// Response body returned by `POST /api/v1/dns/zones/{zone_id}/dnssec/enable`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EnableDnssecResponse {
    /// Latest committed DNS revision.
    pub revision: Revision,
    /// Updated authoritative zone configuration (`dnssec_enabled = true`).
    pub zone: DnsZoneConfig,
    /// Delegation signer (`DS`) records for parent-zone publication.
    pub ds_records: Vec<DnssecDsRecordDto>,
    /// Key identifiers stored for this zone (`KSK` and `ZSK`).
    pub key_ids: Vec<String>,
}

/// Response body returned by `GET /api/v1/dns/zones/{zone_id}/dnssec/ds`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ZoneDnssecDsResponse {
    /// Authoritative zone identifier.
    pub zone_id: DnsZoneId,
    /// Normalized zone origin.
    pub origin: String,
    /// Whether `DNSSEC` is currently enabled on this zone.
    pub dnssec_enabled: bool,
    /// Delegation signer (`DS`) records for active `KSK`s.
    pub ds_records: Vec<DnssecDsRecordDto>,
}

/// Request body for `POST /api/v1/gslb/pools`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GslbPoolUpsertRequest {
    /// Unique `GSLB` pool identifier.
    pub id: GslbPoolId,
    /// Owning tenant identifier (defaults to caller tenant for `TenantOperator`).
    #[serde(default)]
    pub tenant_id: Option<TenantId>,
    /// Candidate VIP endpoints in this pool.
    pub endpoints: Vec<GslbEndpoint>,
    /// Optional fallback pool identifier used when all primary endpoints are unhealthy.
    #[serde(default)]
    pub backup_pool_id: Option<GslbPoolId>,
    /// Maximum number of answers returned per DNS response (defaults to `2`).
    #[serde(default = "default_gslb_max_answers")]
    pub max_answers: usize,
    /// Answer TTL in seconds when healthy (defaults to `30`).
    #[serde(default = "default_gslb_ttl_secs")]
    pub ttl_secs: u32,
    /// Capacity utilization circuit-breaker threshold in basis points (defaults to `9000`).
    #[serde(default = "default_gslb_overload_bps")]
    pub overload_threshold_bps: u32,
    /// `5xx` error-rate circuit-breaker threshold in basis points (defaults to `1000`).
    #[serde(default = "default_gslb_error_5xx_bps")]
    pub error_5xx_threshold_bps: u32,
    /// Active health check configuration for pool endpoints.
    #[serde(default)]
    pub health_check: HealthCheckConfig,
    /// Whether to fail open if both primary and backup pools have zero healthy endpoints.
    #[serde(default = "default_true")]
    pub fail_open: bool,
}

/// Request body for `POST /api/v1/dns/geo-overrides`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GeoOverrideUpsertRequest {
    /// Unique override rule identifier.
    pub id: String,
    /// IPv4 or IPv6 CIDR prefix (e.g. `"203.0.113.0/24"` or `"2001:db8::/32"`).
    pub cidr: String,
    /// Overridden ISO 3166-1 alpha-2 country code.
    #[serde(default)]
    pub country: Option<String>,
    /// Overridden region/province code.
    #[serde(default)]
    pub region: Option<String>,
    /// Overridden Autonomous System Number.
    #[serde(default)]
    pub asn: Option<u32>,
    /// Overridden ISP / view tag.
    #[serde(default)]
    pub isp_tag: Option<String>,
    /// Optional overridden latitude scaled by `1e7` degrees.
    #[serde(default)]
    pub lat_e7: Option<i32>,
    /// Optional overridden longitude scaled by `1e7` degrees.
    #[serde(default)]
    pub lon_e7: Option<i32>,
}

/// Trust anchors and revocations for a single tenant trust domain.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TenantTrustBundle {
    /// Trusted root PEM.
    pub root_pem: String,
    /// Signed revocation list PEM.
    pub crl_pem: String,
}

/// Current certificate ownership and activation status.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(untagged)]
pub enum CertificateStatus {
    /// Certificate with an issuer lifecycle.
    Managed(Box<ManagedCertificateStatus>),
    /// Imported or externally managed certificate.
    External(CertSummaryDto),
}

/// Tenant-visible certificate state without private keys or challenge responses.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ManagedCertificateStatus {
    /// Certificate binding identifier.
    pub id: CertId,
    /// Authorized owner.
    pub tenant_id: TenantId,
    /// Durable state revision.
    pub version: u64,
    /// Latest published change.
    pub revision: Revision,
    /// Approved subjects, issuer, key and recipients.
    pub intent: zilliax::hosted::Intent,
    /// Latest issuance attempt.
    pub generation: i64,
    /// Deployment revision expected from each Edge.
    pub deployment: u64,
    /// Pending operation identifier.
    pub operation: Option<String>,
    /// Saved issuer receipt.
    pub order: Option<zilliax::OrderReceipt>,
    /// Version verified across the target set.
    pub active: Option<zilliax::Version>,
    /// Version awaiting deployment evidence.
    pub staged: Option<zilliax::Version>,
    /// Latest authenticated receipts.
    pub observations: Vec<zilliax::hosted::Observation>,
    /// Recipients awaiting fresh evidence.
    pub pending_targets: Vec<String>,
    /// Next scheduled action in Unix seconds.
    pub next_action: Option<i64>,
    /// Cumulative order, scheduling and delivery measurements.
    pub activity: CertificateActivity,
    /// Consecutive failures.
    pub failures: u32,
    /// Most recent issuer failure.
    pub failure: Option<String>,
    /// Whether the binding has been removed.
    pub withdrawn: bool,
    /// Fingerprint to issuer confirmation timestamp, pending when absent.
    pub revocations: BTreeMap<String, Option<i64>>,
}
