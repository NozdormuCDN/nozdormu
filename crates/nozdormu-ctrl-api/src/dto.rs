//! REST API request, response, and query DTOs for [`nozdormu-ctrl-api`](crate).

use nozdormu_ctrl_store::UpstreamPoolConfig;
use nozdormu_proto::{
    ApiTokenDto, ApiTokenRole, CachePolicyConfig, CertId, CertSource, CertificateBundleDto,
    CompressionConfig, DnsRecordData, DnsRecordId, DnsZoneConfig, DnsZoneId, EdgeRuleConfig,
    GslbEndpoint, GslbPoolId, HealthCheckConfig, IpAclConfig, JoinTokenInfo, LbPolicy, NodeId,
    PrefetchRequest, PurgeKind, PurgeMode, PurgeRequest, RateLimitConfig, Revision, SecretText,
    SiteConfig, SiteId, SiteMetricsSummary, SiteWafBinding, TenantId, UpstreamEndpoint,
    UpstreamPoolId, UrlAuthMode, WafProfileId,
};
use serde::{Deserialize, Serialize};

const fn default_true() -> bool {
    true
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
    #[doc = "Administrator-approved certificate domains and recipients."]
    #[serde(default)]
    pub certificates: Option<nozdormu_proto::CertificatePolicy>,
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
    #[doc = "Enable automatic bindings, explicitly select private trust, or opt out."]
    #[serde(default)]
    pub automatic_https: Option<nozdormu_ctrl_acme::SiteHttps>,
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
    #[doc = "Accepted names and their certificate status identifiers."]
    pub automatic_https: std::collections::BTreeMap<String, CertId>,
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

#[doc = "Issuer selected for a controller-owned upstream client."]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum OriginIssuer {
    #[doc = "Use the tenant's dedicated client authority."]
    Private,
}

#[doc = "Authentication for TLS connections to the upstream pool."]
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(untagged, deny_unknown_fields)]
pub enum OriginMtlsInput {
    #[doc = "Create or reuse a managed client for this pool."]
    Managed {
        #[doc = "Authority for mutual TLS."]
        issuer: OriginIssuer,
        #[doc = "Request an explicit handoff from a supplied client credential."]
        #[serde(default)]
        takeover: bool,
        #[doc = "Custom trust for the origin server."]
        ca_pem: Option<String>,
    },
    #[doc = "Provide a client identity managed by an external issuer."]
    External {
        #[doc = "Client leaf and intermediate certificates in PEM format."]
        client_cert_pem: String,
        #[doc = "Matching private key, sealed at ingestion."]
        client_key_pem: SecretText,
        #[doc = "Custom trust for the upstream server."]
        ca_pem: Option<String>,
    },
    #[doc = "Verify a private server without sending a client identity."]
    ServerAuth {
        #[doc = "PEM roots for the upstream server."]
        ca_pem: String,
    },
}

/// Public origin client mTLS metadata returned by upstream read endpoints.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OriginMtlsSummary {
    #[doc = "Use this id with the certificate status and operation endpoints."]
    pub managed: Option<CertId>,
    #[doc = "Client certificate chain when the origin requests mutual TLS."]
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

impl From<&UpstreamPoolConfig> for UpstreamPoolResponse {
    fn from(pool: &UpstreamPoolConfig) -> Self {
        Self {
            id: pool.id.clone(),
            tenant_id: pool.tenant_id.clone(),
            endpoints: pool.endpoints.clone(),
            lb_policy: pool.lb_policy,
            health_check: pool.health_check.clone(),
            origin_sni: pool.origin_sni.clone(),
            origin_mtls: pool.origin_mtls.as_ref().map(|m| OriginMtlsSummary {
                managed: pool.managed_origin().cloned(),
                client_cert_pem: m.client().map(|(chain, _)| chain.to_owned()),
                ca_pem: m.ca_pem().map(str::to_owned),
                has_client_key: m.client().is_some(),
            }),
            pqc_strict: pool.pqc_strict,
        }
    }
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

impl From<&CertificateBundleDto> for CertSummaryDto {
    fn from(cert: &CertificateBundleDto) -> Self {
        Self {
            id: cert.id.clone(),
            tenant_id: cert.tenant_id.clone(),
            subjects: cert.subjects.clone(),
            chain_pem: cert.chain_pem.clone(),
            not_after_unix: cert.not_after_unix,
            source: cert.source,
            key_algorithm: nozdormu_ctrl_acme::detect_cert_key_algorithm_from_pem(&cert.chain_pem),
        }
    }
}

/// Request body for `POST /api/v1/certs/issue`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct IssueCertRequest {
    #[doc = "Use tenant trust for every subject, including public DNS names."]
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
    #[doc = "The WatchHub stream authorized by this enrollment."]
    #[serde(default)]
    pub role: nozdormu_proto::NodeRole,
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
    #[doc = "The rotation is durable and awaits the replacement connection."]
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

pub use nozdormu_ctrl_acme::CertificateAction;

#[doc = "Trust anchors and revocations for a single tenant trust domain."]
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TenantTrustBundle {
    #[doc = "Trusted root PEM."]
    pub root_pem: String,
    #[doc = "Signed revocation list PEM."]
    pub crl_pem: String,
}

#[doc = "Current certificate ownership and activation status."]
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(untagged)]
pub enum CertificateStatus {
    #[doc = "Certificate with an issuer lifecycle."]
    Managed(Box<ManagedCertificateStatus>),
    #[doc = "Imported or externally managed certificate."]
    External(CertSummaryDto),
}

#[doc = "Tenant-visible certificate state without private keys or challenge responses."]
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ManagedCertificateStatus {
    #[doc = "Certificate binding identifier."]
    pub id: CertId,
    #[doc = "Authorized owner."]
    pub tenant_id: TenantId,
    #[doc = "Durable state revision."]
    pub version: u64,
    #[doc = "Latest published change."]
    pub revision: Revision,
    #[doc = "Approved subjects, issuer, key and recipients."]
    pub intent: zilliax::hosted::Intent,
    #[doc = "Latest issuance attempt."]
    pub generation: i64,
    #[doc = "Deployment revision expected from each Edge."]
    pub deployment: u64,
    #[doc = "Pending operation identifier."]
    pub operation: Option<String>,
    #[doc = "Saved issuer receipt."]
    pub order: Option<zilliax::OrderReceipt>,
    #[doc = "Version verified across the target set."]
    pub active: Option<zilliax::Version>,
    #[doc = "Version awaiting deployment evidence."]
    pub staged: Option<zilliax::Version>,
    #[doc = "Latest authenticated receipts."]
    pub observations: Vec<zilliax::hosted::Observation>,
    #[doc = "Recipients awaiting fresh evidence."]
    pub pending_targets: Vec<String>,
    #[doc = "Next scheduled action in Unix seconds."]
    pub next_action: Option<i64>,
    #[doc = "Cumulative order, scheduling and delivery measurements."]
    pub activity: nozdormu_ctrl_store::CertificateActivity,
    #[doc = "Consecutive failures."]
    pub failures: u32,
    #[doc = "Most recent issuer failure."]
    pub failure: Option<String>,
    #[doc = "Whether the binding has been removed."]
    pub withdrawn: bool,
    #[doc = "Fingerprint to issuer confirmation timestamp, pending when absent."]
    pub revocations: std::collections::BTreeMap<String, Option<i64>>,
}

impl From<nozdormu_ctrl_store::CertificateLifecycle> for CertificateStatus {
    fn from(record: nozdormu_ctrl_store::CertificateLifecycle) -> Self {
        let id = record.id();
        let tenant_id = record.tenant();
        let state = record.state;
        let pending_targets = state.pending_targets().map(str::to_owned).collect();
        let next_action = state
            .next_action
            .into_iter()
            .chain(state.revocations.values().filter_map(|r| r.retry_at))
            .min();
        Self::Managed(Box::new(ManagedCertificateStatus {
            id,
            tenant_id,
            version: record.version,
            revision: record.revision,
            intent: state.intent,
            generation: state.generation,
            deployment: state.deployment,
            operation: state.pending.as_ref().map(|p| p.operation.clone()),
            order: state.pending.and_then(|p| p.order),
            active: state.active.map(|m| m.version),
            staged: state.staged.map(|m| m.version),
            observations: state.observations.into_values().collect(),
            pending_targets,
            next_action,
            activity: record.activity,
            failures: state.failures,
            failure: state.failure,
            withdrawn: state.withdrawn,
            revocations: state
                .revocations
                .into_iter()
                .map(|(id, r)| (id, r.confirmed_at))
                .collect(),
        }))
    }
}
