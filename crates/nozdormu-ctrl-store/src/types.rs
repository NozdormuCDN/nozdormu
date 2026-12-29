//! Storage record models, changelog delta types, and ACME persistence DTOs.

use std::collections::HashMap;
use std::time::{SystemTime, UNIX_EPOCH};

use crate::UpstreamPoolConfig;
use nozdormu_proto::{
    ApiTokenDto, CertId, CertificateBundleDto, DnsRecordConfig, DnsRecordId, DnsRevisionEvent,
    DnsZoneConfig, DnsZoneId, DnssecKeyMaterial, EdgeRevisionEvent, GeoOverrideRule,
    GslbPoolConfig, GslbPoolId, JoinTokenInfo, NodeId, PrefetchRequest, PurgeRequest, Revision,
    SealedBlob, SiteConfig, SiteId, UpstreamPoolId, WafProfileConfig, WafProfileId,
};
use serde::{Deserialize, Serialize};

/// Persisted API token record storing only the SHA-256 hash of the bearer secret.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StoredApiToken {
    /// Public RBAC token metadata.
    pub dto: ApiTokenDto,
    /// SHA-256 digest of the raw bearer token secret.
    pub token_sha256: [u8; 32],
    /// Whether the token has been revoked.
    pub revoked: bool,
}

/// Input parameters for creating a new single-use time-limited node enrollment join token.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CreateJoinToken {
    #[doc = "The WatchHub stream authorized by this enrollment."]
    pub role: nozdormu_proto::NodeRole,
    /// Unique join token identifier.
    pub token_id: String,
    /// SHA-256 digest of the raw join token secret.
    pub token_sha256: [u8; 32],
    /// Optional expected `NodeId` bound to this token.
    pub node_id: Option<NodeId>,
    /// Creation timestamp in Unix milliseconds.
    pub created_at_ms: u64,
    /// Expiration timestamp in Unix milliseconds.
    pub expires_at_ms: u64,
}

/// Internal persisted join token record.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct StoredJoinToken {
    pub info: JoinTokenInfo,
    pub token_sha256: [u8; 32],
}

/// Persisted internal cluster root CA certificate and encrypted private key.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ClusterCaState {
    #[doc = "Delegation-capable roots carry a constrained issuing certificate."]
    #[serde(default)]
    pub issuer: Option<SealedIdentity>,
    #[doc = "Renewable service keys belonging to this signer generation."]
    #[serde(default, skip_serializing_if = "std::collections::BTreeMap::is_empty")]
    pub services: std::collections::BTreeMap<String, ServiceCredential>,
    /// Root CA certificate in PEM format.
    pub ca_cert_pem: String,
    /// Root CA private key (PKCS#8 PEM) sealed with [`SecretAad::cluster_ca`](crate::SecretAad::cluster_ca).
    pub encrypted_ca_key: SealedBlob,
    /// Creation timestamp in Unix milliseconds.
    pub created_at_ms: u64,
}

#[doc = "A service identity and the renewal instant selected at issuance."]
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ServiceCredential {
    #[doc = "Public certificate chain and sealed service key."]
    pub identity: SealedIdentity,
    #[doc = "Unix time to issue the next generation."]
    pub renew_at: i64,
}

#[doc = "A private key and the corresponding certificate chain."]
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SealedIdentity {
    #[doc = "PEM chain, starting with the certificate bound to the key."]
    pub certificate_pem: String,
    #[doc = "Private key sealed in the authority scope."]
    pub key: SealedBlob,
}

#[doc = "Private authority state at a single trust boundary."]
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuthorityState {
    #[doc = "Current signing generation."]
    #[serde(flatten)]
    pub current: ClusterCaState,
    #[doc = "The one other generation accepted during a trust change."]
    #[serde(default)]
    pub overlap: Option<TrustOverlap>,
}

#[doc = "Signer position during trust migration."]
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum TrustOverlap {
    #[doc = "Distribute the next root before activating its signer."]
    Next(ClusterCaState),
    #[doc = "Keep the old root available while clients rotate."]
    Previous(ClusterCaState),
}

#[doc = "Tenant and service trust domains."]
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AuthorityScope {
    #[doc = "Infrastructure enrollment."]
    Cluster,
    #[doc = "Private site certificates of one tenant."]
    Sites(nozdormu_proto::TenantId),
    #[doc = "Private origin clients of one tenant."]
    Origins(nozdormu_proto::TenantId),
}

impl AuthorityScope {
    #[doc = "Stable namespace for storage and envelope binding."]
    #[must_use]
    pub fn key(&self) -> String {
        match self {
            Self::Cluster => "cluster_ca".into(),
            Self::Sites(tenant) => format!("sites/{tenant}"),
            Self::Origins(tenant) => format!("origins/{tenant}"),
        }
    }
}

/// Persisted ACME account record stored with AEAD-sealed private keys.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StoredAcmeAccountRecord {
    /// ACME account identifier (`lers::storage::AccountId`).
    pub account_id: String,
    /// ACME directory URL.
    pub directory_url: String,
    /// Account URL assigned by the ACME server.
    pub account_url: Option<String>,
    /// Contact URLs.
    pub contact_urls: Vec<String>,
    /// Primary account private key (PKCS#8 PEM) sealed with [`SecretAad::acme_account`](crate::SecretAad::acme_account).
    pub encrypted_private_key: SealedBlob,
    /// Optional pending rollover private key sealed with [`SecretAad::acme_account_pending`](crate::SecretAad::acme_account_pending).
    pub encrypted_pending_private_key: Option<SealedBlob>,
    /// Creation timestamp in RFC 3339 format.
    pub created_at_rfc3339: String,
}

impl StoredAcmeAccountRecord {
    pub(crate) fn check_binding(&self, prior: Option<Self>) -> Result<(), crate::StoreError> {
        if let Some(mut prior) = prior {
            if prior.account_url.is_none() {
                prior.account_url.clone_from(&self.account_url);
            }
            if prior != *self {
                return Err(crate::StoreError::Conflict);
            }
        }
        Ok(())
    }
}

/// Persisted ACME certificate bundle record stored with an AEAD-sealed private key.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StoredAcmeCertRecord {
    /// Logical certificate name (`lers::storage::CertName`).
    pub cert_name: String,
    /// Full certificate chain in PEM format (leaf first).
    pub chain_pem: String,
    /// Leaf private key (PKCS#8 PEM) sealed with [`SecretAad::acme_cert`](crate::SecretAad::acme_cert).
    pub encrypted_private_key: SealedBlob,
    /// Serialized `lers::storage::CertMetadata` JSON.
    pub metadata_json: String,
}

/// Result of querying incremental changes since a given [`Revision`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DeltaResult {
    /// Ordered sequence of delta events strictly after the requested revision.
    Deltas(Vec<EdgeRevisionEvent>),
    /// Requested revision is missing (compacted) or ahead of the store; caller must load a full snapshot.
    SnapshotRequired,
}

/// Result of querying incremental DNS/`GSLB`/`DNSSEC` changes since a given [`Revision`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DnsDeltaResult {
    /// Ordered sequence of DNS delta events strictly after the requested DNS revision.
    Deltas(Vec<DnsRevisionEvent>),
    /// Requested DNS revision is missing (compacted) or ahead of the store; caller must load a full DNS snapshot.
    SnapshotRequired,
}

/// Persisted leader lease record.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LeaseRecord {
    /// Logical lease name (e.g. `"ctrl-leader"`).
    pub lease_name: String,
    /// Identifier of the current lease holder.
    pub holder: String,
    /// Lease expiration timestamp in Unix milliseconds.
    pub expires_at_ms: u64,
}

/// Control-plane changelog op stored at rest with sealed secrets.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) enum CtrlDeltaOp {
    UpsertSite(Box<SiteConfig>),
    DeleteSite(SiteId),
    UpsertUpstream(Box<UpstreamPoolConfig>),
    DeleteUpstream(UpstreamPoolId),
    UpsertWafProfile(Box<WafProfileConfig>),
    DeleteWafProfile(WafProfileId),
    UpsertCert(Box<CertificateBundleDto>),
    DeleteCert(CertId),
    Purge(PurgeRequest),
    Prefetch(PrefetchRequest),
}

/// Persisted revision changelog entry.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct StoredRevisionEvent {
    pub revision: Revision,
    pub timestamp_ms: u64,
    pub op: CtrlDeltaOp,
}

/// Control-plane DNS changelog op stored at rest with sealed `DNSSEC` private keys.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) enum StoredDnsDeltaOp {
    UpsertZone(Box<DnsZoneConfig>),
    DeleteZone(DnsZoneId),
    UpsertRecord(Box<DnsRecordConfig>),
    DeleteRecord(DnsRecordId),
    UpsertGslbPool(Box<GslbPoolConfig>),
    DeleteGslbPool(GslbPoolId),
    UpsertDnssecKey(Box<DnssecKeyMaterial>),
    DeleteDnssecKey(String),
    DeleteDnssecKeysForZone(DnsZoneId),
    UpsertGeoOverride(GeoOverrideRule),
    DeleteGeoOverride(String),
}

/// Persisted DNS revision changelog entry.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct StoredDnsRevisionEvent {
    pub revision: Revision,
    pub timestamp_ms: u64,
    pub op: StoredDnsDeltaOp,
}

const fn default_one() -> u64 {
    1
}

/// Cluster-wide revision and compaction metadata.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct ClusterMeta {
    pub current_revision: u64,
    /// Earliest revision still guaranteed to be present in the changelog (`1` initially).
    pub earliest_retained_revision: u64,
    pub node_auth_epoch: u64,
    #[serde(default)]
    pub dns_current_revision: u64,
    #[serde(default = "default_one")]
    pub dns_earliest_retained_revision: u64,
}

impl Default for ClusterMeta {
    fn default() -> Self {
        Self {
            current_revision: 0,
            earliest_retained_revision: 1,
            node_auth_epoch: 1,
            dns_current_revision: 0,
            dns_earliest_retained_revision: 1,
        }
    }
}

/// Default lease key used by [`CtrlStore::try_acquire_lease`](crate::CtrlStore::try_acquire_lease).
pub const DEFAULT_LEADER_LEASE_NAME: &str = "ctrl-leader";

/// Persisted `D2`/`D3` migration compatibility gate and `cache_epoch` control state.
///
/// Stored separately from `O`'s legacy metadata schema so pre-`migration_committed` writes remain
/// 100% readable by `O`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MigrationState {
    /// When `false` (`O`-compatible mode), `Ctrl`, `WatchHub`, and Agents never emit `O`-incompatible
    /// wire frames, snapshots, or DB columns/records. Once `true`, `cache_epoch` and v2/v3 formats are enabled.
    pub migration_committed: bool,
    /// Monotonic cluster-wide `cache_epoch` (`>= 1`).
    pub cache_epoch: u64,
    /// Earliest `cache_epoch` whose L2 caches and purge watermarks remain un-compacted/valid.
    pub earliest_valid_cache_epoch: u64,
    /// Per-node confirmed `cache_epoch` acknowledgements (`node_id -> cache_epoch`).
    #[serde(default)]
    pub node_epoch_acks: HashMap<String, u64>,
}

impl Default for MigrationState {
    fn default() -> Self {
        Self {
            migration_committed: false,
            cache_epoch: 1,
            earliest_valid_cache_epoch: 1,
            node_epoch_acks: HashMap::new(),
        }
    }
}

/// Returns current wall-clock time in Unix milliseconds.
#[must_use]
pub fn now_unix_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX))
}
