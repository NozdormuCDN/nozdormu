//! Asynchronous [`CtrlStore`] trait and shared edge-plane projection helpers.

use std::future::Future;
use std::pin::Pin;

use crate::UpstreamPoolConfig;
use nozdormu_proto::{
    ApiTokenDto, CAPACITY_WARN_PERCENT, CertId, CertificateBundleDto, CtrlToEdgeFrame,
    DnsClusterSnapshot, DnsClusterSnapshotV2, DnsConfigDeltaOp, DnsRecordConfig, DnsRecordId,
    DnsRevisionEvent, DnsZoneConfig, DnsZoneId, DnssecKeyMaterial, EdgeCertificateBundle,
    EdgeClusterSnapshot, EdgeClusterSnapshotV2, EdgeConfigDeltaOp, EdgeDnssecKeyMaterial,
    EdgeRevisionEvent, EdgeSiteConfig, EdgeUpstreamPoolConfig, EdgeUrlAuthConfig, GeoOverrideRule,
    GslbPoolConfig, GslbPoolId, JoinTokenInfo, MAX_AGENT_ENC_FILE_BYTES,
    MAX_DELTA_BATCH_WIRE_BYTES, MAX_HUB_WIRE_FRAME_BYTES, NodeId, NodeStatusDto, PrefetchRequest,
    PurgeRequest, Revision, SecretBytes, SecretText, SiteConfig, SiteId, TenantConfig, TenantId,
    UpstreamPoolId, WafProfileConfig, WafProfileId, check_agent_enc_file_limit,
    check_delta_batch_wire_limit, check_full_snapshot_wire_limit,
};
use tokio::sync::broadcast;

use crate::cipher::{EnvelopeCipher, SecretAad};
use crate::error::StoreError;
use crate::types::{
    ClusterCaState, CreateJoinToken, CtrlDeltaOp, DEFAULT_LEADER_LEASE_NAME, DeltaResult,
    DnsDeltaResult, MigrationState, StoredAcmeAccountRecord, StoredAcmeCertRecord,
    StoredDnsDeltaOp, StoredDnsRevisionEvent, StoredRevisionEvent, now_unix_ms,
};

/// Boxed `Send` future returned by [`CtrlStore`] trait methods so callers can use
/// `Arc<dyn CtrlStore>` as well as generic `S: CtrlStore`.
pub type StoreFuture<'a, T> = Pin<Box<dyn Future<Output = Result<T, StoreError>> + Send + 'a>>;

/// Asynchronous control-plane persistence contract with atomic revision tracking and
/// AEAD secret projection.
pub trait CtrlStore: Send + Sync {
    // ── Tenants ──────────────────────────────────────────────────────────────

    /// Inserts or updates a tenant record.
    fn upsert_tenant(&self, tenant: TenantConfig) -> StoreFuture<'_, ()>;

    /// Fetches a tenant by identifier.
    fn get_tenant(&self, id: &TenantId) -> StoreFuture<'_, Option<TenantConfig>>;

    /// Lists all tenants ordered by identifier.
    fn list_tenants(&self) -> StoreFuture<'_, Vec<TenantConfig>>;

    /// Deletes a tenant by identifier, returning `true` if a record was removed.
    fn delete_tenant(&self, id: &TenantId) -> StoreFuture<'_, bool>;

    // ── RBAC API Tokens ──────────────────────────────────────────────────────

    /// Persists a new API token whose bearer secret is already SHA-256 hashed.
    fn create_token(
        &self,
        dto: ApiTokenDto,
        token_sha256: [u8; 32],
    ) -> StoreFuture<'_, ApiTokenDto>;

    /// Verifies a raw bearer token against stored SHA-256 hashes, rejecting revoked or
    /// expired tokens relative to `now_ms`.
    fn verify_token(&self, raw_token: &str, now_ms: u64) -> StoreFuture<'_, Option<ApiTokenDto>>;

    /// Lists API tokens, optionally filtered by `tenant_id`.
    fn list_tokens(&self, tenant_id: Option<&TenantId>) -> StoreFuture<'_, Vec<ApiTokenDto>>;

    /// Marks an API token as revoked by token identifier, returning `true` if found.
    fn revoke_token(&self, token_id: &str) -> StoreFuture<'_, bool>;

    /// Returns `true` if at least one non-revoked, non-expired `Admin` token exists at `now_ms`.
    fn has_any_admin_token(&self, now_ms: u64) -> StoreFuture<'_, bool>;

    /// Atomically inserts an initial bootstrap `Admin` token only if no active `Admin` token
    /// exists at `now_ms`. Returns `true` if the bootstrap token was inserted.
    fn ensure_bootstrap_admin_token(
        &self,
        dto: ApiTokenDto,
        token_sha256: [u8; 32],
        now_ms: u64,
    ) -> StoreFuture<'_, bool>;

    // ── Sites ────────────────────────────────────────────────────────────────

    /// Atomically upserts a site and appends an `UpsertSite` changelog entry.
    fn upsert_site(&self, site: SiteConfig) -> StoreFuture<'_, Revision> {
        self.upsert_site_with_intents(site, Vec::new())
    }

    #[doc = "Commit approved site bindings and their lifecycle references with the site."]
    fn upsert_site_with_intents(
        &self,
        site: SiteConfig,
        intents: Vec<zilliax::hosted::Intent>,
    ) -> StoreFuture<'_, Revision>;

    #[doc = "Read the durable lifecycle including pending and withdrawn operations."]
    fn get_certificate_lifecycle(
        &self,
        id: &CertId,
    ) -> StoreFuture<'_, Option<crate::CertificateLifecycle>>;

    #[doc = "Enumerate managed bindings in tenant scope."]
    fn list_certificate_lifecycles(
        &self,
        tenant: Option<&TenantId>,
    ) -> StoreFuture<'_, Vec<crate::CertificateLifecycle>>;

    #[doc = "Committed certificate counters and rejected stale writers for this controller."]
    fn certificate_metrics(&self) -> crate::CertificateSamples;

    #[doc = "Conditionally persist a lifecycle and publish serving changes atomically."]
    fn commit_certificate_lifecycle(
        &self,
        record: crate::CertificateLifecycle,
    ) -> StoreFuture<'_, crate::CertificateLifecycle>;

    #[doc = "Take over an existing ACME projection only while the verified copy still matches."]
    fn adopt_certificate(
        &self,
        record: crate::CertificateLifecycle,
        prior: CertificateBundleDto,
    ) -> StoreFuture<'_, crate::CertificateLifecycle>;

    /// Fetches a site configuration by identifier.
    fn get_site(&self, id: &SiteId) -> StoreFuture<'_, Option<SiteConfig>>;

    /// Lists sites, optionally filtered by `tenant_id`.
    fn list_sites(&self, tenant_id: Option<&TenantId>) -> StoreFuture<'_, Vec<SiteConfig>>;

    /// Atomically deletes a site and appends a `DeleteSite` changelog entry if it existed.
    fn delete_site(&self, id: &SiteId) -> StoreFuture<'_, Option<Revision>>;

    // ── Upstream Pools ───────────────────────────────────────────────────────

    /// Atomically upserts an upstream pool and appends an `UpsertUpstream` changelog entry.
    fn upsert_upstream_pool(&self, pool: UpstreamPoolConfig) -> StoreFuture<'_, Revision> {
        Box::pin(async move {
            let previous = self.get_upstream_pool(&pool.id).await?;
            self.exchange_upstream_pool(previous, Some(pool)).await
        })
    }

    #[doc = "Publish, replace or withdraw an origin only if its prior configuration still matches."]
    fn exchange_upstream_pool(
        &self,
        previous: Option<UpstreamPoolConfig>,
        next: Option<UpstreamPoolConfig>,
    ) -> StoreFuture<'_, Revision>;

    /// Fetches an upstream pool by identifier.
    fn get_upstream_pool(&self, id: &UpstreamPoolId)
    -> StoreFuture<'_, Option<UpstreamPoolConfig>>;

    /// Lists upstream pools, optionally filtered by `tenant_id`.
    fn list_upstream_pools(
        &self,
        tenant_id: Option<&TenantId>,
    ) -> StoreFuture<'_, Vec<UpstreamPoolConfig>>;

    // ── WAF Profiles ─────────────────────────────────────────────────────────

    /// Atomically upserts a WAF profile and appends `UpsertWafProfile`.
    fn upsert_waf_profile(&self, profile: WafProfileConfig) -> StoreFuture<'_, Revision>;

    /// Fetches a WAF profile by identifier.
    fn get_waf_profile(&self, id: &WafProfileId) -> StoreFuture<'_, Option<WafProfileConfig>>;

    /// Lists WAF profiles, optionally filtered by `tenant_id`.
    fn list_waf_profiles(
        &self,
        tenant_id: Option<&TenantId>,
    ) -> StoreFuture<'_, Vec<WafProfileConfig>>;

    /// Atomically deletes a WAF profile and appends `DeleteWafProfile` if it existed.
    fn delete_waf_profile(&self, id: &WafProfileId) -> StoreFuture<'_, Option<Revision>>;

    // ── Certificates ─────────────────────────────────────────────────────────

    /// Atomically upserts a certificate bundle and appends `UpsertCert`.
    fn upsert_certificate(&self, cert: CertificateBundleDto) -> StoreFuture<'_, Revision>;

    /// Fetches a certificate bundle by identifier.
    fn get_certificate(&self, id: &CertId) -> StoreFuture<'_, Option<CertificateBundleDto>>;

    /// Lists certificate bundles, optionally filtered by `tenant_id`.
    fn list_certificates(
        &self,
        tenant_id: Option<&TenantId>,
    ) -> StoreFuture<'_, Vec<CertificateBundleDto>>;

    /// Atomically deletes a certificate bundle and appends `DeleteCert` if it existed.
    fn delete_certificate(&self, id: &CertId) -> StoreFuture<'_, Option<Revision>>;

    // ── Purge & Prefetch History ─────────────────────────────────────────────

    /// Atomically records a cache purge request and appends `Purge` to the revision changelog.
    fn record_purge(&self, purge: PurgeRequest) -> StoreFuture<'_, Revision>;

    /// Lists recent purge requests, optionally filtered by `site_id`, up to `limit` entries.
    fn list_purges(
        &self,
        site_id: Option<&SiteId>,
        limit: usize,
    ) -> StoreFuture<'_, Vec<PurgeRequest>>;

    /// Atomically records a cache prefetch request and appends `Prefetch` to the changelog.
    fn record_prefetch(&self, prefetch: PrefetchRequest) -> StoreFuture<'_, Revision>;

    /// Lists recent prefetch requests, optionally filtered by `site_id`, up to `limit` entries.
    fn list_prefetches(
        &self,
        site_id: Option<&SiteId>,
        limit: usize,
    ) -> StoreFuture<'_, Vec<PrefetchRequest>>;

    // ── Node Enrollments & Single-Use Join Tokens ────────────────────────────

    /// Stores a new single-use time-limited join token (hashed via SHA-256).
    fn create_join_token(&self, token: CreateJoinToken) -> StoreFuture<'_, JoinTokenInfo>;

    /// Lists all join tokens (metadata only; never exposes raw secrets or hashes).
    fn list_join_tokens(&self) -> StoreFuture<'_, Vec<JoinTokenInfo>>;

    #[doc = "Notify active streams to re-read committed node authorization and rotation requests."]
    fn subscribe_node_changes(&self) -> broadcast::Receiver<NodeId>;

    #[doc = "Serialize enrollment, rotation, stream authorization and telemetry for a node."]
    fn update_node(
        &self,
        node_id: &NodeId,
        update: crate::NodeUpdate,
    ) -> StoreFuture<'_, Option<crate::NodeCertificate>>;

    #[doc = "Merge runtime status with the current certificate and role."]
    fn upsert_node_status(&self, status: NodeStatusDto) -> StoreFuture<'_, ()> {
        let node_id = status.node_id.clone();
        Box::pin(async move {
            self.update_node(&node_id, crate::NodeUpdate::Status(status))
                .await
                .map(|_| ())
        })
    }

    /// Fetches an enrolled node's status by `node_id`.
    fn get_node(&self, node_id: &NodeId) -> StoreFuture<'_, Option<NodeStatusDto>>;

    /// Lists all enrolled edge nodes ordered by `node_id`.
    fn list_nodes(&self) -> StoreFuture<'_, Vec<NodeStatusDto>>;

    #[doc = "Resolve the authorized deployment set, retaining explicit targets pending enrollment."]
    fn certificate_targets(
        &self,
        targets: Option<std::collections::BTreeSet<String>>,
    ) -> StoreFuture<'_, std::collections::BTreeSet<String>> {
        Box::pin(async move {
            let mut recipients = targets;
            let mut defaults = std::collections::BTreeSet::new();
            for node in self.list_nodes().await? {
                let eligible =
                    node.role == nozdormu_proto::NodeRole::Edge && !node.certificate_revoked;
                match &mut recipients {
                    Some(explicit) if !eligible => {
                        explicit.remove(node.node_id.as_str());
                    }
                    None if eligible => {
                        defaults.insert(node.node_id.into_inner());
                    }
                    _ => {}
                }
            }
            Ok(recipients.unwrap_or(defaults))
        })
    }

    // ── ACME Accounts / Certs / Renewal State ────────────────────────────────

    /// Loads an encrypted ACME account record by account identifier.
    fn load_acme_account(
        &self,
        account_id: &str,
    ) -> StoreFuture<'_, Option<StoredAcmeAccountRecord>>;

    #[doc = "Reserve an account key or bind its registration URL once."]
    fn save_acme_account(&self, record: StoredAcmeAccountRecord) -> StoreFuture<'_, ()>;

    /// Loads an encrypted ACME certificate bundle record by logical cert name.
    fn load_acme_cert(&self, cert_name: &str) -> StoreFuture<'_, Option<StoredAcmeCertRecord>>;

    /// Lists saved ACME certificate names sorted lexicographically.
    fn list_acme_certs(&self) -> StoreFuture<'_, Vec<String>>;

    /// Loads serialized `lers::storage::RenewalState` JSON by certificate name.
    fn load_acme_renewal_state(&self, cert_name: &str) -> StoreFuture<'_, Option<String>>;

    // ── Cluster CA Secret State ──────────────────────────────────────────────

    /// Fetches the persisted internal cluster CA state if initialized.
    fn get_cluster_ca(&self) -> StoreFuture<'_, Option<ClusterCaState>> {
        Box::pin(async move {
            Ok(self
                .get_authority(crate::AuthorityScope::Cluster)
                .await?
                .map(|state| state.current))
        })
    }

    #[doc = "Read one private trust domain."]
    fn get_authority(
        &self,
        scope: crate::AuthorityScope,
    ) -> StoreFuture<'_, Option<crate::AuthorityState>>;

    #[doc = "Install the next authority state if the full prior generation still matches."]
    fn exchange_authority(
        &self,
        scope: crate::AuthorityScope,
        previous: Option<crate::AuthorityState>,
        next: crate::AuthorityState,
    ) -> StoreFuture<'_, ()>;

    // ── Revision Changelog & Edge Snapshot ───────────────────────────────────

    /// Returns the latest committed configuration [`Revision`].
    fn current_revision(&self) -> StoreFuture<'_, Revision>;

    /// Lists incremental events strictly after `since`, decrypting secret fields with `cipher`,
    /// or returns [`DeltaResult::SnapshotRequired`] when a compacted gap or rewind exists.
    fn list_events_since<'a>(
        &'a self,
        since: Revision,
        cipher: &'a EnvelopeCipher,
    ) -> StoreFuture<'a, DeltaResult>;

    /// Builds a consistent [`nozdormu_proto::EdgeClusterSnapshot`]
    /// decrypting all at-rest secrets with `cipher`.
    fn build_edge_snapshot<'a>(
        &'a self,
        cipher: &'a EnvelopeCipher,
    ) -> StoreFuture<'a, nozdormu_proto::EdgeClusterSnapshot>;

    /// Compacts changelog entries strictly older than `keep_from_rev`, returning the count of
    /// entries pruned.
    fn compact_changelog_before(&self, keep_from_rev: Revision) -> StoreFuture<'_, u64>;

    /// Returns an optional broadcast receiver notified when new revisions commit.
    fn subscribe_revisions(&self) -> Option<broadcast::Receiver<Revision>> {
        None
    }

    // ── Authoritative DNS Zones ──────────────────────────────────────────────

    /// Atomically upserts an authoritative DNS zone and appends an `UpsertZone` DNS changelog entry.
    fn upsert_dns_zone(&self, zone: DnsZoneConfig) -> StoreFuture<'_, Revision>;

    /// Fetches an authoritative DNS zone by identifier.
    fn get_dns_zone(&self, id: &DnsZoneId) -> StoreFuture<'_, Option<DnsZoneConfig>>;

    /// Lists authoritative DNS zones, optionally filtered by `tenant_id`.
    fn list_dns_zones(&self, tenant_id: Option<&TenantId>) -> StoreFuture<'_, Vec<DnsZoneConfig>>;

    /// Atomically deletes an authoritative DNS zone along with all associated `dns_records` and
    /// `dnssec_keys`, appending a `DeleteZone` DNS changelog entry if the zone existed.
    fn delete_dns_zone(&self, id: &DnsZoneId) -> StoreFuture<'_, Option<Revision>>;

    // ── Authoritative DNS Records ────────────────────────────────────────────

    /// Atomically upserts an authoritative DNS record and appends `UpsertRecord` to the DNS changelog.
    fn upsert_dns_record(&self, record: DnsRecordConfig) -> StoreFuture<'_, Revision>;

    /// Fetches an authoritative DNS record by identifier.
    fn get_dns_record(&self, id: &DnsRecordId) -> StoreFuture<'_, Option<DnsRecordConfig>>;

    /// Lists authoritative DNS records, optionally filtered by `zone_id` and/or `tenant_id`.
    fn list_dns_records(
        &self,
        zone_id: Option<&DnsZoneId>,
        tenant_id: Option<&TenantId>,
    ) -> StoreFuture<'_, Vec<DnsRecordConfig>>;

    /// Atomically deletes an authoritative DNS record and appends `DeleteRecord` if it existed.
    fn delete_dns_record(&self, id: &DnsRecordId) -> StoreFuture<'_, Option<Revision>>;

    // ── GSLB Pools ───────────────────────────────────────────────────────────

    /// Atomically upserts a `GSLB` pool and appends `UpsertGslbPool` to the DNS changelog.
    fn upsert_gslb_pool(&self, pool: GslbPoolConfig) -> StoreFuture<'_, Revision>;

    /// Fetches a `GSLB` pool by identifier.
    fn get_gslb_pool(&self, id: &GslbPoolId) -> StoreFuture<'_, Option<GslbPoolConfig>>;

    /// Lists `GSLB` pools, optionally filtered by `tenant_id`.
    fn list_gslb_pools(&self, tenant_id: Option<&TenantId>)
    -> StoreFuture<'_, Vec<GslbPoolConfig>>;

    /// Atomically deletes a `GSLB` pool and appends `DeleteGslbPool` if it existed.
    fn delete_gslb_pool(&self, id: &GslbPoolId) -> StoreFuture<'_, Option<Revision>>;

    // ── DNSSEC Keys ──────────────────────────────────────────────────────────

    /// Atomically upserts a sealed `DNSSEC` key material record and appends `UpsertDnssecKey`
    /// (unsealed at projection time) to the DNS changelog.
    fn upsert_dnssec_key(&self, key: DnssecKeyMaterial) -> StoreFuture<'_, Revision>;

    /// Fetches a `DNSSEC` key material record by canonical `key_id` (`"{zone_id}:{ksk|zsk}:{key_tag}"`).
    fn get_dnssec_key(&self, key_id: &str) -> StoreFuture<'_, Option<DnssecKeyMaterial>>;

    /// Lists `DNSSEC` key material records, optionally filtered by `zone_id`.
    fn list_dnssec_keys(
        &self,
        zone_id: Option<&DnsZoneId>,
    ) -> StoreFuture<'_, Vec<DnssecKeyMaterial>>;

    /// Atomically deletes a `DNSSEC` key by `key_id` and appends `DeleteDnssecKey` if it existed.
    fn delete_dnssec_key(&self, key_id: &str) -> StoreFuture<'_, Option<Revision>>;

    /// Atomically deletes all `DNSSEC` keys for `zone_id` and appends `DeleteDnssecKeysForZone`
    /// if any existed.
    fn delete_dnssec_keys_for_zone(&self, zone_id: &DnsZoneId)
    -> StoreFuture<'_, Option<Revision>>;

    // ── Geo Overrides ────────────────────────────────────────────────────────

    /// Atomically upserts a CIDR/ASN geo-override rule and appends `UpsertGeoOverride`.
    fn upsert_geo_override(&self, rule: GeoOverrideRule) -> StoreFuture<'_, Revision>;

    /// Fetches a geo-override rule by identifier.
    fn get_geo_override(&self, id: &str) -> StoreFuture<'_, Option<GeoOverrideRule>>;

    /// Lists all geo-override rules ordered by identifier.
    fn list_geo_overrides(&self) -> StoreFuture<'_, Vec<GeoOverrideRule>>;

    /// Atomically deletes a geo-override rule and appends `DeleteGeoOverride` if it existed.
    fn delete_geo_override(&self, id: &str) -> StoreFuture<'_, Option<Revision>>;

    // ── DNS Revision Changelog & Snapshot ────────────────────────────────────

    /// Returns the latest committed DNS configuration [`Revision`].
    fn current_dns_revision(&self) -> StoreFuture<'_, Revision>;

    /// Lists incremental DNS events strictly after `since`, decrypting `DNSSEC` keys with `cipher`,
    /// or returns [`DnsDeltaResult::SnapshotRequired`] when a compacted gap or rewind exists.
    fn list_dns_events_since<'a>(
        &'a self,
        since: Revision,
        cipher: &'a EnvelopeCipher,
    ) -> StoreFuture<'a, DnsDeltaResult>;

    /// Builds a consistent [`DnsClusterSnapshot`] decrypting all at-rest `DNSSEC` private keys
    /// with `cipher`.
    fn build_dns_snapshot<'a>(
        &'a self,
        cipher: &'a EnvelopeCipher,
    ) -> StoreFuture<'a, DnsClusterSnapshot>;

    /// Compacts DNS changelog entries strictly older than `keep_from_rev`, returning the count of
    /// entries pruned.
    fn compact_dns_changelog_before(&self, keep_from_rev: Revision) -> StoreFuture<'_, u64>;

    /// Returns an optional broadcast receiver notified when new DNS revisions commit.
    fn subscribe_dns_revisions(&self) -> Option<broadcast::Receiver<Revision>> {
        None
    }

    // ── Leader Lease ─────────────────────────────────────────────────────────

    /// Attempts to acquire or renew the default control-plane leader lease (`"ctrl-leader"`) for
    /// `ttl_secs` seconds.
    fn try_acquire_lease(&self, holder: &str, ttl_secs: u64) -> StoreFuture<'_, bool> {
        let holder = holder.to_owned();
        Box::pin(async move {
            self.try_acquire_named_lease(
                DEFAULT_LEADER_LEASE_NAME,
                &holder,
                ttl_secs,
                now_unix_ms(),
            )
            .await
        })
    }

    /// Attempts to acquire or renew a named lease with an explicit `now_ms` timestamp.
    fn try_acquire_named_lease(
        &self,
        lease_name: &str,
        holder: &str,
        ttl_secs: u64,
        now_ms: u64,
    ) -> StoreFuture<'_, bool>;

    /// Releases a named lease if currently held by `holder`, returning `true` if released.
    fn release_lease(&self, lease_name: &str, holder: &str) -> StoreFuture<'_, bool>;

    // ── D2/D3 Migration Compatibility Gate & Cache Epoch ─────────────────────

    /// Returns the persisted `D2`/`D3` migration state (`migration_committed`, `cache_epoch`,
    /// `earliest_valid_cache_epoch`, and `node_epoch_acks`).
    fn get_migration_state(&self) -> StoreFuture<'_, MigrationState>;

    /// Sets `D3` `migration_committed` (`false` = `O`-compatible mode, `true` = new format enabled).
    fn set_migration_committed(&self, committed: bool) -> StoreFuture<'_, MigrationState>;

    /// Records a node's acknowledgement of `cache_epoch`.
    fn record_node_cache_epoch_ack(
        &self,
        node_id: &NodeId,
        cache_epoch: u64,
    ) -> StoreFuture<'_, ()>;

    /// Builds an epoch-aware [`EdgeClusterSnapshotV2`] decrypting all secrets with `cipher`.
    fn build_edge_snapshot_v2<'a>(
        &'a self,
        cipher: &'a EnvelopeCipher,
    ) -> StoreFuture<'a, EdgeClusterSnapshotV2>;

    /// Builds an epoch-aware [`DnsClusterSnapshotV2`] decrypting all `DNSSEC` keys with `cipher`.
    fn build_dns_snapshot_v2<'a>(
        &'a self,
        cipher: &'a EnvelopeCipher,
    ) -> StoreFuture<'a, DnsClusterSnapshotV2>;

    /// Atomically compacts `purge_watermarks` strictly older than `keep_from_rev` (or all when
    /// `keep_from_rev > current_revision`) and advances `cache_epoch`, enforcing that all
    /// enrolled nodes confirmed `>= current_cache_epoch` or offline nodes are fenced when
    /// `fence_unconfirmed == true`. Returns `(removed_purges, updated_migration_state)`.
    fn compact_purge_history_with_epoch_gate(
        &self,
        keep_from_rev: Revision,
        fence_unconfirmed: bool,
    ) -> StoreFuture<'_, (u64, MigrationState)>;
}

/// Projects a control-plane [`SiteConfig`] into an edge-ready [`EdgeSiteConfig`] by decrypting
/// any sealed URL Auth HMAC secret with `cipher`.
///
/// # Errors
///
/// Returns [`StoreError`] if decrypting `url_auth.encrypted_secret` fails.
pub fn project_site(
    site: &SiteConfig,
    cipher: &EnvelopeCipher,
) -> Result<EdgeSiteConfig, StoreError> {
    let url_auth = match &site.url_auth {
        Some(cfg) => {
            let aad = SecretAad::site_url_auth(site.tenant_id.as_str(), site.id.as_str());
            let secret = cipher.open_text(aad, &cfg.encrypted_secret)?;
            Some(EdgeUrlAuthConfig {
                secret_id: cfg.secret_id.clone(),
                secret,
                ttl_secs: cfg.ttl_secs,
                param_name: cfg.param_name.clone(),
                sign_mode: cfg.sign_mode,
            })
        }
        None => None,
    };
    Ok(EdgeSiteConfig {
        id: site.id.clone(),
        tenant_id: site.tenant_id.clone(),
        hosts: site.hosts.clone(),
        upstream_pool: site.upstream_pool.clone(),
        origin_shield: site.origin_shield.clone(),
        cache_policy: site.cache_policy.clone(),
        rules: site.rules.clone(),
        acl: site.acl.clone(),
        rate_limit: site.rate_limit.clone(),
        url_auth,
        compression: site.compression.clone(),
        waf: site.waf.clone(),
        h3_alt_svc: site.h3_alt_svc,
        automatic_https: site.automatic_https.clone(),
    })
}

#[doc = "Open a pool's sealed origin key, withholding pools pending a managed identity."]
#[doc = "# Errors"]
#[doc = "Fails if the key does not authenticate under this tenant and pool."]
pub fn project_upstream(
    pool: &UpstreamPoolConfig,
    cipher: &EnvelopeCipher,
) -> Result<Option<EdgeUpstreamPoolConfig>, StoreError> {
    let aad = SecretAad::upstream_origin_mtls(pool.tenant_id.as_str(), pool.id.as_str());
    pool.project(|key| cipher.open_text(aad, key))
}

/// Projects a control-plane [`CertificateBundleDto`] into an edge-ready
/// [`EdgeCertificateBundle`] by decrypting its sealed private key with `cipher`.
///
/// # Errors
///
/// Returns [`StoreError`] if decrypting `cert.encrypted_key` fails.
pub fn project_certificate(
    cert: &CertificateBundleDto,
    cipher: &EnvelopeCipher,
) -> Result<EdgeCertificateBundle, StoreError> {
    let aad = SecretAad::certificate_key(cert.tenant_id.as_str(), cert.id.as_str());
    let key_pem = cipher.open_text(aad, &cert.encrypted_key)?;
    Ok(edge_certificate(cert, key_pem))
}

pub(crate) fn edge_certificate(
    cert: &CertificateBundleDto,
    key_pem: SecretText,
) -> EdgeCertificateBundle {
    EdgeCertificateBundle {
        id: cert.id.clone(),
        tenant_id: cert.tenant_id.clone(),
        subjects: cert.subjects.clone(),
        chain_pem: cert.chain_pem.clone(),
        key_pem,
        not_after_unix: cert.not_after_unix,
        source: cert.source,
        delivery: cert.delivery.clone(),
    }
}

fn upstream_event(
    pool: &UpstreamPoolConfig,
    projection: Option<EdgeUpstreamPoolConfig>,
) -> EdgeConfigDeltaOp {
    match projection {
        Some(ready) => EdgeConfigDeltaOp::UpsertUpstream(Box::new(ready)),
        None => EdgeConfigDeltaOp::DeleteUpstream(pool.id.clone()),
    }
}

pub(crate) fn project_revision_event(
    event: &StoredRevisionEvent,
    cipher: &EnvelopeCipher,
) -> Result<EdgeRevisionEvent, StoreError> {
    let op = match &event.op {
        CtrlDeltaOp::UpsertSite(site) => {
            EdgeConfigDeltaOp::UpsertSite(Box::new(project_site(site, cipher)?))
        }
        CtrlDeltaOp::DeleteSite(id) => EdgeConfigDeltaOp::DeleteSite(id.clone()),
        CtrlDeltaOp::UpsertUpstream(pool) => upstream_event(pool, project_upstream(pool, cipher)?),
        CtrlDeltaOp::DeleteUpstream(id) => EdgeConfigDeltaOp::DeleteUpstream(id.clone()),
        CtrlDeltaOp::UpsertWafProfile(profile) => {
            EdgeConfigDeltaOp::UpsertWafProfile(profile.clone())
        }
        CtrlDeltaOp::DeleteWafProfile(id) => EdgeConfigDeltaOp::DeleteWafProfile(id.clone()),
        CtrlDeltaOp::UpsertCert(cert) => {
            EdgeConfigDeltaOp::UpsertCert(Box::new(project_certificate(cert, cipher)?))
        }
        CtrlDeltaOp::DeleteCert(id) => EdgeConfigDeltaOp::DeleteCert(id.clone()),
        CtrlDeltaOp::Purge(purge) => EdgeConfigDeltaOp::Purge(purge.clone()),
        CtrlDeltaOp::Prefetch(prefetch) => EdgeConfigDeltaOp::Prefetch(prefetch.clone()),
    };
    Ok(EdgeRevisionEvent {
        revision: event.revision,
        timestamp_ms: event.timestamp_ms,
        op,
    })
}

/// Projects a control-plane [`DnssecKeyMaterial`] into an edge/DNS-ready
/// [`EdgeDnssecKeyMaterial`] by unsealing `encrypted_private_key` with `cipher`.
///
/// # Errors
///
/// Returns [`StoreError`] if decrypting `key.encrypted_private_key` fails.
pub fn project_dnssec_key(
    key: &DnssecKeyMaterial,
    cipher: &EnvelopeCipher,
) -> Result<EdgeDnssecKeyMaterial, StoreError> {
    let aad = SecretAad::dnssec_key(key.tenant_id.as_str(), &key.key_id);
    let mut raw = cipher.open(aad, &key.encrypted_private_key)?;
    let owned = std::mem::take(&mut *raw);
    Ok(EdgeDnssecKeyMaterial {
        key_id: key.key_id.clone(),
        zone_id: key.zone_id.clone(),
        key_tag: key.key_tag,
        algorithm: key.algorithm,
        is_ksk: key.is_ksk,
        active: key.active,
        dnskey_rdata: key.dnskey_rdata.clone(),
        private_key_pkcs8_der: SecretBytes::new(owned),
    })
}

pub(crate) fn project_dns_revision_event(
    event: &StoredDnsRevisionEvent,
    cipher: &EnvelopeCipher,
) -> Result<DnsRevisionEvent, StoreError> {
    let op = match &event.op {
        StoredDnsDeltaOp::UpsertZone(zone) => DnsConfigDeltaOp::UpsertZone(zone.clone()),
        StoredDnsDeltaOp::DeleteZone(id) => DnsConfigDeltaOp::DeleteZone(id.clone()),
        StoredDnsDeltaOp::UpsertRecord(rec) => DnsConfigDeltaOp::UpsertRecord(rec.clone()),
        StoredDnsDeltaOp::DeleteRecord(id) => DnsConfigDeltaOp::DeleteRecord(id.clone()),
        StoredDnsDeltaOp::UpsertGslbPool(pool) => DnsConfigDeltaOp::UpsertGslbPool(pool.clone()),
        StoredDnsDeltaOp::DeleteGslbPool(id) => DnsConfigDeltaOp::DeleteGslbPool(id.clone()),
        StoredDnsDeltaOp::UpsertDnssecKey(key) => {
            DnsConfigDeltaOp::UpsertDnssecKey(Box::new(project_dnssec_key(key, cipher)?))
        }
        StoredDnsDeltaOp::DeleteDnssecKey(key_id) => {
            DnsConfigDeltaOp::DeleteDnssecKey(key_id.clone())
        }
        StoredDnsDeltaOp::DeleteDnssecKeysForZone(zone_id) => {
            DnsConfigDeltaOp::DeleteDnssecKeysForZone(zone_id.clone())
        }
        StoredDnsDeltaOp::UpsertGeoOverride(rule) => {
            DnsConfigDeltaOp::UpsertGeoOverride(rule.clone())
        }
        StoredDnsDeltaOp::DeleteGeoOverride(id) => DnsConfigDeltaOp::DeleteGeoOverride(id.clone()),
    };
    Ok(DnsRevisionEvent {
        revision: event.revision,
        timestamp_ms: event.timestamp_ms,
        op,
    })
}

/// Projects a [`SiteConfig`] into an [`EdgeSiteConfig`] with exact plaintext secret length
/// derived from the AES-GCM ciphertext (`len - 16`) for capacity-gate validation.
#[must_use]
pub(crate) fn project_site_for_limit(site: &SiteConfig) -> EdgeSiteConfig {
    let url_auth = site.url_auth.as_ref().map(|cfg| {
        let secret_len = cfg.encrypted_secret.ciphertext.len().saturating_sub(16);
        EdgeUrlAuthConfig {
            secret_id: cfg.secret_id.clone(),
            secret: SecretText::new("x".repeat(secret_len)),
            ttl_secs: cfg.ttl_secs,
            param_name: cfg.param_name.clone(),
            sign_mode: cfg.sign_mode,
        }
    });
    EdgeSiteConfig {
        id: site.id.clone(),
        tenant_id: site.tenant_id.clone(),
        hosts: site.hosts.clone(),
        upstream_pool: site.upstream_pool.clone(),
        origin_shield: site.origin_shield.clone(),
        cache_policy: site.cache_policy.clone(),
        rules: site.rules.clone(),
        acl: site.acl.clone(),
        rate_limit: site.rate_limit.clone(),
        url_auth,
        compression: site.compression.clone(),
        waf: site.waf.clone(),
        h3_alt_svc: site.h3_alt_svc,
        automatic_https: site.automatic_https.clone(),
    }
}

/// Projects an [`UpstreamPoolConfig`] into an [`EdgeUpstreamPoolConfig`] with exact plaintext
/// secret length for capacity-gate validation.
#[must_use]
pub(crate) fn project_upstream_for_limit(
    pool: &UpstreamPoolConfig,
) -> Option<EdgeUpstreamPoolConfig> {
    let Ok(projected) = pool.project(|key| {
        Ok::<_, std::convert::Infallible>(SecretText::new(
            "x".repeat(key.ciphertext.len().saturating_sub(16)),
        ))
    });
    projected
}

/// Projects a [`CertificateBundleDto`] into an [`EdgeCertificateBundle`] with exact plaintext
/// secret length for capacity-gate validation.
#[must_use]
pub(crate) fn project_certificate_for_limit(cert: &CertificateBundleDto) -> EdgeCertificateBundle {
    let key_len = cert.encrypted_key.ciphertext.len().saturating_sub(16);
    edge_certificate(cert, SecretText::new("x".repeat(key_len)))
}

/// Projects a [`StoredRevisionEvent`] into an [`EdgeRevisionEvent`] with exact plaintext
/// lengths for `DeltaBatch` capacity-gate validation.
#[must_use]
pub(crate) fn project_event_for_limit(event: &StoredRevisionEvent) -> EdgeRevisionEvent {
    let op = match &event.op {
        CtrlDeltaOp::UpsertSite(site) => {
            EdgeConfigDeltaOp::UpsertSite(Box::new(project_site_for_limit(site)))
        }
        CtrlDeltaOp::DeleteSite(id) => EdgeConfigDeltaOp::DeleteSite(id.clone()),
        CtrlDeltaOp::UpsertUpstream(pool) => upstream_event(pool, project_upstream_for_limit(pool)),
        CtrlDeltaOp::DeleteUpstream(id) => EdgeConfigDeltaOp::DeleteUpstream(id.clone()),
        CtrlDeltaOp::UpsertWafProfile(profile) => {
            EdgeConfigDeltaOp::UpsertWafProfile(profile.clone())
        }
        CtrlDeltaOp::DeleteWafProfile(id) => EdgeConfigDeltaOp::DeleteWafProfile(id.clone()),
        CtrlDeltaOp::UpsertCert(cert) => {
            EdgeConfigDeltaOp::UpsertCert(Box::new(project_certificate_for_limit(cert)))
        }
        CtrlDeltaOp::DeleteCert(id) => EdgeConfigDeltaOp::DeleteCert(id.clone()),
        CtrlDeltaOp::Purge(purge) => EdgeConfigDeltaOp::Purge(purge.clone()),
        CtrlDeltaOp::Prefetch(prefetch) => EdgeConfigDeltaOp::Prefetch(prefetch.clone()),
    };
    EdgeRevisionEvent {
        revision: event.revision,
        timestamp_ms: event.timestamp_ms,
        op,
    }
}

/// Enforces all three `D2` 64 MiB capacity hard gates inside the `Ctrl` commit serialization lock:
/// 1. `FullSnapshot` wire frame (`< MAX_HUB_WIRE_FRAME_BYTES`)
/// 2. `DeltaBatch` wire frame (`<= MAX_DELTA_BATCH_WIRE_BYTES`)
/// 3. Agent `snapshot.enc` ciphertext length (`<= MAX_AGENT_ENC_FILE_BYTES`)
///
/// Logs a soft compaction warning when any metric reaches `>= 80%` of its hard limit.
///
/// # Errors
///
/// Returns [`StoreError::CapacityLimit`] if any of the three limits is exceeded.
pub fn validate_edge_commit_limits(
    snapshot: &EdgeClusterSnapshot,
    cache_epoch: u64,
    earliest_valid_cache_epoch: u64,
    event: &EdgeRevisionEvent,
) -> Result<(), StoreError> {
    let v2 = EdgeClusterSnapshotV2 {
        snapshot: snapshot.clone(),
        cache_epoch,
        earliest_valid_cache_epoch,
    };
    let full_v1_frame = CtrlToEdgeFrame::FullSnapshot(snapshot.clone());
    let full_v2_frame = CtrlToEdgeFrame::FullSnapshotV2(v2.clone());
    let full_len_v1 = check_full_snapshot_wire_limit(&full_v1_frame)
        .map_err(|e| StoreError::CapacityLimit(format!("FullSnapshot wire frame: {e}")))?;
    let full_len_v2 = check_full_snapshot_wire_limit(&full_v2_frame)
        .map_err(|e| StoreError::CapacityLimit(format!("FullSnapshotV2 wire frame: {e}")))?;
    let full_len = full_len_v1.max(full_len_v2);

    let from_rev = Revision::new(event.revision.as_u64().saturating_sub(1));
    let delta_v1 = CtrlToEdgeFrame::DeltaBatch {
        from_rev,
        to_rev: event.revision,
        events: vec![event.clone()],
    };
    let delta_v2 = CtrlToEdgeFrame::DeltaBatchV2 {
        from_rev,
        to_rev: event.revision,
        events: vec![event.clone()],
        cache_epoch,
        earliest_valid_cache_epoch,
    };
    let delta_len_v1 = check_delta_batch_wire_limit(&delta_v1)
        .map_err(|e| StoreError::CapacityLimit(format!("DeltaBatch wire frame: {e}")))?;
    let delta_len_v2 = check_delta_batch_wire_limit(&delta_v2)
        .map_err(|e| StoreError::CapacityLimit(format!("DeltaBatchV2 wire frame: {e}")))?;
    let delta_len = delta_len_v1.max(delta_len_v2);

    let enc_len_v1 = check_agent_enc_file_limit(snapshot)
        .map_err(|e| StoreError::CapacityLimit(format!("snapshot.enc ciphertext: {e}")))?;
    let enc_len_v2 = check_agent_enc_file_limit(&v2)
        .map_err(|e| StoreError::CapacityLimit(format!("snapshot.enc v2 ciphertext: {e}")))?;
    let enc_len = enc_len_v1.max(enc_len_v2);

    if full_len.saturating_mul(100)
        >= MAX_HUB_WIRE_FRAME_BYTES.saturating_mul(CAPACITY_WARN_PERCENT)
        || delta_len.saturating_mul(100)
            >= MAX_DELTA_BATCH_WIRE_BYTES.saturating_mul(CAPACITY_WARN_PERCENT)
        || enc_len.saturating_mul(100)
            >= MAX_AGENT_ENC_FILE_BYTES.saturating_mul(CAPACITY_WARN_PERCENT)
    {
        tracing::warn!(
            full_wire_bytes = full_len,
            delta_wire_bytes = delta_len,
            enc_file_bytes = enc_len,
            cache_epoch,
            purge_watermarks = snapshot.purge_watermarks.len(),
            "edge snapshot capacity reached >=80% soft threshold; epoch purge compaction recommended"
        );
    }

    Ok(())
}
