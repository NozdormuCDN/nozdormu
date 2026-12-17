//! Pure-Rust embedded [`CtrlStore`] implementation backed by `redb`.
//!
//! Every configuration mutation (`upsert_*`, `delete_*`, `record_purge`, `record_prefetch`)
//! atomically updates the entity table, increments the monotonic [`Revision`], and appends a
//! changelog event inside a single `redb::WriteTransaction`.

use std::path::Path;
use std::sync::Arc;

use nozdormu_proto::{
    ApiTokenDto, ApiTokenRole, CertId, CertificateBundleDto, DnsClusterSnapshot,
    DnsClusterSnapshotV2, DnsRecordConfig, DnsRecordId, DnsZoneConfig, DnsZoneId,
    DnssecKeyMaterial, EdgeClusterSnapshot, EdgeClusterSnapshotV2, GeoOverrideRule, GslbPoolConfig,
    GslbPoolId, JoinTokenInfo, NodeId, NodeStatusDto, PrefetchRequest, PurgeRequest, Revision,
    SiteConfig, SiteId, TenantConfig, TenantId, UpstreamPoolConfig, UpstreamPoolId,
    WafProfileConfig, WafProfileId,
};
use redb::{Database, ReadableDatabase, ReadableTable, TableDefinition, WriteTransaction};
use tokio::sync::{Mutex, broadcast};

use crate::cipher::{EnvelopeCipher, sha256_bytes};
use crate::error::StoreError;
use crate::store::{
    CtrlStore, StoreFuture, project_certificate, project_certificate_for_limit,
    project_dns_revision_event, project_dnssec_key, project_event_for_limit,
    project_revision_event, project_site, project_site_for_limit, project_upstream,
    project_upstream_for_limit, validate_edge_commit_limits,
};
use crate::types::{
    ClusterCaState, ClusterMeta, CreateJoinToken, CtrlDeltaOp, DeltaResult, DnsDeltaResult,
    LeaseRecord, MigrationState, StoredAcmeAccountRecord, StoredAcmeCertRecord, StoredApiToken,
    StoredDnsDeltaOp, StoredDnsRevisionEvent, StoredJoinToken, StoredRevisionEvent, now_unix_ms,
};

const TENANTS: TableDefinition<'_, &str, &[u8]> = TableDefinition::new("tenants");
const API_TOKENS: TableDefinition<'_, &str, &[u8]> = TableDefinition::new("api_tokens");
const API_TOKEN_HASHES: TableDefinition<'_, [u8; 32], &str> =
    TableDefinition::new("api_token_hashes");
const SITES: TableDefinition<'_, &str, &[u8]> = TableDefinition::new("sites");
const UPSTREAMS: TableDefinition<'_, &str, &[u8]> = TableDefinition::new("upstreams");
const WAF_PROFILES: TableDefinition<'_, &str, &[u8]> = TableDefinition::new("waf_profiles");
const CERTS: TableDefinition<'_, &str, &[u8]> = TableDefinition::new("certs");
const PURGES: TableDefinition<'_, u64, &[u8]> = TableDefinition::new("purges");
const PREFETCHES: TableDefinition<'_, u64, &[u8]> = TableDefinition::new("prefetches");
const JOIN_TOKENS: TableDefinition<'_, &str, &[u8]> = TableDefinition::new("join_tokens");
const JOIN_TOKEN_HASHES: TableDefinition<'_, [u8; 32], &str> =
    TableDefinition::new("join_token_hashes");
const NODES: TableDefinition<'_, &str, &[u8]> = TableDefinition::new("nodes");
const ACME_ACCOUNTS: TableDefinition<'_, &str, &[u8]> = TableDefinition::new("acme_accounts");
const ACME_CERTS: TableDefinition<'_, &str, &[u8]> = TableDefinition::new("acme_certs");
const ACME_RENEWAL: TableDefinition<'_, &str, &str> = TableDefinition::new("acme_renewal");
const CLUSTER_META: TableDefinition<'_, &str, &[u8]> = TableDefinition::new("cluster_meta");
const CHANGELOG: TableDefinition<'_, u64, &[u8]> = TableDefinition::new("changelog");
const LEASES: TableDefinition<'_, &str, &[u8]> = TableDefinition::new("leases");
const DNS_ZONES: TableDefinition<'_, &str, &[u8]> = TableDefinition::new("dns_zones");
const DNS_RECORDS: TableDefinition<'_, &str, &[u8]> = TableDefinition::new("dns_records");
const GSLB_POOLS: TableDefinition<'_, &str, &[u8]> = TableDefinition::new("gslb_pools");
const DNSSEC_KEYS: TableDefinition<'_, &str, &[u8]> = TableDefinition::new("dnssec_keys");
const GEO_OVERRIDES: TableDefinition<'_, &str, &[u8]> = TableDefinition::new("geo_overrides");
const DNS_CHANGELOG: TableDefinition<'_, u64, &[u8]> = TableDefinition::new("dns_changelog");
const MIGRATION_STATE: TableDefinition<'_, &str, &[u8]> = TableDefinition::new("migration_state");

const META_KEY: &str = "meta";
const CA_KEY: &str = "cluster_ca";
const MIGRATION_KEY: &str = "migration";

/// Pure-Rust embedded [`CtrlStore`] implementation backed by `redb`.
#[derive(Clone, Debug)]
pub struct RedbCtrlStore {
    db: Arc<Database>,
    rev_tx: broadcast::Sender<Revision>,
    dns_rev_tx: broadcast::Sender<Revision>,
    edge_commit_lock: Arc<Mutex<()>>,
}

impl RedbCtrlStore {
    /// Opens or creates a `redb` database file at `path` and initializes all control-plane tables.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError::Redb`] if creating/opening the database or initializing tables fails.
    pub async fn open(path: impl AsRef<Path>) -> Result<Self, StoreError> {
        let path = path.as_ref().to_path_buf();
        let db = tokio::task::spawn_blocking(move || -> Result<Database, StoreError> {
            let db = Database::create(path)?;
            let txn = db.begin_write()?;
            {
                let _ = txn.open_table(TENANTS)?;
                let _ = txn.open_table(API_TOKENS)?;
                let _ = txn.open_table(API_TOKEN_HASHES)?;
                let _ = txn.open_table(SITES)?;
                let _ = txn.open_table(UPSTREAMS)?;
                let _ = txn.open_table(WAF_PROFILES)?;
                let _ = txn.open_table(CERTS)?;
                let _ = txn.open_table(PURGES)?;
                let _ = txn.open_table(PREFETCHES)?;
                let _ = txn.open_table(JOIN_TOKENS)?;
                let _ = txn.open_table(JOIN_TOKEN_HASHES)?;
                let _ = txn.open_table(NODES)?;
                let _ = txn.open_table(ACME_ACCOUNTS)?;
                let _ = txn.open_table(ACME_CERTS)?;
                let _ = txn.open_table(ACME_RENEWAL)?;
                let _ = txn.open_table(CHANGELOG)?;
                let _ = txn.open_table(LEASES)?;
                let _ = txn.open_table(DNS_ZONES)?;
                let _ = txn.open_table(DNS_RECORDS)?;
                let _ = txn.open_table(GSLB_POOLS)?;
                let _ = txn.open_table(DNSSEC_KEYS)?;
                let _ = txn.open_table(GEO_OVERRIDES)?;
                let _ = txn.open_table(DNS_CHANGELOG)?;
                let mut mig_tbl = txn.open_table(MIGRATION_STATE)?;
                if mig_tbl.get(MIGRATION_KEY)?.is_none() {
                    let bytes = serde_json::to_vec(&MigrationState::default())?;
                    mig_tbl.insert(MIGRATION_KEY, bytes.as_slice())?;
                }
                let mut meta_tbl = txn.open_table(CLUSTER_META)?;
                if meta_tbl.get(META_KEY)?.is_none() {
                    let bytes = serde_json::to_vec(&ClusterMeta::default())?;
                    meta_tbl.insert(META_KEY, bytes.as_slice())?;
                }
            }
            txn.commit()?;
            Ok(db)
        })
        .await??;

        let (rev_tx, _) = broadcast::channel(256);
        let (dns_rev_tx, _) = broadcast::channel(256);
        Ok(Self {
            db: Arc::new(db),
            rev_tx,
            dns_rev_tx,
            edge_commit_lock: Arc::new(Mutex::new(())),
        })
    }

    async fn read_task<F, T>(&self, f: F) -> Result<T, StoreError>
    where
        F: FnOnce(&redb::ReadTransaction) -> Result<T, StoreError> + Send + 'static,
        T: Send + 'static,
    {
        let db = Arc::clone(&self.db);
        tokio::task::spawn_blocking(move || {
            let txn = db.begin_read()?;
            f(&txn)
        })
        .await?
    }

    async fn write_task<F, T>(&self, f: F) -> Result<T, StoreError>
    where
        F: FnOnce(&WriteTransaction) -> Result<T, StoreError> + Send + 'static,
        T: Send + 'static,
    {
        let db = Arc::clone(&self.db);
        tokio::task::spawn_blocking(move || {
            let txn = db.begin_write()?;
            let out = f(&txn)?;
            txn.commit()?;
            Ok(out)
        })
        .await?
    }

    fn notify_revision(&self, rev: Revision) {
        let _ = self.rev_tx.send(rev);
    }

    fn notify_dns_revision(&self, rev: Revision) {
        let _ = self.dns_rev_tx.send(rev);
    }
}

fn read_meta(txn: &redb::ReadTransaction) -> Result<ClusterMeta, StoreError> {
    let table = txn.open_table(CLUSTER_META)?;
    match table.get(META_KEY)? {
        Some(guard) => Ok(serde_json::from_slice(guard.value())?),
        None => Ok(ClusterMeta::default()),
    }
}

fn read_migration_state_read(txn: &redb::ReadTransaction) -> Result<MigrationState, StoreError> {
    let table = txn.open_table(MIGRATION_STATE)?;
    match table.get(MIGRATION_KEY)? {
        Some(guard) => Ok(serde_json::from_slice(guard.value())?),
        None => Ok(MigrationState::default()),
    }
}

fn read_migration_state_write(txn: &WriteTransaction) -> Result<MigrationState, StoreError> {
    let table = txn.open_table(MIGRATION_STATE)?;
    match table.get(MIGRATION_KEY)? {
        Some(guard) => Ok(serde_json::from_slice(guard.value())?),
        None => Ok(MigrationState::default()),
    }
}

fn validate_edge_commit_in_txn(
    txn: &WriteTransaction,
    event: &StoredRevisionEvent,
) -> Result<(), StoreError> {
    let meta = {
        let tbl = txn.open_table(CLUSTER_META)?;
        match tbl.get(META_KEY)? {
            Some(g) => serde_json::from_slice::<ClusterMeta>(g.value())?,
            None => ClusterMeta::default(),
        }
    };
    let mig = read_migration_state_write(txn)?;

    let sites_tbl = txn.open_table(SITES)?;
    let mut sites = Vec::new();
    for entry in sites_tbl.iter()? {
        let (_, v) = entry?;
        let s = serde_json::from_slice::<SiteConfig>(v.value())?;
        sites.push(project_site_for_limit(&s));
    }

    let upstreams_tbl = txn.open_table(UPSTREAMS)?;
    let mut upstreams = Vec::new();
    for entry in upstreams_tbl.iter()? {
        let (_, v) = entry?;
        let u = serde_json::from_slice::<UpstreamPoolConfig>(v.value())?;
        upstreams.push(project_upstream_for_limit(&u));
    }

    let waf_tbl = txn.open_table(WAF_PROFILES)?;
    let mut waf_profiles = Vec::new();
    for entry in waf_tbl.iter()? {
        let (_, v) = entry?;
        waf_profiles.push(serde_json::from_slice::<WafProfileConfig>(v.value())?);
    }

    let certs_tbl = txn.open_table(CERTS)?;
    let mut certificates = Vec::new();
    for entry in certs_tbl.iter()? {
        let (_, v) = entry?;
        let c = serde_json::from_slice::<CertificateBundleDto>(v.value())?;
        certificates.push(project_certificate_for_limit(&c));
    }

    let purges_tbl = txn.open_table(PURGES)?;
    let mut purge_watermarks = Vec::new();
    for entry in purges_tbl.iter()? {
        let (_, v) = entry?;
        purge_watermarks.push(serde_json::from_slice::<PurgeRequest>(v.value())?);
    }

    let snapshot = EdgeClusterSnapshot {
        revision: Revision::new(meta.current_revision),
        sites,
        upstreams,
        waf_profiles,
        certificates,
        purge_watermarks,
        node_auth_epoch: meta.node_auth_epoch,
    };
    let projected_event = project_event_for_limit(event);
    validate_edge_commit_limits(
        &snapshot,
        mig.cache_epoch,
        mig.earliest_valid_cache_epoch,
        &projected_event,
    )
}

fn append_changelog_in_txn(
    txn: &WriteTransaction,
    op: CtrlDeltaOp,
) -> Result<StoredRevisionEvent, StoreError> {
    let mut meta_tbl = txn.open_table(CLUSTER_META)?;
    let mut meta = match meta_tbl.get(META_KEY)? {
        Some(guard) => serde_json::from_slice::<ClusterMeta>(guard.value())?,
        None => ClusterMeta::default(),
    };
    let next_rev = meta
        .current_revision
        .checked_add(1)
        .ok_or(StoreError::RevisionOverflow)?;
    meta.current_revision = next_rev;
    let meta_bytes = serde_json::to_vec(&meta)?;
    meta_tbl.insert(META_KEY, meta_bytes.as_slice())?;

    let rev = Revision::new(next_rev);
    let event = StoredRevisionEvent {
        revision: rev,
        timestamp_ms: now_unix_ms(),
        op,
    };
    let event_bytes = serde_json::to_vec(&event)?;
    let mut changelog = txn.open_table(CHANGELOG)?;
    changelog.insert(next_rev, event_bytes.as_slice())?;
    Ok(event)
}

fn append_dns_changelog_in_txn(
    txn: &WriteTransaction,
    op: StoredDnsDeltaOp,
) -> Result<Revision, StoreError> {
    let mut meta_tbl = txn.open_table(CLUSTER_META)?;
    let mut meta = match meta_tbl.get(META_KEY)? {
        Some(guard) => serde_json::from_slice::<ClusterMeta>(guard.value())?,
        None => ClusterMeta::default(),
    };
    let next_rev = meta
        .dns_current_revision
        .checked_add(1)
        .ok_or(StoreError::RevisionOverflow)?;
    meta.dns_current_revision = next_rev;
    let meta_bytes = serde_json::to_vec(&meta)?;
    meta_tbl.insert(META_KEY, meta_bytes.as_slice())?;

    let rev = Revision::new(next_rev);
    let event = StoredDnsRevisionEvent {
        revision: rev,
        timestamp_ms: now_unix_ms(),
        op,
    };
    let event_bytes = serde_json::to_vec(&event)?;
    let mut changelog = txn.open_table(DNS_CHANGELOG)?;
    changelog.insert(next_rev, event_bytes.as_slice())?;
    Ok(rev)
}

impl CtrlStore for RedbCtrlStore {
    fn upsert_tenant(&self, tenant: TenantConfig) -> StoreFuture<'_, ()> {
        Box::pin(async move {
            self.write_task(move |txn| {
                let bytes = serde_json::to_vec(&tenant)?;
                let mut tbl = txn.open_table(TENANTS)?;
                tbl.insert(tenant.id.as_str(), bytes.as_slice())?;
                Ok(())
            })
            .await
        })
    }

    fn get_tenant(&self, id: &TenantId) -> StoreFuture<'_, Option<TenantConfig>> {
        let id = id.clone();
        Box::pin(async move {
            self.read_task(move |txn| {
                let tbl = txn.open_table(TENANTS)?;
                match tbl.get(id.as_str())? {
                    Some(v) => Ok(Some(serde_json::from_slice(v.value())?)),
                    None => Ok(None),
                }
            })
            .await
        })
    }

    fn list_tenants(&self) -> StoreFuture<'_, Vec<TenantConfig>> {
        Box::pin(async move {
            self.read_task(|txn| {
                let tbl = txn.open_table(TENANTS)?;
                let mut out = Vec::new();
                for entry in tbl.iter()? {
                    let (_, val) = entry?;
                    out.push(serde_json::from_slice(val.value())?);
                }
                Ok(out)
            })
            .await
        })
    }

    fn delete_tenant(&self, id: &TenantId) -> StoreFuture<'_, bool> {
        let id = id.clone();
        Box::pin(async move {
            self.write_task(move |txn| {
                let mut tbl = txn.open_table(TENANTS)?;
                let existed = tbl.remove(id.as_str())?.is_some();
                Ok(existed)
            })
            .await
        })
    }

    fn create_token(
        &self,
        dto: ApiTokenDto,
        token_sha256: [u8; 32],
    ) -> StoreFuture<'_, ApiTokenDto> {
        Box::pin(async move {
            self.write_task(move |txn| {
                let mut hashes = txn.open_table(API_TOKEN_HASHES)?;
                if hashes.get(token_sha256)?.is_some() {
                    return Err(StoreError::InvalidInput(
                        "duplicate API token digest".to_owned(),
                    ));
                }
                let mut tokens = txn.open_table(API_TOKENS)?;
                if tokens.get(dto.id.as_str())?.is_some() {
                    return Err(StoreError::InvalidInput(format!(
                        "duplicate API token id `{}`",
                        dto.id
                    )));
                }
                let rec = StoredApiToken {
                    dto: dto.clone(),
                    token_sha256,
                    revoked: false,
                };
                let bytes = serde_json::to_vec(&rec)?;
                tokens.insert(dto.id.as_str(), bytes.as_slice())?;
                hashes.insert(token_sha256, dto.id.as_str())?;
                Ok(dto)
            })
            .await
        })
    }

    fn verify_token(&self, raw_token: &str, now_ms: u64) -> StoreFuture<'_, Option<ApiTokenDto>> {
        let digest = sha256_bytes(raw_token.as_bytes());
        Box::pin(async move {
            self.read_task(move |txn| {
                let hashes = txn.open_table(API_TOKEN_HASHES)?;
                let Some(id_guard) = hashes.get(digest)? else {
                    return Ok(None);
                };
                let tokens = txn.open_table(API_TOKENS)?;
                let Some(tok_guard) = tokens.get(id_guard.value())? else {
                    return Ok(None);
                };
                let rec: StoredApiToken = serde_json::from_slice(tok_guard.value())?;
                if rec.revoked {
                    return Ok(None);
                }
                if rec.dto.expires_at_ms.is_some_and(|exp| now_ms >= exp) {
                    return Ok(None);
                }
                Ok(Some(rec.dto))
            })
            .await
        })
    }

    fn list_tokens(&self, tenant_id: Option<&TenantId>) -> StoreFuture<'_, Vec<ApiTokenDto>> {
        let tenant_id = tenant_id.cloned();
        Box::pin(async move {
            self.read_task(move |txn| {
                let tbl = txn.open_table(API_TOKENS)?;
                let mut out = Vec::new();
                for entry in tbl.iter()? {
                    let (_, val) = entry?;
                    let rec: StoredApiToken = serde_json::from_slice(val.value())?;
                    if rec.revoked {
                        continue;
                    }
                    if let Some(ref tid) = tenant_id
                        && rec.dto.tenant_id.as_ref() != Some(tid)
                    {
                        continue;
                    }
                    out.push(rec.dto);
                }
                Ok(out)
            })
            .await
        })
    }

    fn revoke_token(&self, token_id: &str) -> StoreFuture<'_, bool> {
        let token_id = token_id.to_owned();
        Box::pin(async move {
            self.write_task(move |txn| {
                let mut tbl = txn.open_table(API_TOKENS)?;
                let existing = tbl
                    .get(token_id.as_str())?
                    .map(|g| serde_json::from_slice::<StoredApiToken>(g.value()))
                    .transpose()?;
                let Some(mut rec) = existing else {
                    return Ok(false);
                };
                rec.revoked = true;
                let bytes = serde_json::to_vec(&rec)?;
                tbl.insert(token_id.as_str(), bytes.as_slice())?;
                Ok(true)
            })
            .await
        })
    }

    fn has_any_admin_token(&self, now_ms: u64) -> StoreFuture<'_, bool> {
        Box::pin(async move {
            self.read_task(move |txn| {
                let tbl = txn.open_table(API_TOKENS)?;
                for entry in tbl.iter()? {
                    let (_, val) = entry?;
                    let rec: StoredApiToken = serde_json::from_slice(val.value())?;
                    if !rec.revoked
                        && rec.dto.role == ApiTokenRole::Admin
                        && rec.dto.expires_at_ms.is_none_or(|exp| now_ms < exp)
                    {
                        return Ok(true);
                    }
                }
                Ok(false)
            })
            .await
        })
    }

    fn ensure_bootstrap_admin_token(
        &self,
        dto: ApiTokenDto,
        token_sha256: [u8; 32],
        now_ms: u64,
    ) -> StoreFuture<'_, bool> {
        Box::pin(async move {
            if dto.role != ApiTokenRole::Admin {
                return Err(StoreError::InvalidInput(
                    "bootstrap token must have Admin role".to_owned(),
                ));
            }
            self.write_task(move |txn| {
                let mut tokens = txn.open_table(API_TOKENS)?;
                for entry in tokens.iter()? {
                    let (_, val) = entry?;
                    let rec: StoredApiToken = serde_json::from_slice(val.value())?;
                    if !rec.revoked
                        && rec.dto.role == ApiTokenRole::Admin
                        && rec.dto.expires_at_ms.is_none_or(|exp| now_ms < exp)
                    {
                        return Ok(false);
                    }
                }
                let mut hashes = txn.open_table(API_TOKEN_HASHES)?;
                if hashes.get(token_sha256)?.is_some() {
                    return Err(StoreError::InvalidInput(
                        "duplicate bootstrap API token digest".to_owned(),
                    ));
                }
                let rec = StoredApiToken {
                    dto: dto.clone(),
                    token_sha256,
                    revoked: false,
                };
                let bytes = serde_json::to_vec(&rec)?;
                tokens.insert(dto.id.as_str(), bytes.as_slice())?;
                hashes.insert(token_sha256, dto.id.as_str())?;
                Ok(true)
            })
            .await
        })
    }

    fn upsert_site(&self, site: SiteConfig) -> StoreFuture<'_, Revision> {
        Box::pin(async move {
            let _commit_guard = self.edge_commit_lock.lock().await;
            let rev = self
                .write_task(move |txn| {
                    let bytes = serde_json::to_vec(&site)?;
                    {
                        let mut tbl = txn.open_table(SITES)?;
                        tbl.insert(site.id.as_str(), bytes.as_slice())?;
                    }
                    let event =
                        append_changelog_in_txn(txn, CtrlDeltaOp::UpsertSite(Box::new(site)))?;
                    validate_edge_commit_in_txn(txn, &event)?;
                    Ok(event.revision)
                })
                .await?;
            self.notify_revision(rev);
            Ok(rev)
        })
    }

    fn get_site(&self, id: &SiteId) -> StoreFuture<'_, Option<SiteConfig>> {
        let id = id.clone();
        Box::pin(async move {
            self.read_task(move |txn| {
                let tbl = txn.open_table(SITES)?;
                match tbl.get(id.as_str())? {
                    Some(v) => Ok(Some(serde_json::from_slice(v.value())?)),
                    None => Ok(None),
                }
            })
            .await
        })
    }

    fn list_sites(&self, tenant_id: Option<&TenantId>) -> StoreFuture<'_, Vec<SiteConfig>> {
        let tenant_id = tenant_id.cloned();
        Box::pin(async move {
            self.read_task(move |txn| {
                let tbl = txn.open_table(SITES)?;
                let mut out = Vec::new();
                for entry in tbl.iter()? {
                    let (_, val) = entry?;
                    let site: SiteConfig = serde_json::from_slice(val.value())?;
                    if tenant_id.as_ref().is_none_or(|t| &site.tenant_id == t) {
                        out.push(site);
                    }
                }
                Ok(out)
            })
            .await
        })
    }

    fn delete_site(&self, id: &SiteId) -> StoreFuture<'_, Option<Revision>> {
        let id = id.clone();
        Box::pin(async move {
            let _commit_guard = self.edge_commit_lock.lock().await;
            let rev = self
                .write_task(move |txn| {
                    let existed = {
                        let mut tbl = txn.open_table(SITES)?;
                        tbl.remove(id.as_str())?.is_some()
                    };
                    if !existed {
                        return Ok(None);
                    }
                    let event = append_changelog_in_txn(txn, CtrlDeltaOp::DeleteSite(id))?;
                    validate_edge_commit_in_txn(txn, &event)?;
                    Ok(Some(event.revision))
                })
                .await?;
            if let Some(r) = rev {
                self.notify_revision(r);
            }
            Ok(rev)
        })
    }

    fn upsert_upstream_pool(&self, pool: UpstreamPoolConfig) -> StoreFuture<'_, Revision> {
        Box::pin(async move {
            let _commit_guard = self.edge_commit_lock.lock().await;
            let rev = self
                .write_task(move |txn| {
                    let bytes = serde_json::to_vec(&pool)?;
                    {
                        let mut tbl = txn.open_table(UPSTREAMS)?;
                        tbl.insert(pool.id.as_str(), bytes.as_slice())?;
                    }
                    let event =
                        append_changelog_in_txn(txn, CtrlDeltaOp::UpsertUpstream(Box::new(pool)))?;
                    validate_edge_commit_in_txn(txn, &event)?;
                    Ok(event.revision)
                })
                .await?;
            self.notify_revision(rev);
            Ok(rev)
        })
    }

    fn get_upstream_pool(
        &self,
        id: &UpstreamPoolId,
    ) -> StoreFuture<'_, Option<UpstreamPoolConfig>> {
        let id = id.clone();
        Box::pin(async move {
            self.read_task(move |txn| {
                let tbl = txn.open_table(UPSTREAMS)?;
                match tbl.get(id.as_str())? {
                    Some(v) => Ok(Some(serde_json::from_slice(v.value())?)),
                    None => Ok(None),
                }
            })
            .await
        })
    }

    fn list_upstream_pools(
        &self,
        tenant_id: Option<&TenantId>,
    ) -> StoreFuture<'_, Vec<UpstreamPoolConfig>> {
        let tenant_id = tenant_id.cloned();
        Box::pin(async move {
            self.read_task(move |txn| {
                let tbl = txn.open_table(UPSTREAMS)?;
                let mut out = Vec::new();
                for entry in tbl.iter()? {
                    let (_, val) = entry?;
                    let pool: UpstreamPoolConfig = serde_json::from_slice(val.value())?;
                    if tenant_id.as_ref().is_none_or(|t| &pool.tenant_id == t) {
                        out.push(pool);
                    }
                }
                Ok(out)
            })
            .await
        })
    }

    fn delete_upstream_pool(&self, id: &UpstreamPoolId) -> StoreFuture<'_, Option<Revision>> {
        let id = id.clone();
        Box::pin(async move {
            let _commit_guard = self.edge_commit_lock.lock().await;
            let rev = self
                .write_task(move |txn| {
                    let existed = {
                        let mut tbl = txn.open_table(UPSTREAMS)?;
                        tbl.remove(id.as_str())?.is_some()
                    };
                    if !existed {
                        return Ok(None);
                    }
                    let event = append_changelog_in_txn(txn, CtrlDeltaOp::DeleteUpstream(id))?;
                    validate_edge_commit_in_txn(txn, &event)?;
                    Ok(Some(event.revision))
                })
                .await?;
            if let Some(r) = rev {
                self.notify_revision(r);
            }
            Ok(rev)
        })
    }

    fn upsert_waf_profile(&self, profile: WafProfileConfig) -> StoreFuture<'_, Revision> {
        Box::pin(async move {
            let _commit_guard = self.edge_commit_lock.lock().await;
            let rev = self
                .write_task(move |txn| {
                    let bytes = serde_json::to_vec(&profile)?;
                    {
                        let mut tbl = txn.open_table(WAF_PROFILES)?;
                        tbl.insert(profile.id.as_str(), bytes.as_slice())?;
                    }
                    let event = append_changelog_in_txn(
                        txn,
                        CtrlDeltaOp::UpsertWafProfile(Box::new(profile)),
                    )?;
                    validate_edge_commit_in_txn(txn, &event)?;
                    Ok(event.revision)
                })
                .await?;
            self.notify_revision(rev);
            Ok(rev)
        })
    }

    fn get_waf_profile(&self, id: &WafProfileId) -> StoreFuture<'_, Option<WafProfileConfig>> {
        let id = id.clone();
        Box::pin(async move {
            self.read_task(move |txn| {
                let tbl = txn.open_table(WAF_PROFILES)?;
                match tbl.get(id.as_str())? {
                    Some(v) => Ok(Some(serde_json::from_slice(v.value())?)),
                    None => Ok(None),
                }
            })
            .await
        })
    }

    fn list_waf_profiles(
        &self,
        tenant_id: Option<&TenantId>,
    ) -> StoreFuture<'_, Vec<WafProfileConfig>> {
        let tenant_id = tenant_id.cloned();
        Box::pin(async move {
            self.read_task(move |txn| {
                let tbl = txn.open_table(WAF_PROFILES)?;
                let mut out = Vec::new();
                for entry in tbl.iter()? {
                    let (_, val) = entry?;
                    let profile: WafProfileConfig = serde_json::from_slice(val.value())?;
                    if tenant_id
                        .as_ref()
                        .is_none_or(|t| profile.tenant_id.as_ref() == Some(t))
                    {
                        out.push(profile);
                    }
                }
                Ok(out)
            })
            .await
        })
    }

    fn delete_waf_profile(&self, id: &WafProfileId) -> StoreFuture<'_, Option<Revision>> {
        let id = id.clone();
        Box::pin(async move {
            let _commit_guard = self.edge_commit_lock.lock().await;
            let rev = self
                .write_task(move |txn| {
                    let existed = {
                        let mut tbl = txn.open_table(WAF_PROFILES)?;
                        tbl.remove(id.as_str())?.is_some()
                    };
                    if !existed {
                        return Ok(None);
                    }
                    let event = append_changelog_in_txn(txn, CtrlDeltaOp::DeleteWafProfile(id))?;
                    validate_edge_commit_in_txn(txn, &event)?;
                    Ok(Some(event.revision))
                })
                .await?;
            if let Some(r) = rev {
                self.notify_revision(r);
            }
            Ok(rev)
        })
    }

    fn upsert_certificate(&self, cert: CertificateBundleDto) -> StoreFuture<'_, Revision> {
        Box::pin(async move {
            let _commit_guard = self.edge_commit_lock.lock().await;
            let rev = self
                .write_task(move |txn| {
                    let bytes = serde_json::to_vec(&cert)?;
                    {
                        let mut tbl = txn.open_table(CERTS)?;
                        tbl.insert(cert.id.as_str(), bytes.as_slice())?;
                    }
                    let event =
                        append_changelog_in_txn(txn, CtrlDeltaOp::UpsertCert(Box::new(cert)))?;
                    validate_edge_commit_in_txn(txn, &event)?;
                    Ok(event.revision)
                })
                .await?;
            self.notify_revision(rev);
            Ok(rev)
        })
    }

    fn get_certificate(&self, id: &CertId) -> StoreFuture<'_, Option<CertificateBundleDto>> {
        let id = id.clone();
        Box::pin(async move {
            self.read_task(move |txn| {
                let tbl = txn.open_table(CERTS)?;
                match tbl.get(id.as_str())? {
                    Some(v) => Ok(Some(serde_json::from_slice(v.value())?)),
                    None => Ok(None),
                }
            })
            .await
        })
    }

    fn list_certificates(
        &self,
        tenant_id: Option<&TenantId>,
    ) -> StoreFuture<'_, Vec<CertificateBundleDto>> {
        let tenant_id = tenant_id.cloned();
        Box::pin(async move {
            self.read_task(move |txn| {
                let tbl = txn.open_table(CERTS)?;
                let mut out = Vec::new();
                for entry in tbl.iter()? {
                    let (_, val) = entry?;
                    let cert: CertificateBundleDto = serde_json::from_slice(val.value())?;
                    if tenant_id.as_ref().is_none_or(|t| &cert.tenant_id == t) {
                        out.push(cert);
                    }
                }
                Ok(out)
            })
            .await
        })
    }

    fn delete_certificate(&self, id: &CertId) -> StoreFuture<'_, Option<Revision>> {
        let id = id.clone();
        Box::pin(async move {
            let _commit_guard = self.edge_commit_lock.lock().await;
            let rev = self
                .write_task(move |txn| {
                    let existed = {
                        let mut tbl = txn.open_table(CERTS)?;
                        tbl.remove(id.as_str())?.is_some()
                    };
                    if !existed {
                        return Ok(None);
                    }
                    let event = append_changelog_in_txn(txn, CtrlDeltaOp::DeleteCert(id))?;
                    validate_edge_commit_in_txn(txn, &event)?;
                    Ok(Some(event.revision))
                })
                .await?;
            if let Some(r) = rev {
                self.notify_revision(r);
            }
            Ok(rev)
        })
    }

    fn record_purge(&self, purge: PurgeRequest) -> StoreFuture<'_, Revision> {
        Box::pin(async move {
            let _commit_guard = self.edge_commit_lock.lock().await;
            let rev = self
                .write_task(move |txn| {
                    let bytes = serde_json::to_vec(&purge)?;
                    let event = append_changelog_in_txn(txn, CtrlDeltaOp::Purge(purge))?;
                    {
                        let mut tbl = txn.open_table(PURGES)?;
                        tbl.insert(event.revision.as_u64(), bytes.as_slice())?;
                    }
                    validate_edge_commit_in_txn(txn, &event)?;
                    Ok(event.revision)
                })
                .await?;
            self.notify_revision(rev);
            Ok(rev)
        })
    }

    fn list_purges(
        &self,
        site_id: Option<&SiteId>,
        limit: usize,
    ) -> StoreFuture<'_, Vec<PurgeRequest>> {
        let site_id = site_id.cloned();
        Box::pin(async move {
            self.read_task(move |txn| {
                let tbl = txn.open_table(PURGES)?;
                let mut out = Vec::new();
                for entry in tbl.iter()?.rev() {
                    if out.len() >= limit {
                        break;
                    }
                    let (_, val) = entry?;
                    let purge: PurgeRequest = serde_json::from_slice(val.value())?;
                    if site_id.as_ref().is_none_or(|s| &purge.site_id == s) {
                        out.push(purge);
                    }
                }
                Ok(out)
            })
            .await
        })
    }

    fn record_prefetch(&self, prefetch: PrefetchRequest) -> StoreFuture<'_, Revision> {
        Box::pin(async move {
            let _commit_guard = self.edge_commit_lock.lock().await;
            let rev = self
                .write_task(move |txn| {
                    let bytes = serde_json::to_vec(&prefetch)?;
                    let event = append_changelog_in_txn(txn, CtrlDeltaOp::Prefetch(prefetch))?;
                    {
                        let mut tbl = txn.open_table(PREFETCHES)?;
                        tbl.insert(event.revision.as_u64(), bytes.as_slice())?;
                    }
                    validate_edge_commit_in_txn(txn, &event)?;
                    Ok(event.revision)
                })
                .await?;
            self.notify_revision(rev);
            Ok(rev)
        })
    }

    fn list_prefetches(
        &self,
        site_id: Option<&SiteId>,
        limit: usize,
    ) -> StoreFuture<'_, Vec<PrefetchRequest>> {
        let site_id = site_id.cloned();
        Box::pin(async move {
            self.read_task(move |txn| {
                let tbl = txn.open_table(PREFETCHES)?;
                let mut out = Vec::new();
                for entry in tbl.iter()?.rev() {
                    if out.len() >= limit {
                        break;
                    }
                    let (_, val) = entry?;
                    let prefetch: PrefetchRequest = serde_json::from_slice(val.value())?;
                    if site_id.as_ref().is_none_or(|s| &prefetch.site_id == s) {
                        out.push(prefetch);
                    }
                }
                Ok(out)
            })
            .await
        })
    }

    fn create_join_token(&self, token: CreateJoinToken) -> StoreFuture<'_, JoinTokenInfo> {
        Box::pin(async move {
            self.write_task(move |txn| {
                let mut hashes = txn.open_table(JOIN_TOKEN_HASHES)?;
                if hashes.get(token.token_sha256)?.is_some() {
                    return Err(StoreError::InvalidInput(
                        "duplicate join token digest".to_owned(),
                    ));
                }
                let mut tokens = txn.open_table(JOIN_TOKENS)?;
                if tokens.get(token.token_id.as_str())?.is_some() {
                    return Err(StoreError::InvalidInput(format!(
                        "duplicate join token id `{}`",
                        token.token_id
                    )));
                }
                let info = JoinTokenInfo {
                    token_id: token.token_id,
                    node_id: token.node_id,
                    created_at_ms: token.created_at_ms,
                    expires_at_ms: token.expires_at_ms,
                    consumed: false,
                };
                let rec = StoredJoinToken {
                    info: info.clone(),
                    token_sha256: token.token_sha256,
                };
                let bytes = serde_json::to_vec(&rec)?;
                tokens.insert(info.token_id.as_str(), bytes.as_slice())?;
                hashes.insert(token.token_sha256, info.token_id.as_str())?;
                Ok(info)
            })
            .await
        })
    }

    fn list_join_tokens(&self) -> StoreFuture<'_, Vec<JoinTokenInfo>> {
        Box::pin(async move {
            self.read_task(|txn| {
                let tbl = txn.open_table(JOIN_TOKENS)?;
                let mut out = Vec::new();
                for entry in tbl.iter()? {
                    let (_, val) = entry?;
                    let rec: StoredJoinToken = serde_json::from_slice(val.value())?;
                    out.push(rec.info);
                }
                Ok(out)
            })
            .await
        })
    }

    fn consume_join_token_and_enroll(
        &self,
        raw_join_token: &str,
        node_id: &NodeId,
        now_ms: u64,
    ) -> StoreFuture<'_, JoinTokenInfo> {
        let digest = sha256_bytes(raw_join_token.as_bytes());
        let node_id = node_id.clone();
        Box::pin(async move {
            self.write_task(move |txn| {
                let token_id = {
                    let hashes = txn.open_table(JOIN_TOKEN_HASHES)?;
                    let Some(guard) = hashes.get(digest)? else {
                        return Err(StoreError::InvalidJoinToken);
                    };
                    guard.value().to_owned()
                };

                let mut tokens = txn.open_table(JOIN_TOKENS)?;
                let Some(tok_guard) = tokens.get(token_id.as_str())? else {
                    return Err(StoreError::InvalidJoinToken);
                };
                let mut rec: StoredJoinToken = serde_json::from_slice(tok_guard.value())?;
                drop(tok_guard);

                if rec.info.consumed {
                    return Err(StoreError::JoinTokenAlreadyUsed);
                }
                if now_ms > rec.info.expires_at_ms {
                    return Err(StoreError::JoinTokenExpired);
                }
                if let Some(ref expected) = rec.info.node_id
                    && expected != &node_id
                {
                    return Err(StoreError::JoinTokenNodeMismatch {
                        expected: expected.to_string(),
                        actual: node_id.to_string(),
                    });
                }

                rec.info.consumed = true;
                let tok_bytes = serde_json::to_vec(&rec)?;
                tokens.insert(token_id.as_str(), tok_bytes.as_slice())?;

                let mut nodes = txn.open_table(NODES)?;
                let existing = nodes
                    .get(node_id.as_str())?
                    .map(|g| serde_json::from_slice::<NodeStatusDto>(g.value()))
                    .transpose()?;
                let node_status = match existing {
                    Some(mut prev) => {
                        prev.last_seen_ms = now_ms;
                        prev
                    }
                    None => NodeStatusDto {
                        node_id: node_id.clone(),
                        applied_rev: Revision::ZERO,
                        uptime_secs: 0,
                        active_conns: 0,
                        last_seen_ms: now_ms,
                        connected: false,
                        cert_not_after_unix: None,
                        capabilities: Vec::new(),
                    },
                };
                let node_bytes = serde_json::to_vec(&node_status)?;
                nodes.insert(node_id.as_str(), node_bytes.as_slice())?;

                Ok(rec.info)
            })
            .await
        })
    }

    fn upsert_node_status(&self, status: NodeStatusDto) -> StoreFuture<'_, ()> {
        Box::pin(async move {
            self.write_task(move |txn| {
                let bytes = serde_json::to_vec(&status)?;
                let mut tbl = txn.open_table(NODES)?;
                tbl.insert(status.node_id.as_str(), bytes.as_slice())?;
                Ok(())
            })
            .await
        })
    }

    fn get_node(&self, node_id: &NodeId) -> StoreFuture<'_, Option<NodeStatusDto>> {
        let node_id = node_id.clone();
        Box::pin(async move {
            self.read_task(move |txn| {
                let tbl = txn.open_table(NODES)?;
                match tbl.get(node_id.as_str())? {
                    Some(v) => Ok(Some(serde_json::from_slice(v.value())?)),
                    None => Ok(None),
                }
            })
            .await
        })
    }

    fn list_nodes(&self) -> StoreFuture<'_, Vec<NodeStatusDto>> {
        Box::pin(async move {
            self.read_task(|txn| {
                let tbl = txn.open_table(NODES)?;
                let mut out = Vec::new();
                for entry in tbl.iter()? {
                    let (_, val) = entry?;
                    out.push(serde_json::from_slice(val.value())?);
                }
                Ok(out)
            })
            .await
        })
    }

    fn load_acme_account(
        &self,
        account_id: &str,
    ) -> StoreFuture<'_, Option<StoredAcmeAccountRecord>> {
        let account_id = account_id.to_owned();
        Box::pin(async move {
            self.read_task(move |txn| {
                let tbl = txn.open_table(ACME_ACCOUNTS)?;
                match tbl.get(account_id.as_str())? {
                    Some(v) => Ok(Some(serde_json::from_slice(v.value())?)),
                    None => Ok(None),
                }
            })
            .await
        })
    }

    fn save_acme_account(&self, record: StoredAcmeAccountRecord) -> StoreFuture<'_, ()> {
        Box::pin(async move {
            self.write_task(move |txn| {
                let bytes = serde_json::to_vec(&record)?;
                let mut tbl = txn.open_table(ACME_ACCOUNTS)?;
                tbl.insert(record.account_id.as_str(), bytes.as_slice())?;
                Ok(())
            })
            .await
        })
    }

    fn load_acme_cert(&self, cert_name: &str) -> StoreFuture<'_, Option<StoredAcmeCertRecord>> {
        let cert_name = cert_name.to_owned();
        Box::pin(async move {
            self.read_task(move |txn| {
                let tbl = txn.open_table(ACME_CERTS)?;
                match tbl.get(cert_name.as_str())? {
                    Some(v) => Ok(Some(serde_json::from_slice(v.value())?)),
                    None => Ok(None),
                }
            })
            .await
        })
    }

    fn save_acme_cert(&self, record: StoredAcmeCertRecord) -> StoreFuture<'_, ()> {
        Box::pin(async move {
            self.write_task(move |txn| {
                let bytes = serde_json::to_vec(&record)?;
                let mut tbl = txn.open_table(ACME_CERTS)?;
                tbl.insert(record.cert_name.as_str(), bytes.as_slice())?;
                Ok(())
            })
            .await
        })
    }

    fn list_acme_certs(&self) -> StoreFuture<'_, Vec<String>> {
        Box::pin(async move {
            self.read_task(|txn| {
                let tbl = txn.open_table(ACME_CERTS)?;
                let mut out = Vec::new();
                for entry in tbl.iter()? {
                    let (key, _) = entry?;
                    out.push(key.value().to_owned());
                }
                Ok(out)
            })
            .await
        })
    }

    fn load_acme_renewal_state(&self, cert_name: &str) -> StoreFuture<'_, Option<String>> {
        let cert_name = cert_name.to_owned();
        Box::pin(async move {
            self.read_task(move |txn| {
                let tbl = txn.open_table(ACME_RENEWAL)?;
                Ok(tbl.get(cert_name.as_str())?.map(|v| v.value().to_owned()))
            })
            .await
        })
    }

    fn save_acme_renewal_state(&self, cert_name: &str, state_json: &str) -> StoreFuture<'_, ()> {
        let cert_name = cert_name.to_owned();
        let state_json = state_json.to_owned();
        Box::pin(async move {
            self.write_task(move |txn| {
                let mut tbl = txn.open_table(ACME_RENEWAL)?;
                tbl.insert(cert_name.as_str(), state_json.as_str())?;
                Ok(())
            })
            .await
        })
    }

    fn get_cluster_ca(&self) -> StoreFuture<'_, Option<ClusterCaState>> {
        Box::pin(async move {
            self.read_task(|txn| {
                let tbl = txn.open_table(CLUSTER_META)?;
                match tbl.get(CA_KEY)? {
                    Some(v) => Ok(Some(serde_json::from_slice(v.value())?)),
                    None => Ok(None),
                }
            })
            .await
        })
    }

    fn save_cluster_ca_if_absent(&self, state: ClusterCaState) -> StoreFuture<'_, ClusterCaState> {
        Box::pin(async move {
            self.write_task(move |txn| {
                let mut tbl = txn.open_table(CLUSTER_META)?;
                if let Some(existing) = tbl.get(CA_KEY)? {
                    return Ok(serde_json::from_slice(existing.value())?);
                }
                let bytes = serde_json::to_vec(&state)?;
                tbl.insert(CA_KEY, bytes.as_slice())?;
                Ok(state)
            })
            .await
        })
    }

    fn set_cluster_ca(&self, state: ClusterCaState) -> StoreFuture<'_, ()> {
        Box::pin(async move {
            self.write_task(move |txn| {
                let mut tbl = txn.open_table(CLUSTER_META)?;
                let bytes = serde_json::to_vec(&state)?;
                tbl.insert(CA_KEY, bytes.as_slice())?;
                Ok(())
            })
            .await
        })
    }

    fn current_revision(&self) -> StoreFuture<'_, Revision> {
        Box::pin(async move {
            self.read_task(|txn| Ok(Revision::new(read_meta(txn)?.current_revision)))
                .await
        })
    }

    fn list_events_since<'a>(
        &'a self,
        since: Revision,
        cipher: &'a EnvelopeCipher,
    ) -> StoreFuture<'a, DeltaResult> {
        Box::pin(async move {
            let (meta, raw_events) = self
                .read_task(move |txn| {
                    let meta = read_meta(txn)?;
                    if since.as_u64() > meta.current_revision {
                        return Ok((meta, Vec::new()));
                    }
                    if since.as_u64() == meta.current_revision {
                        return Ok((meta, Vec::new()));
                    }
                    let needed_first = since.as_u64().saturating_add(1);
                    if needed_first < meta.earliest_retained_revision {
                        return Ok((meta, Vec::new()));
                    }
                    let tbl = txn.open_table(CHANGELOG)?;
                    let mut events = Vec::new();
                    for entry in tbl.range(needed_first..=meta.current_revision)? {
                        let (_, val) = entry?;
                        let ev: StoredRevisionEvent = serde_json::from_slice(val.value())?;
                        events.push(ev);
                    }
                    Ok((meta, events))
                })
                .await?;

            if since.as_u64() > meta.current_revision {
                return Ok(DeltaResult::SnapshotRequired);
            }
            if since.as_u64() == meta.current_revision {
                return Ok(DeltaResult::Deltas(Vec::new()));
            }
            let needed_first = since.as_u64().saturating_add(1);
            if needed_first < meta.earliest_retained_revision {
                return Ok(DeltaResult::SnapshotRequired);
            }

            let expected_count = usize::try_from(meta.current_revision - since.as_u64())
                .map_err(|_| StoreError::RevisionOverflow)?;
            if raw_events.len() != expected_count {
                return Ok(DeltaResult::SnapshotRequired);
            }
            let mut projected = Vec::with_capacity(raw_events.len());
            for (idx, ev) in raw_events.iter().enumerate() {
                let expected_rev = needed_first + u64::try_from(idx).unwrap_or(u64::MAX);
                if ev.revision.as_u64() != expected_rev {
                    return Ok(DeltaResult::SnapshotRequired);
                }
                projected.push(project_revision_event(ev, cipher)?);
            }
            Ok(DeltaResult::Deltas(projected))
        })
    }

    fn build_edge_snapshot<'a>(
        &'a self,
        cipher: &'a EnvelopeCipher,
    ) -> StoreFuture<'a, EdgeClusterSnapshot> {
        Box::pin(async move {
            let (meta, raw_sites, raw_upstreams, waf_profiles, raw_certs, purge_watermarks) = self
                .read_task(|txn| {
                    let meta = read_meta(txn)?;

                    let sites_tbl = txn.open_table(SITES)?;
                    let mut raw_sites = Vec::new();
                    for entry in sites_tbl.iter()? {
                        let (_, v) = entry?;
                        raw_sites.push(serde_json::from_slice::<SiteConfig>(v.value())?);
                    }

                    let upstreams_tbl = txn.open_table(UPSTREAMS)?;
                    let mut raw_upstreams = Vec::new();
                    for entry in upstreams_tbl.iter()? {
                        let (_, v) = entry?;
                        raw_upstreams
                            .push(serde_json::from_slice::<UpstreamPoolConfig>(v.value())?);
                    }

                    let waf_tbl = txn.open_table(WAF_PROFILES)?;
                    let mut waf_profiles = Vec::new();
                    for entry in waf_tbl.iter()? {
                        let (_, v) = entry?;
                        waf_profiles.push(serde_json::from_slice::<WafProfileConfig>(v.value())?);
                    }

                    let certs_tbl = txn.open_table(CERTS)?;
                    let mut raw_certs = Vec::new();
                    for entry in certs_tbl.iter()? {
                        let (_, v) = entry?;
                        raw_certs.push(serde_json::from_slice::<CertificateBundleDto>(v.value())?);
                    }

                    let purges_tbl = txn.open_table(PURGES)?;
                    let mut purge_watermarks = Vec::new();
                    for entry in purges_tbl.iter()? {
                        let (_, v) = entry?;
                        purge_watermarks.push(serde_json::from_slice::<PurgeRequest>(v.value())?);
                    }

                    Ok((
                        meta,
                        raw_sites,
                        raw_upstreams,
                        waf_profiles,
                        raw_certs,
                        purge_watermarks,
                    ))
                })
                .await?;

            let mut sites = Vec::with_capacity(raw_sites.len());
            for s in &raw_sites {
                sites.push(project_site(s, cipher)?);
            }
            let mut upstreams = Vec::with_capacity(raw_upstreams.len());
            for u in &raw_upstreams {
                upstreams.push(project_upstream(u, cipher)?);
            }
            let mut certificates = Vec::with_capacity(raw_certs.len());
            for c in &raw_certs {
                certificates.push(project_certificate(c, cipher)?);
            }

            Ok(EdgeClusterSnapshot {
                revision: Revision::new(meta.current_revision),
                sites,
                upstreams,
                waf_profiles,
                certificates,
                purge_watermarks,
                node_auth_epoch: meta.node_auth_epoch,
            })
        })
    }

    fn compact_changelog_before(&self, keep_from_rev: Revision) -> StoreFuture<'_, u64> {
        Box::pin(async move {
            self.write_task(move |txn| {
                let mut meta_tbl = txn.open_table(CLUSTER_META)?;
                let mut meta = match meta_tbl.get(META_KEY)? {
                    Some(guard) => serde_json::from_slice::<ClusterMeta>(guard.value())?,
                    None => ClusterMeta::default(),
                };
                let target = keep_from_rev
                    .as_u64()
                    .min(meta.current_revision.saturating_add(1));
                if target > meta.earliest_retained_revision {
                    meta.earliest_retained_revision = target;
                    let bytes = serde_json::to_vec(&meta)?;
                    meta_tbl.insert(META_KEY, bytes.as_slice())?;
                }

                let mut changelog = txn.open_table(CHANGELOG)?;
                let keys: Vec<u64> = changelog
                    .range(..target)?
                    .map(|r| r.map(|(k, _)| k.value()))
                    .collect::<Result<Vec<_>, _>>()?;
                let removed = u64::try_from(keys.len()).unwrap_or(u64::MAX);
                for key in keys {
                    let _ = changelog.remove(key)?;
                }
                Ok(removed)
            })
            .await
        })
    }

    fn subscribe_revisions(&self) -> Option<broadcast::Receiver<Revision>> {
        Some(self.rev_tx.subscribe())
    }

    fn upsert_dns_zone(&self, zone: DnsZoneConfig) -> StoreFuture<'_, Revision> {
        Box::pin(async move {
            let rev = self
                .write_task(move |txn| {
                    let bytes = serde_json::to_vec(&zone)?;
                    {
                        let mut tbl = txn.open_table(DNS_ZONES)?;
                        tbl.insert(zone.id.as_str(), bytes.as_slice())?;
                    }
                    append_dns_changelog_in_txn(txn, StoredDnsDeltaOp::UpsertZone(Box::new(zone)))
                })
                .await?;
            self.notify_dns_revision(rev);
            Ok(rev)
        })
    }

    fn get_dns_zone(&self, id: &DnsZoneId) -> StoreFuture<'_, Option<DnsZoneConfig>> {
        let id = id.clone();
        Box::pin(async move {
            self.read_task(move |txn| {
                let tbl = txn.open_table(DNS_ZONES)?;
                match tbl.get(id.as_str())? {
                    Some(v) => Ok(Some(serde_json::from_slice(v.value())?)),
                    None => Ok(None),
                }
            })
            .await
        })
    }

    fn list_dns_zones(&self, tenant_id: Option<&TenantId>) -> StoreFuture<'_, Vec<DnsZoneConfig>> {
        let tenant_id = tenant_id.cloned();
        Box::pin(async move {
            self.read_task(move |txn| {
                let tbl = txn.open_table(DNS_ZONES)?;
                let mut out = Vec::new();
                for entry in tbl.iter()? {
                    let (_, val) = entry?;
                    let zone: DnsZoneConfig = serde_json::from_slice(val.value())?;
                    if tenant_id.as_ref().is_none_or(|t| &zone.tenant_id == t) {
                        out.push(zone);
                    }
                }
                Ok(out)
            })
            .await
        })
    }

    fn delete_dns_zone(&self, id: &DnsZoneId) -> StoreFuture<'_, Option<Revision>> {
        let id = id.clone();
        Box::pin(async move {
            let rev = self
                .write_task(move |txn| {
                    let existed = {
                        let mut tbl = txn.open_table(DNS_ZONES)?;
                        tbl.remove(id.as_str())?.is_some()
                    };
                    if !existed {
                        return Ok(None);
                    }
                    {
                        let mut rec_tbl = txn.open_table(DNS_RECORDS)?;
                        let rec_keys: Vec<String> = rec_tbl
                            .iter()?
                            .filter_map(|entry| {
                                let (k, v) = entry.ok()?;
                                let rec: DnsRecordConfig =
                                    serde_json::from_slice(v.value()).ok()?;
                                if rec.zone_id == id {
                                    Some(k.value().to_owned())
                                } else {
                                    None
                                }
                            })
                            .collect();
                        for key in rec_keys {
                            let _ = rec_tbl.remove(key.as_str())?;
                        }
                    }
                    {
                        let mut key_tbl = txn.open_table(DNSSEC_KEYS)?;
                        let sec_keys: Vec<String> = key_tbl
                            .iter()?
                            .filter_map(|entry| {
                                let (k, v) = entry.ok()?;
                                let mat: DnssecKeyMaterial =
                                    serde_json::from_slice(v.value()).ok()?;
                                if mat.zone_id == id {
                                    Some(k.value().to_owned())
                                } else {
                                    None
                                }
                            })
                            .collect();
                        for key in sec_keys {
                            let _ = key_tbl.remove(key.as_str())?;
                        }
                    }
                    let rev = append_dns_changelog_in_txn(txn, StoredDnsDeltaOp::DeleteZone(id))?;
                    Ok(Some(rev))
                })
                .await?;
            if let Some(r) = rev {
                self.notify_dns_revision(r);
            }
            Ok(rev)
        })
    }

    fn upsert_dns_record(&self, record: DnsRecordConfig) -> StoreFuture<'_, Revision> {
        Box::pin(async move {
            let rev = self
                .write_task(move |txn| {
                    let bytes = serde_json::to_vec(&record)?;
                    {
                        let mut tbl = txn.open_table(DNS_RECORDS)?;
                        tbl.insert(record.id.as_str(), bytes.as_slice())?;
                    }
                    append_dns_changelog_in_txn(
                        txn,
                        StoredDnsDeltaOp::UpsertRecord(Box::new(record)),
                    )
                })
                .await?;
            self.notify_dns_revision(rev);
            Ok(rev)
        })
    }

    fn get_dns_record(&self, id: &DnsRecordId) -> StoreFuture<'_, Option<DnsRecordConfig>> {
        let id = id.clone();
        Box::pin(async move {
            self.read_task(move |txn| {
                let tbl = txn.open_table(DNS_RECORDS)?;
                match tbl.get(id.as_str())? {
                    Some(v) => Ok(Some(serde_json::from_slice(v.value())?)),
                    None => Ok(None),
                }
            })
            .await
        })
    }

    fn list_dns_records(
        &self,
        zone_id: Option<&DnsZoneId>,
        tenant_id: Option<&TenantId>,
    ) -> StoreFuture<'_, Vec<DnsRecordConfig>> {
        let zone_id = zone_id.cloned();
        let tenant_id = tenant_id.cloned();
        Box::pin(async move {
            self.read_task(move |txn| {
                let tbl = txn.open_table(DNS_RECORDS)?;
                let mut out = Vec::new();
                for entry in tbl.iter()? {
                    let (_, val) = entry?;
                    let rec: DnsRecordConfig = serde_json::from_slice(val.value())?;
                    if zone_id.as_ref().is_none_or(|z| &rec.zone_id == z)
                        && tenant_id.as_ref().is_none_or(|t| &rec.tenant_id == t)
                    {
                        out.push(rec);
                    }
                }
                Ok(out)
            })
            .await
        })
    }

    fn delete_dns_record(&self, id: &DnsRecordId) -> StoreFuture<'_, Option<Revision>> {
        let id = id.clone();
        Box::pin(async move {
            let rev = self
                .write_task(move |txn| {
                    let existed = {
                        let mut tbl = txn.open_table(DNS_RECORDS)?;
                        tbl.remove(id.as_str())?.is_some()
                    };
                    if !existed {
                        return Ok(None);
                    }
                    let rev = append_dns_changelog_in_txn(txn, StoredDnsDeltaOp::DeleteRecord(id))?;
                    Ok(Some(rev))
                })
                .await?;
            if let Some(r) = rev {
                self.notify_dns_revision(r);
            }
            Ok(rev)
        })
    }

    fn upsert_gslb_pool(&self, pool: GslbPoolConfig) -> StoreFuture<'_, Revision> {
        Box::pin(async move {
            let rev = self
                .write_task(move |txn| {
                    let bytes = serde_json::to_vec(&pool)?;
                    {
                        let mut tbl = txn.open_table(GSLB_POOLS)?;
                        tbl.insert(pool.id.as_str(), bytes.as_slice())?;
                    }
                    append_dns_changelog_in_txn(
                        txn,
                        StoredDnsDeltaOp::UpsertGslbPool(Box::new(pool)),
                    )
                })
                .await?;
            self.notify_dns_revision(rev);
            Ok(rev)
        })
    }

    fn get_gslb_pool(&self, id: &GslbPoolId) -> StoreFuture<'_, Option<GslbPoolConfig>> {
        let id = id.clone();
        Box::pin(async move {
            self.read_task(move |txn| {
                let tbl = txn.open_table(GSLB_POOLS)?;
                match tbl.get(id.as_str())? {
                    Some(v) => Ok(Some(serde_json::from_slice(v.value())?)),
                    None => Ok(None),
                }
            })
            .await
        })
    }

    fn list_gslb_pools(
        &self,
        tenant_id: Option<&TenantId>,
    ) -> StoreFuture<'_, Vec<GslbPoolConfig>> {
        let tenant_id = tenant_id.cloned();
        Box::pin(async move {
            self.read_task(move |txn| {
                let tbl = txn.open_table(GSLB_POOLS)?;
                let mut out = Vec::new();
                for entry in tbl.iter()? {
                    let (_, val) = entry?;
                    let pool: GslbPoolConfig = serde_json::from_slice(val.value())?;
                    if tenant_id.as_ref().is_none_or(|t| &pool.tenant_id == t) {
                        out.push(pool);
                    }
                }
                Ok(out)
            })
            .await
        })
    }

    fn delete_gslb_pool(&self, id: &GslbPoolId) -> StoreFuture<'_, Option<Revision>> {
        let id = id.clone();
        Box::pin(async move {
            let rev = self
                .write_task(move |txn| {
                    let existed = {
                        let mut tbl = txn.open_table(GSLB_POOLS)?;
                        tbl.remove(id.as_str())?.is_some()
                    };
                    if !existed {
                        return Ok(None);
                    }
                    let rev =
                        append_dns_changelog_in_txn(txn, StoredDnsDeltaOp::DeleteGslbPool(id))?;
                    Ok(Some(rev))
                })
                .await?;
            if let Some(r) = rev {
                self.notify_dns_revision(r);
            }
            Ok(rev)
        })
    }

    fn upsert_dnssec_key(&self, key: DnssecKeyMaterial) -> StoreFuture<'_, Revision> {
        Box::pin(async move {
            let rev = self
                .write_task(move |txn| {
                    let bytes = serde_json::to_vec(&key)?;
                    {
                        let mut tbl = txn.open_table(DNSSEC_KEYS)?;
                        tbl.insert(key.key_id.as_str(), bytes.as_slice())?;
                    }
                    append_dns_changelog_in_txn(
                        txn,
                        StoredDnsDeltaOp::UpsertDnssecKey(Box::new(key)),
                    )
                })
                .await?;
            self.notify_dns_revision(rev);
            Ok(rev)
        })
    }

    fn get_dnssec_key(&self, key_id: &str) -> StoreFuture<'_, Option<DnssecKeyMaterial>> {
        let key_id = key_id.to_owned();
        Box::pin(async move {
            self.read_task(move |txn| {
                let tbl = txn.open_table(DNSSEC_KEYS)?;
                match tbl.get(key_id.as_str())? {
                    Some(v) => Ok(Some(serde_json::from_slice(v.value())?)),
                    None => Ok(None),
                }
            })
            .await
        })
    }

    fn list_dnssec_keys(
        &self,
        zone_id: Option<&DnsZoneId>,
    ) -> StoreFuture<'_, Vec<DnssecKeyMaterial>> {
        let zone_id = zone_id.cloned();
        Box::pin(async move {
            self.read_task(move |txn| {
                let tbl = txn.open_table(DNSSEC_KEYS)?;
                let mut out = Vec::new();
                for entry in tbl.iter()? {
                    let (_, val) = entry?;
                    let key: DnssecKeyMaterial = serde_json::from_slice(val.value())?;
                    if zone_id.as_ref().is_none_or(|z| &key.zone_id == z) {
                        out.push(key);
                    }
                }
                Ok(out)
            })
            .await
        })
    }

    fn delete_dnssec_key(&self, key_id: &str) -> StoreFuture<'_, Option<Revision>> {
        let key_id = key_id.to_owned();
        Box::pin(async move {
            let rev = self
                .write_task(move |txn| {
                    let existed = {
                        let mut tbl = txn.open_table(DNSSEC_KEYS)?;
                        tbl.remove(key_id.as_str())?.is_some()
                    };
                    if !existed {
                        return Ok(None);
                    }
                    let rev = append_dns_changelog_in_txn(
                        txn,
                        StoredDnsDeltaOp::DeleteDnssecKey(key_id),
                    )?;
                    Ok(Some(rev))
                })
                .await?;
            if let Some(r) = rev {
                self.notify_dns_revision(r);
            }
            Ok(rev)
        })
    }

    fn delete_dnssec_keys_for_zone(
        &self,
        zone_id: &DnsZoneId,
    ) -> StoreFuture<'_, Option<Revision>> {
        let zone_id = zone_id.clone();
        Box::pin(async move {
            let rev = self
                .write_task(move |txn| {
                    let mut tbl = txn.open_table(DNSSEC_KEYS)?;
                    let keys: Vec<String> = tbl
                        .iter()?
                        .filter_map(|entry| {
                            let (k, v) = entry.ok()?;
                            let mat: DnssecKeyMaterial = serde_json::from_slice(v.value()).ok()?;
                            if mat.zone_id == zone_id {
                                Some(k.value().to_owned())
                            } else {
                                None
                            }
                        })
                        .collect();
                    if keys.is_empty() {
                        return Ok(None);
                    }
                    for key in keys {
                        let _ = tbl.remove(key.as_str())?;
                    }
                    drop(tbl);
                    let rev = append_dns_changelog_in_txn(
                        txn,
                        StoredDnsDeltaOp::DeleteDnssecKeysForZone(zone_id),
                    )?;
                    Ok(Some(rev))
                })
                .await?;
            if let Some(r) = rev {
                self.notify_dns_revision(r);
            }
            Ok(rev)
        })
    }

    fn upsert_geo_override(&self, rule: GeoOverrideRule) -> StoreFuture<'_, Revision> {
        Box::pin(async move {
            let rev = self
                .write_task(move |txn| {
                    let bytes = serde_json::to_vec(&rule)?;
                    {
                        let mut tbl = txn.open_table(GEO_OVERRIDES)?;
                        tbl.insert(rule.id.as_str(), bytes.as_slice())?;
                    }
                    append_dns_changelog_in_txn(txn, StoredDnsDeltaOp::UpsertGeoOverride(rule))
                })
                .await?;
            self.notify_dns_revision(rev);
            Ok(rev)
        })
    }

    fn get_geo_override(&self, id: &str) -> StoreFuture<'_, Option<GeoOverrideRule>> {
        let id = id.to_owned();
        Box::pin(async move {
            self.read_task(move |txn| {
                let tbl = txn.open_table(GEO_OVERRIDES)?;
                match tbl.get(id.as_str())? {
                    Some(v) => Ok(Some(serde_json::from_slice(v.value())?)),
                    None => Ok(None),
                }
            })
            .await
        })
    }

    fn list_geo_overrides(&self) -> StoreFuture<'_, Vec<GeoOverrideRule>> {
        Box::pin(async move {
            self.read_task(|txn| {
                let tbl = txn.open_table(GEO_OVERRIDES)?;
                let mut out = Vec::new();
                for entry in tbl.iter()? {
                    let (_, val) = entry?;
                    out.push(serde_json::from_slice(val.value())?);
                }
                Ok(out)
            })
            .await
        })
    }

    fn delete_geo_override(&self, id: &str) -> StoreFuture<'_, Option<Revision>> {
        let id = id.to_owned();
        Box::pin(async move {
            let rev = self
                .write_task(move |txn| {
                    let existed = {
                        let mut tbl = txn.open_table(GEO_OVERRIDES)?;
                        tbl.remove(id.as_str())?.is_some()
                    };
                    if !existed {
                        return Ok(None);
                    }
                    let rev =
                        append_dns_changelog_in_txn(txn, StoredDnsDeltaOp::DeleteGeoOverride(id))?;
                    Ok(Some(rev))
                })
                .await?;
            if let Some(r) = rev {
                self.notify_dns_revision(r);
            }
            Ok(rev)
        })
    }

    fn current_dns_revision(&self) -> StoreFuture<'_, Revision> {
        Box::pin(async move {
            self.read_task(|txn| Ok(Revision::new(read_meta(txn)?.dns_current_revision)))
                .await
        })
    }

    fn list_dns_events_since<'a>(
        &'a self,
        since: Revision,
        cipher: &'a EnvelopeCipher,
    ) -> StoreFuture<'a, DnsDeltaResult> {
        Box::pin(async move {
            let (meta, raw_events) = self
                .read_task(move |txn| {
                    let meta = read_meta(txn)?;
                    if since.as_u64() >= meta.dns_current_revision {
                        return Ok((meta, Vec::new()));
                    }
                    let needed_first = since.as_u64().saturating_add(1);
                    if needed_first < meta.dns_earliest_retained_revision {
                        return Ok((meta, Vec::new()));
                    }
                    let tbl = txn.open_table(DNS_CHANGELOG)?;
                    let mut events = Vec::new();
                    for entry in tbl.range(needed_first..=meta.dns_current_revision)? {
                        let (_, val) = entry?;
                        let ev: StoredDnsRevisionEvent = serde_json::from_slice(val.value())?;
                        events.push(ev);
                    }
                    Ok((meta, events))
                })
                .await?;

            if since.as_u64() > meta.dns_current_revision {
                return Ok(DnsDeltaResult::SnapshotRequired);
            }
            if since.as_u64() == meta.dns_current_revision {
                return Ok(DnsDeltaResult::Deltas(Vec::new()));
            }
            let needed_first = since.as_u64().saturating_add(1);
            if needed_first < meta.dns_earliest_retained_revision {
                return Ok(DnsDeltaResult::SnapshotRequired);
            }

            let expected_count = usize::try_from(meta.dns_current_revision - since.as_u64())
                .map_err(|_| StoreError::RevisionOverflow)?;
            if raw_events.len() != expected_count {
                return Ok(DnsDeltaResult::SnapshotRequired);
            }
            let mut projected = Vec::with_capacity(raw_events.len());
            for (idx, ev) in raw_events.iter().enumerate() {
                let expected_rev = needed_first + u64::try_from(idx).unwrap_or(u64::MAX);
                if ev.revision.as_u64() != expected_rev {
                    return Ok(DnsDeltaResult::SnapshotRequired);
                }
                projected.push(project_dns_revision_event(ev, cipher)?);
            }
            Ok(DnsDeltaResult::Deltas(projected))
        })
    }

    fn build_dns_snapshot<'a>(
        &'a self,
        cipher: &'a EnvelopeCipher,
    ) -> StoreFuture<'a, DnsClusterSnapshot> {
        Box::pin(async move {
            let (meta, zones, records, gslb_pools, raw_keys, geo_overrides) = self
                .read_task(|txn| {
                    let meta = read_meta(txn)?;

                    let zones_tbl = txn.open_table(DNS_ZONES)?;
                    let mut zones = Vec::new();
                    for entry in zones_tbl.iter()? {
                        let (_, v) = entry?;
                        zones.push(serde_json::from_slice::<DnsZoneConfig>(v.value())?);
                    }

                    let rec_tbl = txn.open_table(DNS_RECORDS)?;
                    let mut records = Vec::new();
                    for entry in rec_tbl.iter()? {
                        let (_, v) = entry?;
                        records.push(serde_json::from_slice::<DnsRecordConfig>(v.value())?);
                    }

                    let pool_tbl = txn.open_table(GSLB_POOLS)?;
                    let mut gslb_pools = Vec::new();
                    for entry in pool_tbl.iter()? {
                        let (_, v) = entry?;
                        gslb_pools.push(serde_json::from_slice::<GslbPoolConfig>(v.value())?);
                    }

                    let key_tbl = txn.open_table(DNSSEC_KEYS)?;
                    let mut raw_keys = Vec::new();
                    for entry in key_tbl.iter()? {
                        let (_, v) = entry?;
                        raw_keys.push(serde_json::from_slice::<DnssecKeyMaterial>(v.value())?);
                    }

                    let geo_tbl = txn.open_table(GEO_OVERRIDES)?;
                    let mut geo_overrides = Vec::new();
                    for entry in geo_tbl.iter()? {
                        let (_, v) = entry?;
                        geo_overrides.push(serde_json::from_slice::<GeoOverrideRule>(v.value())?);
                    }

                    Ok((meta, zones, records, gslb_pools, raw_keys, geo_overrides))
                })
                .await?;

            let mut dnssec_keys = Vec::with_capacity(raw_keys.len());
            for key in &raw_keys {
                dnssec_keys.push(project_dnssec_key(key, cipher)?);
            }

            Ok(DnsClusterSnapshot {
                revision: Revision::new(meta.dns_current_revision),
                zones,
                records,
                gslb_pools,
                dnssec_keys,
                geo_overrides,
                health: None,
            })
        })
    }

    fn compact_dns_changelog_before(&self, keep_from_rev: Revision) -> StoreFuture<'_, u64> {
        Box::pin(async move {
            self.write_task(move |txn| {
                let mut meta_tbl = txn.open_table(CLUSTER_META)?;
                let mut meta = match meta_tbl.get(META_KEY)? {
                    Some(guard) => serde_json::from_slice::<ClusterMeta>(guard.value())?,
                    None => ClusterMeta::default(),
                };
                let target = keep_from_rev
                    .as_u64()
                    .min(meta.dns_current_revision.saturating_add(1));
                if target > meta.dns_earliest_retained_revision {
                    meta.dns_earliest_retained_revision = target;
                    let bytes = serde_json::to_vec(&meta)?;
                    meta_tbl.insert(META_KEY, bytes.as_slice())?;
                }

                let mut changelog = txn.open_table(DNS_CHANGELOG)?;
                let keys: Vec<u64> = changelog
                    .range(..target)?
                    .map(|r| r.map(|(k, _)| k.value()))
                    .collect::<Result<Vec<_>, _>>()?;
                let removed = u64::try_from(keys.len()).unwrap_or(u64::MAX);
                for key in keys {
                    let _ = changelog.remove(key)?;
                }
                Ok(removed)
            })
            .await
        })
    }

    fn subscribe_dns_revisions(&self) -> Option<broadcast::Receiver<Revision>> {
        Some(self.dns_rev_tx.subscribe())
    }

    fn try_acquire_named_lease(
        &self,
        lease_name: &str,
        holder: &str,
        ttl_secs: u64,
        now_ms: u64,
    ) -> StoreFuture<'_, bool> {
        let lease_name = lease_name.to_owned();
        let holder = holder.to_owned();
        Box::pin(async move {
            self.write_task(move |txn| {
                let mut tbl = txn.open_table(LEASES)?;
                let existing = tbl
                    .get(lease_name.as_str())?
                    .map(|g| serde_json::from_slice::<LeaseRecord>(g.value()))
                    .transpose()?;
                let can_acquire = match existing {
                    None => true,
                    Some(ref rec) => rec.holder == holder || rec.expires_at_ms <= now_ms,
                };
                if !can_acquire {
                    return Ok(false);
                }
                let next = LeaseRecord {
                    lease_name: lease_name.clone(),
                    holder,
                    expires_at_ms: now_ms.saturating_add(ttl_secs.saturating_mul(1000)),
                };
                let bytes = serde_json::to_vec(&next)?;
                tbl.insert(lease_name.as_str(), bytes.as_slice())?;
                Ok(true)
            })
            .await
        })
    }

    fn release_lease(&self, lease_name: &str, holder: &str) -> StoreFuture<'_, bool> {
        let lease_name = lease_name.to_owned();
        let holder = holder.to_owned();
        Box::pin(async move {
            self.write_task(move |txn| {
                let mut tbl = txn.open_table(LEASES)?;
                let existing = tbl
                    .get(lease_name.as_str())?
                    .map(|g| serde_json::from_slice::<LeaseRecord>(g.value()))
                    .transpose()?;
                if existing.is_some_and(|rec| rec.holder == holder) {
                    let _ = tbl.remove(lease_name.as_str())?;
                    Ok(true)
                } else {
                    Ok(false)
                }
            })
            .await
        })
    }

    fn get_migration_state(&self) -> StoreFuture<'_, MigrationState> {
        Box::pin(async move { self.read_task(read_migration_state_read).await })
    }

    fn set_migration_committed(&self, committed: bool) -> StoreFuture<'_, MigrationState> {
        Box::pin(async move {
            let _commit_guard = self.edge_commit_lock.lock().await;
            self.write_task(move |txn| {
                let mut state = read_migration_state_write(txn)?;
                state.migration_committed = committed;
                let bytes = serde_json::to_vec(&state)?;
                let mut tbl = txn.open_table(MIGRATION_STATE)?;
                tbl.insert(MIGRATION_KEY, bytes.as_slice())?;
                Ok(state)
            })
            .await
        })
    }

    fn record_node_cache_epoch_ack(
        &self,
        node_id: &NodeId,
        cache_epoch: u64,
    ) -> StoreFuture<'_, ()> {
        let node_key = node_id.as_str().to_owned();
        Box::pin(async move {
            self.write_task(move |txn| {
                let mut state = read_migration_state_write(txn)?;
                let entry = state.node_epoch_acks.entry(node_key).or_insert(0);
                if cache_epoch > *entry {
                    *entry = cache_epoch;
                }
                let bytes = serde_json::to_vec(&state)?;
                let mut tbl = txn.open_table(MIGRATION_STATE)?;
                tbl.insert(MIGRATION_KEY, bytes.as_slice())?;
                Ok(())
            })
            .await
        })
    }

    fn build_edge_snapshot_v2<'a>(
        &'a self,
        cipher: &'a EnvelopeCipher,
    ) -> StoreFuture<'a, EdgeClusterSnapshotV2> {
        Box::pin(async move {
            let mig = self.get_migration_state().await?;
            let snapshot = self.build_edge_snapshot(cipher).await?;
            Ok(EdgeClusterSnapshotV2 {
                snapshot,
                cache_epoch: mig.cache_epoch,
                earliest_valid_cache_epoch: mig.earliest_valid_cache_epoch,
            })
        })
    }

    fn build_dns_snapshot_v2<'a>(
        &'a self,
        cipher: &'a EnvelopeCipher,
    ) -> StoreFuture<'a, DnsClusterSnapshotV2> {
        Box::pin(async move {
            let mig = self.get_migration_state().await?;
            let snapshot = self.build_dns_snapshot(cipher).await?;
            Ok(DnsClusterSnapshotV2 {
                snapshot,
                cache_epoch: mig.cache_epoch,
            })
        })
    }

    fn compact_purge_history_with_epoch_gate(
        &self,
        keep_from_rev: Revision,
        fence_unconfirmed: bool,
    ) -> StoreFuture<'_, (u64, MigrationState)> {
        Box::pin(async move {
            let _commit_guard = self.edge_commit_lock.lock().await;
            let res = self
                .write_task(move |txn| {
                    let mut state = read_migration_state_write(txn)?;
                    if !state.migration_committed {
                        return Err(StoreError::MigrationBlocked(
                            "cannot compact purge history across cache epochs before migration_committed".to_owned(),
                        ));
                    }

                    // Check enrolled edge nodes for epoch confirmation or fence offline nodes.
                    let nodes_tbl = txn.open_table(NODES)?;
                    let mut unconfirmed = Vec::new();
                    for entry in nodes_tbl.iter()? {
                        let (_, v) = entry?;
                        let node: NodeStatusDto = serde_json::from_slice(v.value())?;
                        let acked = state
                            .node_epoch_acks
                            .get(node.node_id.as_str())
                            .copied()
                            .unwrap_or(0);
                        if acked < state.cache_epoch {
                            unconfirmed.push(node.node_id.as_str().to_owned());
                        }
                    }
                    if !unconfirmed.is_empty() && !fence_unconfirmed {
                        return Err(StoreError::MigrationBlocked(format!(
                            "nodes have not confirmed cache_epoch {}: {:?}",
                            state.cache_epoch, unconfirmed
                        )));
                    }

                    let mut meta_tbl = txn.open_table(CLUSTER_META)?;
                    let mut meta = match meta_tbl.get(META_KEY)? {
                        Some(guard) => serde_json::from_slice::<ClusterMeta>(guard.value())?,
                        None => ClusterMeta::default(),
                    };

                    if !unconfirmed.is_empty() {
                        // Fence offline/unconfirmed nodes via node_auth_epoch advancement.
                        meta.node_auth_epoch = meta.node_auth_epoch.saturating_add(1);
                    }

                    let next_epoch = state.cache_epoch.saturating_add(1);
                    state.cache_epoch = next_epoch;
                    state.earliest_valid_cache_epoch = next_epoch;

                    let target = keep_from_rev
                        .as_u64()
                        .min(meta.current_revision.saturating_add(1));

                    let mut purges_tbl = txn.open_table(PURGES)?;
                    let purge_keys: Vec<u64> = purges_tbl
                        .range(..target)?
                        .map(|r| r.map(|(k, _)| k.value()))
                        .collect::<Result<Vec<_>, _>>()?;
                    let removed = u64::try_from(purge_keys.len()).unwrap_or(u64::MAX);
                    for key in purge_keys {
                        let _ = purges_tbl.remove(key)?;
                    }

                    if target > meta.earliest_retained_revision {
                        meta.earliest_retained_revision = target;
                    }
                    let meta_bytes = serde_json::to_vec(&meta)?;
                    meta_tbl.insert(META_KEY, meta_bytes.as_slice())?;

                    let mut changelog = txn.open_table(CHANGELOG)?;
                    let cl_keys: Vec<u64> = changelog
                        .range(..target)?
                        .map(|r| r.map(|(k, _)| k.value()))
                        .collect::<Result<Vec<_>, _>>()?;
                    for key in cl_keys {
                        let _ = changelog.remove(key)?;
                    }

                    let state_bytes = serde_json::to_vec(&state)?;
                    let mut mig_tbl = txn.open_table(MIGRATION_STATE)?;
                    mig_tbl.insert(MIGRATION_KEY, state_bytes.as_slice())?;

                    Ok((removed, state, Revision::new(meta.current_revision)))
                })
                .await?;
            self.notify_revision(res.2);
            Ok((res.0, res.1))
        })
    }
}

#[cfg(test)]
mod revision_write_tests {
    use std::io;
    use std::sync::atomic::{AtomicBool, Ordering};

    use redb::{StorageBackend, backends::FileBackend};

    use super::*;

    #[derive(Debug)]
    struct FailWrites {
        inner: FileBackend,
        armed: Arc<AtomicBool>,
    }

    impl StorageBackend for FailWrites {
        fn len(&self) -> io::Result<u64> {
            self.inner.len()
        }

        fn read(&self, offset: u64, out: &mut [u8]) -> io::Result<()> {
            self.inner.read(offset, out)
        }

        fn set_len(&self, len: u64) -> io::Result<()> {
            self.inner.set_len(len)
        }

        fn sync_data(&self) -> io::Result<()> {
            self.inner.sync_data()
        }

        fn write(&self, offset: u64, data: &[u8]) -> io::Result<()> {
            if self.armed.load(Ordering::Relaxed) {
                return Err(io::Error::other("injected revision write failure"));
            }
            self.inner.write(offset, data)
        }
    }

    #[tokio::test]
    async fn failed_revision_write_neither_notifies_nor_survives_reopen()
    -> Result<(), Box<dyn std::error::Error>> {
        for dns in [false, true] {
            let dir = tempfile::tempdir()?;
            let path = dir.path().join("failed-write.redb");
            drop(RedbCtrlStore::open(&path).await?);
            let armed = Arc::new(AtomicBool::new(false));
            let backend = FailWrites {
                inner: FileBackend::new(
                    std::fs::File::options()
                        .read(true)
                        .write(true)
                        .open(&path)?,
                )?,
                armed: Arc::clone(&armed),
            };
            let (rev_tx, mut edge_rx) = broadcast::channel(1);
            let (dns_rev_tx, mut dns_rx) = broadcast::channel(1);
            let store = RedbCtrlStore {
                db: Arc::new(Database::builder().create_with_backend(backend)?),
                rev_tx,
                dns_rev_tx,
                edge_commit_lock: Arc::new(Mutex::new(())),
            };
            armed.store(true, Ordering::Relaxed);
            let result = if dns {
                store
                    .upsert_geo_override(GeoOverrideRule {
                        id: "fixture".into(),
                        cidr: "192.0.2.0/24".into(),
                        country: Some("US".into()),
                        region: None,
                        asn: None,
                        isp_tag: None,
                        lat_e7: None,
                        lon_e7: None,
                    })
                    .await
            } else {
                store
                    .record_prefetch(PrefetchRequest {
                        id: 1,
                        site_id: SiteId::new("fixture"),
                        urls: vec!["https://example.test/".into()],
                    })
                    .await
            };
            assert!(
                matches!(&result, Err(StoreError::Redb(message)) if message.contains("injected revision write failure")),
                "{result:?}"
            );
            assert_eq!(
                edge_rx.try_recv(),
                Err(broadcast::error::TryRecvError::Empty)
            );
            assert_eq!(
                dns_rx.try_recv(),
                Err(broadcast::error::TryRecvError::Empty)
            );
            drop(store);
            let reopened = RedbCtrlStore::open(&path).await?;
            assert_eq!(reopened.current_revision().await?, Revision::ZERO);
            assert_eq!(reopened.current_dns_revision().await?, Revision::ZERO);
            assert_eq!(reopened.list_prefetches(None, 1).await?, []);
            assert_eq!(reopened.list_geo_overrides().await?, []);
        }
        Ok(())
    }
}
