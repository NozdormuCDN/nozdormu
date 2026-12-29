//! Data-plane state applier for `FullSnapshot`, `DeltaBatch`, and offline `snapshot.enc`
//! recovery across `TlsIngressState`, `UpstreamPoolManager`, `SiteTable`, `SiteGovernanceTable`,
//! `WafStore`, and `CacheEngine`.

use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};

use aws_lc_rs::digest::{SHA256, digest};
use futures_util::{StreamExt, stream};
use nozdormu_edge_cache::CacheEngine;
use nozdormu_edge_proxy::{ProxyPipeline, SiteTable, WafError, WafStore};
use nozdormu_edge_tls::{CertRoutingTable, ServingListeners, TlsIngressState};
use nozdormu_edge_upstream::UpstreamPoolManager;
use nozdormu_proto::{
    CertificateReceiptV1, EdgeClusterSnapshot, EdgeClusterSnapshotV2, EdgeConfigDeltaOp,
    EdgeRevisionEvent, PrefetchRequest, PurgeRequest, Revision, WafMode,
};
use rustls::sign::CertifiedKey;
use serde::{Deserialize, Serialize};
use tokio::sync::{Mutex, watch};

use crate::error::AgentError;
use crate::snapshot::{PersistCutpoint, SnapshotCipher};
use nozdormu_node::bytes_to_hex;

/// Sanitized candidate forward-execution witness (`D1.4`).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ForwardExecutionWitness {
    /// Hex-encoded SHA-256 of the running executable (or `"unavailable"`).
    pub binary_sha256: String,
    /// Number of non-empty delta batches applied by this process.
    pub delta_batches_applied: u64,
    /// Number of snapshots encrypted and persisted to disk.
    pub snapshots_persisted: u64,
    /// Latest applied configuration revision.
    pub last_applied_rev: u64,
    /// Latest active `cache_epoch`.
    pub last_cache_epoch: u64,
    /// Count of retained `purge_watermarks` entries after the latest batch/snapshot.
    pub purge_watermarks_retained: usize,
    /// Number of delta batches that moved `purge_watermarks` ownership without full cloning (`B'`).
    pub purge_watermarks_moved_count: u64,
}

enum CacheUpdate {
    Purge(PurgeRequest),
    Prefetch(PrefetchRequest),
}

/// Coordinates snapshot & delta updates across all edge data-plane subsystems and seals
/// each committed state into `snapshot.enc` for offline autonomy.
pub struct ClusterStateApplier {
    tls_state: Arc<TlsIngressState>,
    upstreams: Arc<UpstreamPoolManager>,
    pipeline: Arc<ProxyPipeline>,
    waf_pool: WafStore,
    cache: Arc<CacheEngine>,
    fallback_cert: Option<Arc<CertifiedKey>>,
    snapshot_cipher: Arc<SnapshotCipher>,
    snapshot_enc_path: PathBuf,
    current: Mutex<Option<EdgeClusterSnapshot>>,
    listeners: watch::Sender<Arc<ServingListeners>>,
    receipts: watch::Sender<Arc<[Arc<CertificateReceiptV1>]>>,
    compat_mode: AtomicBool,
    cache_epoch: AtomicU64,
    earliest_valid_cache_epoch: AtomicU64,
    oversize_isolated: AtomicBool,
    witness: parking_lot::Mutex<ForwardExecutionWitness>,
}

impl std::fmt::Debug for ClusterStateApplier {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ClusterStateApplier")
            .field("snapshot_enc_path", &self.snapshot_enc_path)
            .finish_non_exhaustive()
    }
}

impl ClusterStateApplier {
    #[doc = "Set the addresses actually bound by the current serving epoch."]
    pub fn set_serving_listeners(
        &self,
        http: &[std::net::SocketAddr],
        listeners: ServingListeners,
    ) {
        self.tls_state.set_proof_listeners(http, &listeners.https);
        self.listeners.send_replace(Arc::new(listeners));
    }

    pub(crate) fn receipts(&self) -> watch::Receiver<Arc<[Arc<CertificateReceiptV1>]>> {
        self.receipts.subscribe()
    }

    pub(crate) async fn observe_certificates(&self) {
        let mut changes = self.listeners.subscribe();
        loop {
            let listeners = changes.borrow_and_update().clone();
            let router = self.tls_state.sni_router();
            let (revision, table, mut origins) = {
                let current = self.current.lock().await;
                (
                    current.as_ref().map_or(Revision::ZERO, |s| s.revision),
                    router.snapshot_table(),
                    self.upstreams
                        .list_pools()
                        .iter()
                        .filter_map(|pool| pool.origin_deployment().cloned())
                        .collect::<Vec<_>>(),
                )
            };

            let publish = async {
                let mut pending: Vec<_> = table.deployments().cloned().collect();
                let mut verified = Vec::new();
                if listeners.https.is_empty() && listeners.h3.is_empty() {
                    pending.clear();
                }
                let mut sent = None;
                loop {
                    origins.retain(|origin| {
                        if let Some(receipt) = origin.receipt(revision) {
                            verified.push(receipt);
                            return false;
                        }
                        true
                    });
                    let probes = stream::iter(std::mem::take(&mut pending))
                        .map(|entry| {
                            let listeners = &listeners;
                            async move {
                                let result = entry.observe(listeners, revision).await;
                                (entry, result)
                            }
                        })
                        .buffer_unordered(8);
                    tokio::pin!(probes);
                    while let Some((entry, result)) = probes.next().await {
                        match result {
                            Ok(receipt) => verified.push(receipt),
                            Err(error) => {
                                tracing::warn!(%error, "serving identity probe failed");
                                pending.push(entry);
                            }
                        }
                    }
                    if sent != Some(verified.len()) {
                        self.receipts.send_replace(Arc::from(verified.as_slice()));
                        sent = Some(verified.len());
                    }
                    if pending.is_empty() && origins.is_empty() {
                        return;
                    }
                    tokio::time::sleep(std::time::Duration::from_secs(2)).await;
                }
            };
            tokio::select! {
                () = publish => {
                    if changes.changed().await.is_err() { return; }
                }
                _ = changes.changed() => {}
            }
        }
    }

    /// Creates a new [`ClusterStateApplier`] bound to all edge data-plane subsystems.
    #[must_use]
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        tls_state: Arc<TlsIngressState>,
        upstreams: Arc<UpstreamPoolManager>,
        pipeline: Arc<ProxyPipeline>,
        waf_pool: WafStore,
        cache: Arc<CacheEngine>,
        fallback_cert: Option<Arc<CertifiedKey>>,
        snapshot_cipher: Arc<SnapshotCipher>,
        snapshot_enc_path: PathBuf,
    ) -> Self {
        let binary_sha256 = compute_self_binary_sha256();
        Self {
            tls_state,
            upstreams,
            pipeline,
            waf_pool,
            cache,
            fallback_cert,
            snapshot_cipher,
            snapshot_enc_path,
            current: Mutex::new(None),
            listeners: watch::Sender::default(),
            receipts: watch::Sender::default(),
            compat_mode: AtomicBool::new(true),
            cache_epoch: AtomicU64::new(0),
            earliest_valid_cache_epoch: AtomicU64::new(0),
            oversize_isolated: AtomicBool::new(false),
            witness: parking_lot::Mutex::new(ForwardExecutionWitness {
                binary_sha256,
                ..ForwardExecutionWitness::default()
            }),
        }
    }

    /// Toggles `O <-> A'` compatibility mode (`D3`).
    pub fn set_compat_mode(&self, compat: bool) {
        self.compat_mode.store(compat, Ordering::Release);
        self.snapshot_cipher.set_compat_mode(compat);
    }

    /// Returns whether `O <-> A'` compatibility mode is currently active.
    #[must_use]
    pub fn is_compat_mode(&self) -> bool {
        self.compat_mode.load(Ordering::Acquire)
    }

    /// Returns `true` if data-plane readiness has been isolated due to an oversize snapshot/delta.
    #[must_use]
    pub fn is_oversize_isolated(&self) -> bool {
        self.oversize_isolated.load(Ordering::Acquire)
    }

    /// Returns the sanitized candidate forward-execution witness (`D1.4`).
    #[must_use]
    pub fn witness(&self) -> ForwardExecutionWitness {
        self.witness.lock().clone()
    }

    /// Returns the latest active `cache_epoch`.
    #[must_use]
    pub fn cache_epoch(&self) -> u64 {
        self.cache_epoch.load(Ordering::Acquire)
    }

    /// Returns the earliest valid `cache_epoch` confirmed by `Ctrl`.
    #[must_use]
    pub fn earliest_valid_cache_epoch(&self) -> u64 {
        self.earliest_valid_cache_epoch.load(Ordering::Acquire)
    }

    /// Advances `cache_epoch` and clears/seals L1/L2 if the cluster epoch moved forward.
    ///
    /// # Errors
    ///
    /// Returns [`AgentError`] if resetting/sealing L2 fails.
    pub fn advance_cache_epoch(
        &self,
        new_epoch: u64,
        earliest_valid_epoch: u64,
    ) -> Result<bool, AgentError> {
        let changed = self
            .cache
            .advance_cache_epoch(new_epoch, earliest_valid_epoch)?;
        let prev = self.cache_epoch.load(Ordering::Acquire);
        if new_epoch > prev {
            self.cache_epoch.store(new_epoch, Ordering::Release);
        }
        self.earliest_valid_cache_epoch
            .store(earliest_valid_epoch, Ordering::Release);
        let mut w = self.witness.lock();
        w.last_cache_epoch = self.cache_epoch.load(Ordering::Acquire);
        Ok(changed)
    }

    /// Loads and applies `snapshot.enc` if present on disk, returning the recovered [`Revision`].
    ///
    /// Used on cold startup so the edge serves traffic immediately even when `nozdormu-ctrl` is
    /// unreachable.
    ///
    /// # Errors
    ///
    /// Returns [`AgentError`] if decrypting `snapshot.enc` or applying the snapshot fails.
    pub async fn restore_from_disk(&self) -> Result<Option<Revision>, AgentError> {
        let v2 = match self
            .snapshot_cipher
            .load_snapshot_v2(&self.snapshot_enc_path)
        {
            Ok(Some(v2)) => v2,
            Err(AgentError::SnapshotSchema) => {
                tracing::info!("waiting for a full WatchHub snapshot after a stream schema change");
                self.pipeline.set_data_plane_ready(false);
                return Ok(None);
            }
            Ok(None) => return Ok(None),
            Err(error) => return Err(error),
        };
        let rev = v2.snapshot.revision;
        self.cache
            .stage_offline_snapshot_epoch(v2.cache_epoch, v2.earliest_valid_cache_epoch);
        self.cache_epoch.store(v2.cache_epoch, Ordering::Release);
        self.earliest_valid_cache_epoch
            .store(v2.earliest_valid_cache_epoch, Ordering::Release);
        self.apply_snapshot_inner(v2.snapshot, false, None).await?;
        Ok(Some(rev))
    }

    /// Applies an [`EdgeClusterSnapshot`] from `WatchHub`. Publish routes and purge
    /// watermarks only after saving; subsystem reloads are not one transaction.
    ///
    /// # Errors
    ///
    /// Returns [`AgentError`] if compiling/applying any subsystem state or sealing `snapshot.enc`
    /// fails.
    pub async fn apply_full_snapshot(
        &self,
        snapshot: EdgeClusterSnapshot,
    ) -> Result<Revision, AgentError> {
        let rev = snapshot.revision;
        let epoch = self.cache_epoch.load(Ordering::Acquire);
        let _ = self.cache.verify_or_reset_l2_epoch(
            epoch,
            self.earliest_valid_cache_epoch.load(Ordering::Acquire),
            true,
        );
        self.apply_snapshot_inner(snapshot, true, None).await?;
        self.oversize_isolated.store(false, Ordering::Release);
        self.pipeline.set_data_plane_ready(true);
        Ok(rev)
    }

    /// Applies an [`EdgeClusterSnapshotV2`] carrying `cache_epoch` and valid-epoch range proof.
    ///
    /// # Errors
    ///
    /// Returns [`AgentError`] if compiling/applying any subsystem state or sealing `snapshot.enc`
    /// fails.
    pub async fn apply_full_snapshot_v2(
        &self,
        v2: EdgeClusterSnapshotV2,
        has_ctrl_range_proof: bool,
    ) -> Result<Revision, AgentError> {
        let rev = v2.snapshot.revision;
        let cache_epoch = v2.cache_epoch;
        let earliest_valid = v2.earliest_valid_cache_epoch;
        self.cache
            .verify_or_reset_l2_epoch(cache_epoch, earliest_valid, has_ctrl_range_proof)?;
        self.cache_epoch.store(cache_epoch, Ordering::Release);
        self.earliest_valid_cache_epoch
            .store(earliest_valid, Ordering::Release);
        let v2_meta = (cache_epoch, earliest_valid);
        self.apply_snapshot_inner(v2.snapshot, true, Some(v2_meta))
            .await?;
        self.oversize_isolated.store(false, Ordering::Release);
        self.pipeline.set_data_plane_ready(true);
        Ok(rev)
    }

    /// Exports the current authoritative snapshot for read-only synchronization into a draining
    /// peer worker (`D1` Worker handover).
    pub async fn export_readonly_state(&self) -> Option<EdgeClusterSnapshotV2> {
        let guard = self.current.lock().await;
        guard.as_ref().map(|snap| EdgeClusterSnapshotV2 {
            cache_epoch: self.cache_epoch.load(Ordering::Acquire),
            earliest_valid_cache_epoch: self.earliest_valid_cache_epoch.load(Ordering::Acquire),
            snapshot: snap.clone(),
        })
    }

    /// Applies read-only cluster configuration (sites, upstreams, WAF, certs, purge watermarks,
    /// `cache_epoch`) synchronized from the new active worker to the draining worker without
    /// modifying disk files.
    ///
    /// # Errors
    ///
    /// Returns [`AgentError`] if compiling any subsystem fails.
    pub async fn apply_readonly_sync(&self, v2: EdgeClusterSnapshotV2) -> Result<(), AgentError> {
        self.cache.set_draining_readonly(true);
        self.cache_epoch.store(v2.cache_epoch, Ordering::Release);
        self.earliest_valid_cache_epoch
            .store(v2.earliest_valid_cache_epoch, Ordering::Release);
        let _ = self
            .cache
            .advance_cache_epoch(v2.cache_epoch, v2.earliest_valid_cache_epoch);
        self.apply_snapshot_inner(v2.snapshot, false, None).await
    }

    /// Enters `oversize_isolated`: withdraws data-plane readiness (serving 503 for business
    /// traffic) while keeping `WatchHub` and admin endpoints operational so a subsequent compacted
    /// `FullSnapshot` can restore readiness cleanly (`D2`).
    pub async fn enter_oversize_isolation(&self) {
        self.oversize_isolated.store(true, Ordering::Release);
        self.pipeline.set_data_plane_ready(false);
        let _ = self.reconcile_disk_after_publish_failure().await;
    }

    /// Reloads the authoritative encrypted snapshot from disk after a runtime publish/cutpoint
    /// failure so in-memory state matches disk (`D2` Cutpoint 3 recovery).
    ///
    /// # Errors
    ///
    /// Returns [`AgentError`] if reading or applying disk `snapshot.enc` fails.
    pub async fn reconcile_disk_after_publish_failure(&self) -> Result<(), AgentError> {
        if let Some(v2) = self
            .snapshot_cipher
            .load_snapshot_v2(&self.snapshot_enc_path)?
        {
            self.cache_epoch.store(v2.cache_epoch, Ordering::Release);
            self.earliest_valid_cache_epoch
                .store(v2.earliest_valid_cache_epoch, Ordering::Release);
            self.apply_snapshot_inner(v2.snapshot, false, None).await?;
        } else {
            self.pipeline.set_data_plane_ready(false);
        }
        Ok(())
    }

    async fn apply_snapshot_inner(
        &self,
        snapshot: EdgeClusterSnapshot,
        persist_to_disk: bool,
        v2_epoch_meta: Option<(u64, u64)>,
    ) -> Result<(), AgentError> {
        let mut guard = self.current.lock().await;

        if guard
            .as_ref()
            .is_some_and(|current| current.revision > snapshot.revision)
        {
            return Err(AgentError::Config(
                "snapshot revision moved backwards".into(),
            ));
        }
        if !self.waf_pool.is_available()
            && (!snapshot.waf_profiles.is_empty()
                || snapshot
                    .sites
                    .iter()
                    .any(|s| s.waf.mode != WafMode::Off && s.waf.profile_id.is_some()))
        {
            return Err(AgentError::EdgeWaf(WafError::EngineUnavailable(
                "cluster snapshot enables WAF or includes WAF profiles".to_owned(),
            )));
        }
        let upstreams = UpstreamPoolManager::from_configs(&snapshot.upstreams)?;
        let certs =
            CertRoutingTable::from_bundles(&snapshot.certificates, self.fallback_cert.clone())?;
        let mut profiles = self.waf_pool.stage();
        profiles
            .reload_profiles(snapshot.waf_profiles.clone())
            .await?;
        if persist_to_disk {
            if let Some((cache_epoch, earliest_valid_cache_epoch)) = v2_epoch_meta {
                let v2 = EdgeClusterSnapshotV2 {
                    cache_epoch,
                    earliest_valid_cache_epoch,
                    snapshot: snapshot.clone(),
                };
                self.snapshot_cipher
                    .save_snapshot_v2(&self.snapshot_enc_path, &v2)?;
            } else {
                self.snapshot_cipher
                    .save_snapshot(&self.snapshot_enc_path, &snapshot)?;
            }
        }
        self.waf_pool.publish(profiles)?;
        self.upstreams.publish(upstreams);
        self.tls_state.reload_table(certs);
        self.listeners.send_modify(|_| {});
        self.pipeline
            .reload_sites(SiteTable::from_sites(&snapshot.sites));
        for purge in &snapshot.purge_watermarks {
            self.cache.apply_purge(purge);
        }
        let rev_u64 = snapshot.revision.as_u64();
        let retained = snapshot.purge_watermarks.len();
        *guard = Some(snapshot);
        let mut w = self.witness.lock();
        if persist_to_disk {
            w.snapshots_persisted += 1;
        }
        w.last_applied_rev = rev_u64;
        w.last_cache_epoch = self.cache_epoch.load(Ordering::Acquire);
        w.purge_watermarks_retained = retained;
        Ok(())
    }

    /// Validates an ordered `DeltaBatch` and advances the revision only after saving `snapshot.enc`.
    ///
    /// # Errors
    ///
    /// Returns [`AgentError`] if applying any delta event or sealing `snapshot.enc` fails.
    #[allow(clippy::too_many_lines)]
    pub async fn apply_delta_batch(
        &self,
        from_rev: Revision,
        to_rev: Revision,
        events: Vec<EdgeRevisionEvent>,
    ) -> Result<Revision, AgentError> {
        let mut guard = self.current.lock().await;
        // Both stores project one event per revision. A reconnect at the current
        // revision can legitimately deliver an empty batch, but never a gap.
        let current = guard.as_ref().map_or(Revision::ZERO, |s| s.revision);
        let prev_watermarks_len = guard.as_ref().map_or(0, |s| s.purge_watermarks.len());
        if from_rev != current {
            return Err(AgentError::Config(
                "delta base differs from current revision".into(),
            ));
        }
        let mut cursor = from_rev;
        for event in &events {
            if cursor.as_u64().checked_add(1) != Some(event.revision.as_u64()) {
                return Err(AgentError::Config("non-contiguous delta revisions".into()));
            }
            cursor = event.revision;
        }
        if cursor != to_rev {
            return Err(AgentError::Config(
                "delta end differs from target revision".into(),
            ));
        }
        if events.is_empty() {
            return Ok(current);
        }
        let base = guard.as_ref();
        let mut snap = EdgeClusterSnapshot {
            revision: to_rev,
            sites: base.map_or_else(Vec::new, |s| s.sites.clone()),
            upstreams: base.map_or_else(Vec::new, |s| s.upstreams.clone()),
            waf_profiles: base.map_or_else(Vec::new, |s| s.waf_profiles.clone()),
            certificates: base.map_or_else(Vec::new, |s| s.certificates.clone()),
            purge_watermarks: Vec::new(),
            node_auth_epoch: base.map_or(0, |s| s.node_auth_epoch),
        };

        let mut upstreams = None;
        let mut profiles = None;
        let mut cache_updates = Vec::new();
        let mut sites_dirty = false;
        let mut certs_dirty = false;

        for event in events {
            match event.op {
                EdgeConfigDeltaOp::UpsertSite(site) => {
                    let site = *site;
                    if let Some(existing) = snap.sites.iter_mut().find(|s| s.id == site.id) {
                        *existing = site;
                    } else {
                        snap.sites.push(site);
                    }
                    sites_dirty = true;
                }
                EdgeConfigDeltaOp::DeleteSite(site_id) => {
                    let prev_len = snap.sites.len();
                    snap.sites.retain(|s| s.id != site_id);
                    if snap.sites.len() != prev_len {
                        sites_dirty = true;
                    }
                }
                EdgeConfigDeltaOp::UpsertUpstream(pool_cfg) => {
                    let pool_cfg = *pool_cfg;
                    upstreams
                        .get_or_insert_with(|| self.upstreams.staged_copy())
                        .upsert_config(&pool_cfg)?;
                    if let Some(existing) = snap.upstreams.iter_mut().find(|u| u.id == pool_cfg.id)
                    {
                        *existing = pool_cfg;
                    } else {
                        snap.upstreams.push(pool_cfg);
                    }
                }
                EdgeConfigDeltaOp::DeleteUpstream(pool_id) => {
                    upstreams
                        .get_or_insert_with(|| self.upstreams.staged_copy())
                        .remove_pool(&pool_id);
                    snap.upstreams.retain(|u| u.id != pool_id);
                }
                EdgeConfigDeltaOp::UpsertWafProfile(profile) => {
                    let profile = *profile;
                    profiles
                        .get_or_insert_with(|| self.waf_pool.stage())
                        .upsert_profile(profile.clone())
                        .await?;
                    if let Some(existing) =
                        snap.waf_profiles.iter_mut().find(|p| p.id == profile.id)
                    {
                        *existing = profile;
                    } else {
                        snap.waf_profiles.push(profile);
                    }
                }
                EdgeConfigDeltaOp::DeleteWafProfile(profile_id) => {
                    profiles
                        .get_or_insert_with(|| self.waf_pool.stage())
                        .remove_profile(&profile_id);
                    snap.waf_profiles.retain(|p| p.id != profile_id);
                }
                EdgeConfigDeltaOp::UpsertCert(bundle) => {
                    let bundle = *bundle;
                    if let Some(existing) = snap.certificates.iter_mut().find(|c| c.id == bundle.id)
                    {
                        *existing = bundle;
                    } else {
                        snap.certificates.push(bundle);
                    }
                    certs_dirty = true;
                }
                EdgeConfigDeltaOp::DeleteCert(cert_id) => {
                    let prev_len = snap.certificates.len();
                    snap.certificates.retain(|c| c.id != cert_id);
                    if snap.certificates.len() != prev_len {
                        certs_dirty = true;
                    }
                }
                EdgeConfigDeltaOp::Purge(purge_req) => {
                    cache_updates.push(CacheUpdate::Purge(purge_req.clone()));
                    snap.purge_watermarks.push(purge_req);
                }
                EdgeConfigDeltaOp::Prefetch(prefetch_req) => {
                    cache_updates.push(CacheUpdate::Prefetch(prefetch_req));
                }
            }
        }

        if !self.waf_pool.is_available()
            && (sites_dirty
                && snap
                    .sites
                    .iter()
                    .any(|s| s.waf.mode != WafMode::Off && s.waf.profile_id.is_some())
                || !snap.waf_profiles.is_empty())
        {
            return Err(AgentError::EdgeWaf(WafError::EngineUnavailable(
                "cluster delta enables WAF or retains WAF profiles".to_owned(),
            )));
        }
        let certs = certs_dirty
            .then(|| CertRoutingTable::from_bundles(&snap.certificates, self.fallback_cert.clone()))
            .transpose()?;
        let previous_count = if let Some(current) = guard.as_mut() {
            let count = current.purge_watermarks.len();
            std::mem::swap(&mut current.purge_watermarks, &mut snap.purge_watermarks);
            snap.purge_watermarks.append(&mut current.purge_watermarks);
            count
        } else {
            0
        };
        if let Err(error) = self
            .snapshot_cipher
            .save_snapshot(&self.snapshot_enc_path, &snap)
        {
            if let Some(current) = guard.as_mut() {
                snap.purge_watermarks.truncate(previous_count);
                current.purge_watermarks = snap.purge_watermarks;
            }
            return Err(error);
        }
        if let Some(profiles) = profiles {
            self.waf_pool.publish(profiles)?;
        }
        let deployments_changed = upstreams.is_some() || certs.is_some();
        if let Some(upstreams) = upstreams {
            self.upstreams.publish(upstreams);
        }
        if let Some(certs) = certs {
            self.tls_state.reload_table(certs);
        }
        if sites_dirty {
            self.pipeline
                .reload_sites(SiteTable::from_sites(&snap.sites));
        }

        for update in cache_updates {
            match update {
                CacheUpdate::Purge(req) => self.cache.apply_purge(&req),
                CacheUpdate::Prefetch(req) => {
                    let _ = self.cache.enqueue_prefetch(&req);
                }
            }
        }
        let moved_watermarks = prev_watermarks_len > 0
            && guard
                .as_ref()
                .is_some_and(|prev| prev.purge_watermarks.is_empty());
        let retained = snap.purge_watermarks.len();
        *guard = Some(snap);
        if deployments_changed {
            self.listeners.send_modify(|_| {});
        }
        {
            let mut w = self.witness.lock();
            w.delta_batches_applied += 1;
            w.snapshots_persisted += 1;
            w.last_applied_rev = to_rev.as_u64();
            w.last_cache_epoch = self.cache_epoch.load(Ordering::Acquire);
            w.purge_watermarks_retained = retained;
            if moved_watermarks {
                w.purge_watermarks_moved_count += 1;
            }
        }
        Ok(to_rev)
    }

    /// Applies an ordered `DeltaBatchV2` carrying `cache_epoch` and `earliest_valid_cache_epoch`.
    ///
    /// # Errors
    ///
    /// Returns [`AgentError`] if epoch verification, delta validation, or persistence fails.
    pub async fn apply_delta_batch_v2(
        &self,
        from_rev: Revision,
        to_rev: Revision,
        cache_epoch: u64,
        earliest_valid_cache_epoch: u64,
        events: Vec<EdgeRevisionEvent>,
    ) -> Result<Revision, AgentError> {
        let _ = self.advance_cache_epoch(cache_epoch, earliest_valid_cache_epoch)?;
        let _ =
            self.cache
                .verify_or_reset_l2_epoch(cache_epoch, earliest_valid_cache_epoch, true)?;
        self.cache_epoch.store(cache_epoch, Ordering::Release);
        self.earliest_valid_cache_epoch
            .store(earliest_valid_cache_epoch, Ordering::Release);
        let rev = self.apply_delta_batch(from_rev, to_rev, events).await?;
        let guard = self.current.lock().await;
        if let Some(snap) = guard.as_ref()
            && (!self.compat_mode.load(Ordering::Acquire) || cache_epoch > 0)
        {
            let v2 = EdgeClusterSnapshotV2 {
                cache_epoch,
                earliest_valid_cache_epoch,
                snapshot: snap.clone(),
            };
            self.snapshot_cipher
                .save_snapshot_v2(&self.snapshot_enc_path, &v2)?;
        }
        self.oversize_isolated.store(false, Ordering::Release);
        self.pipeline.set_data_plane_ready(true);
        Ok(rev)
    }

    /// Returns the currently applied revision, or `Revision::ZERO` if none.
    pub async fn current_revision(&self) -> Revision {
        self.current
            .lock()
            .await
            .as_ref()
            .map_or(Revision::ZERO, |s| s.revision)
    }

    /// Triggers Cutpoint 4 (`AfterPublishBeforeAck`) if armed for persistence/ack testing.
    ///
    /// # Errors
    ///
    /// Returns [`AgentError`] when `AfterPublishBeforeAck` crash injection is armed.
    pub fn confirm_published_before_ack(&self) -> Result<(), AgentError> {
        self.snapshot_cipher
            .check_cutpoint(PersistCutpoint::AfterPublishBeforeAck)
    }
}

fn compute_self_binary_sha256() -> String {
    let Ok(exe) = std::env::current_exe() else {
        return "unavailable".to_owned();
    };
    let Ok(bytes) = std::fs::read(exe) else {
        return "unavailable".to_owned();
    };
    bytes_to_hex(digest(&SHA256, &bytes).as_ref())
}
