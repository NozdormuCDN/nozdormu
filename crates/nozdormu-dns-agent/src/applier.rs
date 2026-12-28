//! Atomic `DNS` state applier for `FullSnapshot`, `DeltaBatch`, `HealthSnapshot`, `DNS-01`
//! challenges, and offline `NOZDNSS1` `dns_snapshot.enc` recovery.

use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};

use nozdormu_dns_gslb::{AuthoritativeEngine, GslbError};
use nozdormu_proto::{
    Dns01ChallengeOp, DnsClusterSnapshot, DnsClusterSnapshotV2, DnsConfigDeltaOp, DnsRevisionEvent,
    GslbHealthSnapshot, Revision,
};
use tokio::sync::Mutex;

use crate::error::AgentError;
use crate::snapshot::{DnsSnapshotCipher, PersistCutpoint};

#[cfg(test)]
mod tests;

/// Coordinates atomic snapshot & delta updates on [`AuthoritativeEngine`] (and its [`GeoEngine`](nozdormu_dns_geo::GeoEngine)
/// override trie) while sealing committed states into `dns_snapshot.enc` for offline autonomy.
pub struct DnsStateApplier {
    engine: Arc<AuthoritativeEngine>,
    snapshot_cipher: Arc<DnsSnapshotCipher>,
    snapshot_enc_path: PathBuf,
    current: Mutex<Option<DnsClusterSnapshot>>,
    data_plane_ready: AtomicBool,
    oversize_isolated: AtomicBool,
    cache_epoch: AtomicU64,
}

impl std::fmt::Debug for DnsStateApplier {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("DnsStateApplier")
            .field("snapshot_enc_path", &self.snapshot_enc_path)
            .finish_non_exhaustive()
    }
}

impl DnsStateApplier {
    /// Creates a new [`DnsStateApplier`] bound to `engine` and `snapshot_cipher`.
    #[must_use]
    pub fn new(
        engine: Arc<AuthoritativeEngine>,
        snapshot_cipher: Arc<DnsSnapshotCipher>,
        snapshot_enc_path: PathBuf,
    ) -> Self {
        Self {
            engine,
            snapshot_cipher,
            snapshot_enc_path,
            current: Mutex::new(None),
            data_plane_ready: AtomicBool::new(true),
            oversize_isolated: AtomicBool::new(false),
            cache_epoch: AtomicU64::new(0),
        }
    }

    /// Returns whether the DNS data plane is currently admitted (`!oversize_isolated`).
    #[must_use]
    pub fn is_data_plane_ready(&self) -> bool {
        self.data_plane_ready.load(Ordering::Acquire)
    }

    /// Returns whether `D2` `oversize_isolated` mode is currently active.
    #[must_use]
    pub fn is_oversize_isolated(&self) -> bool {
        self.oversize_isolated.load(Ordering::Acquire)
    }

    /// Returns the active cache/config epoch.
    #[must_use]
    pub fn current_epoch(&self) -> u64 {
        self.cache_epoch.load(Ordering::Acquire)
    }

    /// Sets `D3` compatibility mode (`true` = `O`-compatible `NOZDNSS1`, `false` = `NOZDNSS2`).
    pub fn set_compat_mode(&self, compat: bool) {
        self.snapshot_cipher.set_compat_mode(compat);
    }

    /// Returns the backing [`DnsSnapshotCipher`].
    #[must_use]
    pub const fn snapshot_cipher(&self) -> &Arc<DnsSnapshotCipher> {
        &self.snapshot_cipher
    }

    /// Triggers `PersistCutpoint::AfterPublishBeforeAck` after disk and runtime memory
    /// publication completes and before sending `WatchHub` ACK (`D2.3` Cutpoint 4).
    ///
    /// # Errors
    ///
    /// Returns [`AgentError`] if an injected Cutpoint 4 failure fires.
    pub fn confirm_published_before_ack(&self) -> Result<(), AgentError> {
        self.snapshot_cipher
            .trigger_cutpoint(PersistCutpoint::AfterPublishBeforeAck)
    }

    /// Loads and applies `dns_snapshot.enc` if present on disk, returning the recovered [`Revision`].
    ///
    /// # Errors
    ///
    /// Returns [`AgentError`] if decrypting `dns_snapshot.enc` fails (e.g. tampering, truncation,
    /// invalid magic header) or applying the snapshot to [`AuthoritativeEngine`] fails.
    pub async fn restore_from_disk(&self) -> Result<Option<Revision>, AgentError> {
        let Some(v2) = self
            .snapshot_cipher
            .load_snapshot_v2(&self.snapshot_enc_path)?
        else {
            return Ok(None);
        };
        let rev = v2.snapshot.revision;
        let mut guard = self.current.lock().await;
        self.engine.apply_cluster_snapshot(v2.snapshot.clone())?;
        if v2.cache_epoch > 0 {
            self.cache_epoch.store(v2.cache_epoch, Ordering::Release);
            self.snapshot_cipher.set_active_epoch(v2.cache_epoch);
        }
        self.oversize_isolated.store(false, Ordering::Release);
        self.data_plane_ready.store(true, Ordering::Release);
        *guard = Some(v2.snapshot);
        Ok(Some(rev))
    }

    /// Applies an epoch-aware [`DnsClusterSnapshotV2`] after `D3` `migration_committed`.
    ///
    /// # Errors
    ///
    /// Returns [`AgentError`] if snapshot validation, persistence, or memory publication fails.
    pub async fn apply_full_snapshot_v2(
        &self,
        v2: DnsClusterSnapshotV2,
    ) -> Result<Revision, AgentError> {
        self.snapshot_cipher.set_compat_mode(false);
        self.snapshot_cipher.set_active_epoch(v2.cache_epoch);
        let rev = self.apply_full_snapshot(v2.snapshot).await?;
        self.cache_epoch.store(v2.cache_epoch, Ordering::Release);
        Ok(rev)
    }

    /// Applies an epoch-aware `DeltaBatchV2` after `D3` `migration_committed`.
    ///
    /// # Errors
    ///
    /// Returns [`AgentError`] if delta continuity, persistence, or memory publication fails.
    pub async fn apply_delta_batch_v2(
        &self,
        from_rev: Revision,
        to_rev: Revision,
        events: Vec<DnsRevisionEvent>,
        cache_epoch: u64,
    ) -> Result<Revision, AgentError> {
        self.snapshot_cipher.set_compat_mode(false);
        self.snapshot_cipher.set_active_epoch(cache_epoch);
        let rev = self.apply_delta_batch(from_rev, to_rev, events).await?;
        self.cache_epoch.store(cache_epoch, Ordering::Release);
        Ok(rev)
    }

    /// Validates a `WatchHub` snapshot and seals it into `dns_snapshot.enc` before publication.
    ///
    /// # Errors
    ///
    /// Returns [`AgentError`] if the revision regresses, validation fails or sealing fails.
    pub async fn apply_full_snapshot(
        &self,
        snapshot: DnsClusterSnapshot,
    ) -> Result<Revision, AgentError> {
        let rev = snapshot.revision;
        let mut guard = self.current.lock().await;
        if let Some(current) = guard.as_ref()
            && rev < current.revision
        {
            return Err(GslbError::RevisionRegression {
                current: current.revision.as_u64(),
                event: rev.as_u64(),
            }
            .into());
        }
        let commit_res = self
            .engine
            .apply_cluster_snapshot_with_commit(snapshot.clone(), || {
                #[cfg(test)]
                tests::pause_before_save();
                self.snapshot_cipher
                    .save_snapshot(&self.snapshot_enc_path, &snapshot)?;
                self.snapshot_cipher
                    .trigger_cutpoint(PersistCutpoint::AfterDirSyncBeforePublish)
            });
        match commit_res {
            Ok(()) => {
                // Verify readback after exiting oversize_isolated, and mark data plane ready.
                if self.oversize_isolated.load(Ordering::Acquire) {
                    let _ = self
                        .snapshot_cipher
                        .load_snapshot(&self.snapshot_enc_path)?;
                    self.oversize_isolated.store(false, Ordering::Release);
                }
                self.data_plane_ready.store(true, Ordering::Release);
                *guard = Some(snapshot);
                Ok(rev)
            }
            Err(err) => {
                // Cutpoint 3 recovery: if disk was committed and memory publish failed,
                // withdraw readiness and reload authoritative disk state so memory == disk.
                let err_str = err.to_string();
                if err_str.contains("MAX_AGENT_ENC_FILE_BYTES") {
                    self.oversize_isolated.store(true, Ordering::Release);
                    self.data_plane_ready.store(false, Ordering::Release);
                } else if let Ok(Some(disk_v2)) = self
                    .snapshot_cipher
                    .load_snapshot_v2(&self.snapshot_enc_path)
                    && disk_v2.snapshot.revision
                        > guard.as_ref().map_or(Revision::ZERO, |s| s.revision)
                {
                    self.data_plane_ready.store(false, Ordering::Release);
                    if self
                        .engine
                        .apply_cluster_snapshot(disk_v2.snapshot.clone())
                        .is_ok()
                    {
                        *guard = Some(disk_v2.snapshot);
                        self.data_plane_ready.store(true, Ordering::Release);
                    }
                }
                Err(err)
            }
        }
    }

    /// Validates revision continuity and atomically applies an ordered `DeltaBatch` onto the active
    /// [`AuthoritativeEngine`] state, persisting the updated snapshot to `dns_snapshot.enc`.
    ///
    /// # Errors
    ///
    /// Returns [`AgentError::DeltaContinuity`] if `from_rev` does not match the currently applied
    /// revision or if event revisions contain a gap/regression (triggering reconnect resync), or
    /// [`AgentError`] if engine application or disk persistence fails.
    pub async fn apply_delta_batch(
        &self,
        from_rev: Revision,
        to_rev: Revision,
        events: Vec<DnsRevisionEvent>,
    ) -> Result<Revision, AgentError> {
        let mut guard = self.current.lock().await;
        let current_rev = guard.as_ref().map_or(Revision::ZERO, |s| s.revision);
        if from_rev != current_rev {
            return Err(AgentError::DeltaContinuity(format!(
                "expected from_rev={}, got from_rev={}",
                current_rev.as_u64(),
                from_rev.as_u64()
            )));
        }
        if to_rev < from_rev {
            return Err(AgentError::DeltaContinuity(format!(
                "delta batch regressed from {} to {}",
                from_rev.as_u64(),
                to_rev.as_u64()
            )));
        }

        if events.is_empty() {
            if to_rev != from_rev {
                return Err(AgentError::DeltaContinuity(format!(
                    "empty delta batch advanced revision from {} to {}",
                    from_rev.as_u64(),
                    to_rev.as_u64()
                )));
            }
            return Ok(current_rev);
        }

        let mut expected_rev = from_rev.as_u64().saturating_add(1);
        for ev in &events {
            if ev.revision.as_u64() != expected_rev {
                return Err(AgentError::DeltaContinuity(format!(
                    "expected contiguous event revision {expected_rev}, got {}",
                    ev.revision.as_u64()
                )));
            }
            expected_rev = expected_rev.saturating_add(1);
        }
        let last_ev_rev = events.last().map_or(from_rev, |e| e.revision);
        if last_ev_rev != to_rev {
            return Err(AgentError::DeltaContinuity(format!(
                "delta batch to_rev={} mismatches last event revision {}",
                to_rev.as_u64(),
                last_ev_rev.as_u64()
            )));
        }

        let mut next_snap = guard.clone().unwrap_or(DnsClusterSnapshot {
            revision: from_rev,
            zones: Vec::new(),
            records: Vec::new(),
            gslb_pools: Vec::new(),
            dnssec_keys: Vec::new(),
            geo_overrides: Vec::new(),
            health: None,
        });

        self.engine.apply_delta_events_with_commit(&events, || {
            for ev in &events {
                apply_op_to_snapshot(&mut next_snap, ev.op.clone());
            }
            next_snap.revision = to_rev;
            #[cfg(test)]
            tests::pause_before_save();
            self.snapshot_cipher
                .save_snapshot(&self.snapshot_enc_path, &next_snap)
        })?;
        *guard = Some(next_snap);
        Ok(to_rev)
    }

    /// Updates live and in-memory health without saving or advancing the revision.
    pub async fn apply_health_snapshot(&self, health: GslbHealthSnapshot) {
        // Serialize both writes with configuration commits, with no cancellation point between them.
        let mut guard = self.current.lock().await;
        self.engine.apply_health_snapshot(health.clone());
        if let Some(snap) = guard.as_mut() {
            snap.health = Some(health);
        }
    }

    /// Applies condensed mesh `GSLB` health summaries into [`AuthoritativeEngine`].
    pub fn apply_mesh_gslb_health(&self, snapshot: nozdormu_proto::MeshGslbHealthSnapshotV1) {
        self.engine.apply_mesh_gslb_health(snapshot);
    }

    /// Applies or withdraws an ephemeral `ACME` `DNS-01` challenge lease in [`AuthoritativeEngine`].
    ///
    /// # Errors
    ///
    /// Returns [`AgentError::Gslb`] if the challenge `FQDN` is invalid.
    pub fn apply_dns01_challenge(&self, op: &Dns01ChallengeOp) -> Result<(), AgentError> {
        match op {
            Dns01ChallengeOp::Upsert(lease) => {
                self.engine.upsert_acme_challenge(lease.clone())?;
            }
            Dns01ChallengeOp::Remove { challenge_id } => {
                let _ = self.engine.remove_acme_challenge(challenge_id);
            }
        }
        Ok(())
    }

    /// Returns the currently applied `DNS` revision, or [`Revision::ZERO`] if none.
    pub async fn current_revision(&self) -> Revision {
        self.current
            .lock()
            .await
            .as_ref()
            .map_or(Revision::ZERO, |s| s.revision)
    }
}

fn apply_op_to_snapshot(snap: &mut DnsClusterSnapshot, op: DnsConfigDeltaOp) {
    match op {
        DnsConfigDeltaOp::UpsertZone(zone) => {
            let zone = *zone;
            if let Some(existing) = snap.zones.iter_mut().find(|z| z.id == zone.id) {
                *existing = zone;
            } else {
                snap.zones.push(zone);
            }
        }
        DnsConfigDeltaOp::DeleteZone(zone_id) => {
            snap.zones.retain(|z| z.id != zone_id);
            snap.records.retain(|r| r.zone_id != zone_id);
            snap.dnssec_keys.retain(|k| k.zone_id != zone_id);
        }
        DnsConfigDeltaOp::UpsertRecord(record) => {
            let record = *record;
            if let Some(existing) = snap.records.iter_mut().find(|r| r.id == record.id) {
                *existing = record;
            } else {
                snap.records.push(record);
            }
        }
        DnsConfigDeltaOp::DeleteRecord(record_id) => {
            snap.records.retain(|r| r.id != record_id);
        }
        DnsConfigDeltaOp::UpsertGslbPool(pool) => {
            let pool = *pool;
            if let Some(existing) = snap.gslb_pools.iter_mut().find(|p| p.id == pool.id) {
                *existing = pool;
            } else {
                snap.gslb_pools.push(pool);
            }
        }
        DnsConfigDeltaOp::DeleteGslbPool(pool_id) => {
            snap.gslb_pools.retain(|p| p.id != pool_id);
        }
        DnsConfigDeltaOp::UpsertDnssecKey(key) => {
            let key = *key;
            if let Some(existing) = snap.dnssec_keys.iter_mut().find(|k| k.key_id == key.key_id) {
                *existing = key;
            } else {
                snap.dnssec_keys.push(key);
            }
        }
        DnsConfigDeltaOp::DeleteDnssecKey(key_id) => {
            snap.dnssec_keys.retain(|k| k.key_id != key_id);
        }
        DnsConfigDeltaOp::DeleteDnssecKeysForZone(zone_id) => {
            snap.dnssec_keys.retain(|k| k.zone_id != zone_id);
        }
        DnsConfigDeltaOp::UpsertGeoOverride(rule) => {
            if let Some(existing) = snap.geo_overrides.iter_mut().find(|g| g.id == rule.id) {
                *existing = rule;
            } else {
                snap.geo_overrides.push(rule);
            }
        }
        DnsConfigDeltaOp::DeleteGeoOverride(id) => {
            snap.geo_overrides.retain(|g| g.id != id);
        }
    }
}
