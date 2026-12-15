//! Atomic data-plane state applier for `FullSnapshot`, `DeltaBatch`, and offline `snapshot.enc`
//! recovery across `TlsIngressState`, `UpstreamPoolManager`, `SiteTable`, `SiteGovernanceTable`,
//! `WafProfilePool`, and `CacheEngine`.

use std::path::PathBuf;
use std::sync::Arc;

use nozdormu_edge_cache::CacheEngine;
use nozdormu_edge_proxy::{ProxyPipeline, SiteTable};
use nozdormu_edge_tls::TlsIngressState;
use nozdormu_edge_upstream::{UpstreamPool, UpstreamPoolManager};
use nozdormu_edge_waf::WafProfilePool;
use nozdormu_proto::{EdgeClusterSnapshot, EdgeConfigDeltaOp, EdgeRevisionEvent, Revision};
use rustls::sign::CertifiedKey;
use tokio::sync::Mutex;

use crate::error::AgentError;
use crate::snapshot::SnapshotCipher;

const MAX_RETAINED_PURGE_WATERMARKS: usize = 4096;

/// Coordinates atomic snapshot & delta updates across all edge data-plane subsystems and seals
/// each committed state into `snapshot.enc` for offline autonomy.
pub struct ClusterStateApplier {
    tls_state: Arc<TlsIngressState>,
    upstreams: Arc<UpstreamPoolManager>,
    pipeline: Arc<ProxyPipeline>,
    waf_pool: Arc<WafProfilePool>,
    cache: Arc<CacheEngine>,
    fallback_cert: Option<Arc<CertifiedKey>>,
    snapshot_cipher: Arc<SnapshotCipher>,
    snapshot_enc_path: PathBuf,
    current: Mutex<Option<EdgeClusterSnapshot>>,
}

impl std::fmt::Debug for ClusterStateApplier {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ClusterStateApplier")
            .field("snapshot_enc_path", &self.snapshot_enc_path)
            .finish_non_exhaustive()
    }
}

impl ClusterStateApplier {
    /// Creates a new [`ClusterStateApplier`] bound to all edge data-plane subsystems.
    #[must_use]
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        tls_state: Arc<TlsIngressState>,
        upstreams: Arc<UpstreamPoolManager>,
        pipeline: Arc<ProxyPipeline>,
        waf_pool: Arc<WafProfilePool>,
        cache: Arc<CacheEngine>,
        fallback_cert: Option<Arc<CertifiedKey>>,
        snapshot_cipher: Arc<SnapshotCipher>,
        snapshot_enc_path: PathBuf,
    ) -> Self {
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
        }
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
        let Some(snapshot) = self
            .snapshot_cipher
            .load_snapshot(&self.snapshot_enc_path)?
        else {
            return Ok(None);
        };
        let rev = snapshot.revision;
        self.apply_snapshot_inner(snapshot, false).await?;
        Ok(Some(rev))
    }

    /// Atomically applies a [`EdgeClusterSnapshot`] received from `WatchHub` and seals it into
    /// `snapshot.enc`.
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
        self.apply_snapshot_inner(snapshot, true).await?;
        Ok(rev)
    }

    async fn apply_snapshot_inner(
        &self,
        snapshot: EdgeClusterSnapshot,
        persist_to_disk: bool,
    ) -> Result<(), AgentError> {
        let mut guard = self.current.lock().await;

        self.waf_pool
            .reload_profiles(snapshot.waf_profiles.clone())
            .await?;
        self.upstreams.reload(&snapshot.upstreams)?;
        self.tls_state
            .reload_certificates(&snapshot.certificates, self.fallback_cert.clone())?;
        self.pipeline
            .reload_sites(SiteTable::from_sites(&snapshot.sites));
        for purge in &snapshot.purge_watermarks {
            self.cache.apply_purge(purge);
        }

        if persist_to_disk {
            self.snapshot_cipher
                .save_snapshot(&self.snapshot_enc_path, &snapshot)?;
        }
        *guard = Some(snapshot);
        Ok(())
    }

    /// Atomically applies an ordered `DeltaBatch` onto the active state and updates `snapshot.enc`.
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
        let mut snap = guard.take().unwrap_or_else(|| EdgeClusterSnapshot {
            revision: from_rev,
            sites: Vec::new(),
            upstreams: Vec::new(),
            waf_profiles: Vec::new(),
            certificates: Vec::new(),
            purge_watermarks: Vec::new(),
            node_auth_epoch: 0,
        });

        let mut sites_dirty = false;
        let mut certs_dirty = false;

        for event in events {
            let ev_rev = event.revision;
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
                    let compiled = Arc::new(UpstreamPool::from_config(&pool_cfg)?);
                    self.upstreams.upsert_pool(compiled);
                    if let Some(existing) = snap.upstreams.iter_mut().find(|u| u.id == pool_cfg.id)
                    {
                        *existing = pool_cfg;
                    } else {
                        snap.upstreams.push(pool_cfg);
                    }
                }
                EdgeConfigDeltaOp::DeleteUpstream(pool_id) => {
                    self.upstreams.remove_pool(&pool_id);
                    snap.upstreams.retain(|u| u.id != pool_id);
                }
                EdgeConfigDeltaOp::UpsertWafProfile(profile) => {
                    let profile = *profile;
                    let _ = self.waf_pool.upsert_profile(profile.clone()).await?;
                    if let Some(existing) =
                        snap.waf_profiles.iter_mut().find(|p| p.id == profile.id)
                    {
                        *existing = profile;
                    } else {
                        snap.waf_profiles.push(profile);
                    }
                }
                EdgeConfigDeltaOp::DeleteWafProfile(profile_id) => {
                    self.waf_pool.remove_profile(&profile_id);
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
                    self.cache.apply_purge(&purge_req);
                    snap.purge_watermarks.push(purge_req);
                    if snap.purge_watermarks.len() > MAX_RETAINED_PURGE_WATERMARKS {
                        let excess = snap.purge_watermarks.len() - MAX_RETAINED_PURGE_WATERMARKS;
                        snap.purge_watermarks.drain(..excess);
                    }
                }
                EdgeConfigDeltaOp::Prefetch(prefetch_req) => {
                    let _ = self.cache.enqueue_prefetch(&prefetch_req);
                }
            }
            if ev_rev > snap.revision {
                snap.revision = ev_rev;
            }
        }

        if certs_dirty {
            self.tls_state
                .reload_certificates(&snap.certificates, self.fallback_cert.clone())?;
        }
        if sites_dirty {
            self.pipeline
                .reload_sites(SiteTable::from_sites(&snap.sites));
        }

        if to_rev > snap.revision {
            snap.revision = to_rev;
        }
        let final_rev = snap.revision;
        let save_res = self
            .snapshot_cipher
            .save_snapshot(&self.snapshot_enc_path, &snap);
        *guard = Some(snap);
        save_res?;
        Ok(final_rev)
    }

    /// Returns the currently applied revision, or `Revision::ZERO` if none.
    pub async fn current_revision(&self) -> Revision {
        self.current
            .lock()
            .await
            .as_ref()
            .map_or(Revision::ZERO, |s| s.revision)
    }
}
