//! Unified multi-tier [`CacheEngine`] combining two-phase `Vary` keys, `UncacheablePredictor`,
//! per-chunk `CacheLock` + `watch` streaming, L1 `S3-FIFO`, L2 `NVMe` sequential regions,
//! $O(1)$ invalidation watermarks, and background `PrefetchQueue`.

use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::time::Duration;

use bytes::Bytes;
use http::HeaderMap;
use nozdormu_proto::{CachePolicyConfig, PrefetchRequest, PurgeRequest};
use parking_lot::{Mutex, RwLock};
use tokio::sync::{Semaphore, watch};
use tokio::task::JoinHandle;

use crate::error::CacheError;
use crate::key::{CacheKey, ChunkKey, PrimaryKey, VarianceKey, VaryIndex, VarySpec};
use crate::l1_s3fifo::{L1Stats, L2AdmissionPolicy, ShardedS3Fifo};
use crate::l2_nvme::{DEFAULT_REGION_SIZE_BYTES, NvmeConfig, NvmeRecoveryReport, NvmeRegionStore};
use crate::lock::{ChunkLockTable, LockOutcome};
use crate::meta::{DEFAULT_CHUNK_SIZE, ObjectMeta};
use crate::predictor::UncacheablePredictor;
use crate::purge::{InvalidationState, InvalidationWatermarks, PrefetchFetcher, PrefetchQueue};

/// Configuration for [`CacheEngine`].
#[derive(Debug, Clone)]
pub struct CacheConfig {
    /// Master switch for the edge cache engine.
    pub enabled: bool,
    /// Optional filesystem directory for L2 `NVMe` regions and per-shard checkpoints.
    /// When `None`, the engine operates in pure L1 in-memory mode.
    pub cache_dir: Option<PathBuf>,
    /// Maximum total L1 chunk payload bytes across all shards.
    pub l1_max_bytes: usize,
    /// Maximum total L1 chunk entry count across all shards.
    pub l1_max_entries: usize,
    /// Number of cache shards (used across L1 `S3-FIFO`, L2 `NVMe`, predictor, and vary index).
    pub shards: usize,
    /// Fixed chunk size in bytes (defaults to `1 MiB`).
    pub chunk_size: usize,
    /// L2 `NVMe` region file target size in bytes (`16..=64 MiB` in production).
    pub l2_region_size_bytes: usize,
    /// Total L2 `NVMe` disk quota across all shards in bytes.
    pub l2_max_total_bytes: u64,
    /// L2 sequential write buffer flush threshold in bytes.
    pub l2_write_buffer_bytes: usize,
    /// L2 `NVMe` write admission filter policy.
    pub l2_admission: L2AdmissionPolicy,
    /// Default TTL in seconds for `UncacheablePredictor` entries.
    pub uncacheable_ttl_secs: u64,
    /// Bounded capacity of the background `PrefetchQueue`.
    pub prefetch_queue_capacity: usize,
    /// Maximum concurrent background prefetch warmup fetches.
    pub prefetch_concurrency: usize,
    /// When true, L2 `NVMe` reuse after restart requires explicit `cache_epoch` + `Ctrl`
    /// range-proof verification via [`CacheEngine::verify_or_reset_l2_epoch`].
    pub enforce_l2_epoch_proof: bool,
}

impl Default for CacheConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            cache_dir: None,
            l1_max_bytes: 256 * 1024 * 1024,
            l1_max_entries: 65_536,
            shards: 16,
            chunk_size: DEFAULT_CHUNK_SIZE,
            l2_region_size_bytes: DEFAULT_REGION_SIZE_BYTES,
            l2_max_total_bytes: 1024 * 1024 * 1024,
            l2_write_buffer_bytes: 256 * 1024,
            l2_admission: L2AdmissionPolicy::S3FifoFilter,
            uncacheable_ttl_secs: 30,
            prefetch_queue_capacity: 1024,
            prefetch_concurrency: 4,
            enforce_l2_epoch_proof: false,
        }
    }
}

/// Multi-tier edge cache engine.
pub struct CacheEngine {
    config: CacheConfig,
    l1: ShardedS3Fifo,
    l2: RwLock<Option<Arc<NvmeRegionStore>>>,
    locks: ChunkLockTable,
    predictor: UncacheablePredictor,
    vary_index: VaryIndex,
    watermarks: InvalidationWatermarks,
    prefetch: PrefetchQueue,
    swr_sem: Arc<Semaphore>,
    active_cache_epoch: AtomicU64,
    earliest_valid_cache_epoch: AtomicU64,
    l2_epoch_verified: AtomicBool,
    draining_readonly: AtomicBool,
    epoch_gate_lock: Mutex<()>,
}

impl std::fmt::Debug for CacheEngine {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CacheEngine")
            .field("enabled", &self.config.enabled)
            .field("shards", &self.config.shards)
            .field("chunk_size", &self.config.chunk_size)
            .field("l2_enabled", &self.l2.read().is_some())
            .finish_non_exhaustive()
    }
}

impl CacheEngine {
    /// Initializes a [`CacheEngine`] (including opening L2 `NVMe` regions and recovering per-shard
    /// checkpoints if `config.cache_dir` is set).
    ///
    /// # Errors
    ///
    /// Returns [`CacheError`] if `config` is invalid or L2 `NVMe` initialization fails.
    pub fn open(config: CacheConfig) -> Result<Self, CacheError> {
        if config.chunk_size == 0 {
            return Err(CacheError::Config("chunk_size must be > 0".to_owned()));
        }
        let shards = config.shards.max(1);
        let l1 = ShardedS3Fifo::new(
            shards,
            config.l1_max_bytes,
            config.l1_max_entries,
            config.l2_admission,
        );
        let l2 = if let Some(dir) = &config.cache_dir {
            Some(Arc::new(NvmeRegionStore::open(NvmeConfig {
                dir: dir.clone(),
                shards,
                region_size_bytes: config.l2_region_size_bytes,
                max_total_bytes: config.l2_max_total_bytes,
                write_buffer_bytes: config.l2_write_buffer_bytes,
            })?))
        } else {
            None
        };

        let initial_epoch = if config.enforce_l2_epoch_proof {
            0
        } else {
            l2.as_ref()
                .and_then(|store| store.recovery_report().restored_cache_epoch)
                .unwrap_or(0)
        };
        let initial_l2_verified = match &l2 {
            None => true,
            Some(store) => {
                let rep = store.recovery_report();
                if config.enforce_l2_epoch_proof {
                    !rep.has_restored_checkpoints && !rep.mixed_cache_epochs
                } else {
                    !rep.mixed_cache_epochs
                }
            }
        };

        Ok(Self {
            l1,
            l2: RwLock::new(l2),
            locks: ChunkLockTable::new((shards * 4).max(32)),
            predictor: UncacheablePredictor::new(
                shards.max(16),
                65_536,
                Duration::from_secs(config.uncacheable_ttl_secs.max(1)),
            ),
            vary_index: VaryIndex::new(shards.max(16), 65_536),
            watermarks: InvalidationWatermarks::new(),
            prefetch: PrefetchQueue::new(config.prefetch_queue_capacity),
            swr_sem: Arc::new(Semaphore::new(64)),
            active_cache_epoch: AtomicU64::new(initial_epoch),
            earliest_valid_cache_epoch: AtomicU64::new(0),
            l2_epoch_verified: AtomicBool::new(initial_l2_verified),
            draining_readonly: AtomicBool::new(false),
            epoch_gate_lock: Mutex::new(()),
            config,
        })
    }

    /// Opens and attaches the L2 `NVMe` store at `dir` (only after holding exclusive L2 writer lock
    /// on handover admission).
    ///
    /// # Errors
    ///
    /// Returns [`CacheError`] if opening or recovering L2 fails.
    pub fn attach_l2(&self, dir: PathBuf) -> Result<(), CacheError> {
        let _gate = self.epoch_gate_lock.lock();
        let shards = self.config.shards.max(1);
        let store = Arc::new(NvmeRegionStore::open(NvmeConfig {
            dir,
            shards,
            region_size_bytes: self.config.l2_region_size_bytes,
            max_total_bytes: self.config.l2_max_total_bytes,
            write_buffer_bytes: self.config.l2_write_buffer_bytes,
        })?);
        let rep = store.recovery_report();
        let verified = if self.config.enforce_l2_epoch_proof {
            !rep.has_restored_checkpoints && !rep.mixed_cache_epochs
        } else {
            !rep.mixed_cache_epochs
        };
        self.l2_epoch_verified.store(verified, Ordering::Release);
        *self.l2.write() = Some(store);
        Ok(())
    }

    /// Flushes and checkpoints any attached L2 `NVMe` store, returning its checkpoint sequence and
    /// detaching the writer handle before releasing the exclusive L2 writer lock.
    ///
    /// # Errors
    ///
    /// Returns [`CacheError`] if flushing or checkpoint persistence fails.
    pub fn detach_l2(&self) -> Result<u64, CacheError> {
        let l2_opt = self.l2.write().take();
        if let Some(l2) = l2_opt {
            l2.flush_and_checkpoint()?;
            Ok(l2.checkpoint_seq())
        } else {
            Ok(0)
        }
    }

    /// Returns the current L2 `checkpoint_seq` (or `0` when L2 is not attached).
    #[must_use]
    pub fn l2_checkpoint_seq(&self) -> u64 {
        self.l2.read().as_ref().map_or(0, |l2| l2.checkpoint_seq())
    }

    /// Returns the active `cache_epoch` enforced across all reads and writes.
    #[must_use]
    pub fn active_cache_epoch(&self) -> u64 {
        self.active_cache_epoch.load(Ordering::Acquire)
    }

    /// Returns the earliest valid `cache_epoch` reported by `Ctrl`.
    #[must_use]
    pub fn earliest_valid_cache_epoch(&self) -> u64 {
        self.earliest_valid_cache_epoch.load(Ordering::Acquire)
    }

    /// Returns whether persisted L2 state has passed `cache_epoch` + `Ctrl` verification.
    #[must_use]
    pub fn is_l2_epoch_verified(&self) -> bool {
        self.l2_epoch_verified.load(Ordering::Acquire)
    }

    /// Returns whether this engine is fenced in `draining_readonly` mode (no new cache writes).
    #[must_use]
    pub fn is_draining_readonly(&self) -> bool {
        self.draining_readonly.load(Ordering::Acquire)
    }

    /// Toggles `draining_readonly` fencing so retiring workers reject new cache fills/mutations.
    pub fn set_draining_readonly(&self, readonly: bool) {
        self.draining_readonly.store(readonly, Ordering::Release);
    }

    /// Captures the request `T1` consistency stamp `(cache_epoch, purge_seq_watermark)`.
    #[must_use]
    pub fn current_t1_stamp(&self) -> (u64, u64) {
        (self.active_cache_epoch(), self.watermarks.current_seq())
    }

    /// Returns `true` if an existing inflight request started before the active `cache_epoch` or
    /// before a matching `Purge` watermark was applied.
    #[must_use]
    pub fn is_flight_stale(
        &self,
        flight_epoch: u64,
        flight_t1_seq: u64,
        site_id: &str,
        url_key: &str,
    ) -> bool {
        flight_epoch != self.active_cache_epoch()
            || self
                .watermarks
                .has_purge_after_seq(site_id, url_key, flight_t1_seq)
    }

    /// Acquires a per-chunk singleflight lock scoped to `(t1_epoch, t1_purge_seq)` so new
    /// requests never coalesce onto old-epoch or pre-purge `ReadWatcher` streams (`CE-02`, `CE-08`).
    #[must_use]
    pub fn acquire_chunk_lock(
        &self,
        key: ChunkKey,
        t1_epoch: u64,
        t1_purge_seq: u64,
        site_id: &str,
        url_key: &str,
    ) -> LockOutcome {
        self.locks
            .acquire_epoch_scoped(key, t1_epoch, t1_purge_seq, |fe, fs| {
                self.is_flight_stale(fe, fs, site_id, url_key)
            })
    }

    /// Stages an offline snapshot's `cache_epoch` during cold disk recovery without authorizing
    /// L2 reads until `Ctrl` supplies the valid-epoch proof (`CE-06`, `CE-11`).
    ///
    /// Preserves an existing matching L2 store in an unverified state (so subsequent `WatchHub`
    /// verification can reuse it) while immediately sealing any mismatched/corrupt L2 epoch.
    pub fn stage_offline_snapshot_epoch(
        &self,
        snapshot_cache_epoch: u64,
        earliest_valid_epoch: u64,
    ) {
        let _gate = self.epoch_gate_lock.lock();
        self.active_cache_epoch
            .store(snapshot_cache_epoch, Ordering::Release);
        self.earliest_valid_cache_epoch
            .store(earliest_valid_epoch, Ordering::Release);

        let l2_opt = self.l2.read().as_ref().map(Arc::clone);
        if let Some(l2) = l2_opt {
            let rep = l2.recovery_report();
            let mismatch = rep.has_restored_checkpoints
                && (rep.mixed_cache_epochs
                    || l2.cache_epoch() != snapshot_cache_epoch
                    || snapshot_cache_epoch < earliest_valid_epoch);
            if mismatch {
                self.l1.clear();
                self.vary_index.clear();
                let _ = l2.seal_and_reset(snapshot_cache_epoch);
            }
            let verified = !self.config.enforce_l2_epoch_proof && !mismatch;
            self.l2_epoch_verified.store(verified, Ordering::Release);
        } else {
            self.l2_epoch_verified
                .store(!self.config.enforce_l2_epoch_proof, Ordering::Release);
        }
    }

    /// Verifies offline L2 reuse against `snapshot_cache_epoch` and `Ctrl`'s valid-epoch proof,
    /// sealing old L2 data into quarantine and starting a clean empty L2 if verification fails
    /// (`CE-06`, `CE-07`, `CE-10`).
    ///
    /// Returns `Ok(true)` if existing L2 (or fresh empty L2) was accepted for `snapshot_cache_epoch`,
    /// or `Ok(false)` if stale/unverified L2 was sealed and reset.
    ///
    /// # Errors
    ///
    /// Returns [`CacheError`] if sealing stale L2 regions/checkpoints fails.
    pub fn verify_or_reset_l2_epoch(
        &self,
        snapshot_cache_epoch: u64,
        earliest_valid_epoch: u64,
        has_ctrl_range_proof: bool,
    ) -> Result<bool, CacheError> {
        let _gate = self.epoch_gate_lock.lock();
        let prev_epoch = self
            .active_cache_epoch
            .swap(snapshot_cache_epoch, Ordering::AcqRel);
        self.earliest_valid_cache_epoch
            .store(earliest_valid_epoch, Ordering::Release);

        if prev_epoch != snapshot_cache_epoch {
            self.l1.clear();
            self.vary_index.clear();
        }

        let l2_opt = self.l2.read().as_ref().map(Arc::clone);
        if let Some(l2) = l2_opt {
            let rep = l2.recovery_report();
            if !rep.has_restored_checkpoints && !rep.mixed_cache_epochs && prev_epoch == 0 {
                l2.set_cache_epoch(snapshot_cache_epoch);
                self.l2_epoch_verified.store(true, Ordering::Release);
                return Ok(true);
            }
            let proof_ok = !self.config.enforce_l2_epoch_proof || has_ctrl_range_proof;
            let reusable = proof_ok
                && !rep.mixed_cache_epochs
                && l2.cache_epoch() == snapshot_cache_epoch
                && snapshot_cache_epoch >= earliest_valid_epoch;
            if reusable {
                self.l2_epoch_verified.store(true, Ordering::Release);
                return Ok(true);
            }
            self.l1.clear();
            self.vary_index.clear();
            l2.seal_and_reset(snapshot_cache_epoch)?;
            self.l2_epoch_verified.store(true, Ordering::Release);
            return Ok(false);
        }

        Ok(prev_epoch == snapshot_cache_epoch)
    }

    /// Advances the active `cache_epoch` at runtime (e.g. on `CacheEpochUpdate` or snapshot
    /// epoch bump), clearing L1 and sealing old L2 generations immediately (`CE-07`).
    ///
    /// # Errors
    ///
    /// Returns [`CacheError`] if L2 sealing fails.
    pub fn advance_cache_epoch(
        &self,
        new_epoch: u64,
        earliest_valid_epoch: u64,
    ) -> Result<bool, CacheError> {
        let _gate = self.epoch_gate_lock.lock();
        self.earliest_valid_cache_epoch
            .store(earliest_valid_epoch, Ordering::Release);
        let prev = self.active_cache_epoch.load(Ordering::Acquire);
        if new_epoch <= prev {
            return Ok(false);
        }
        self.active_cache_epoch.store(new_epoch, Ordering::Release);
        self.l1.clear();
        self.vary_index.clear();
        let l2_opt = self.l2.read().as_ref().map(Arc::clone);
        if let Some(l2) = l2_opt {
            l2.seal_and_reset(new_epoch)?;
            self.l2_epoch_verified.store(true, Ordering::Release);
        }
        Ok(true)
    }

    /// Returns whether caching is globally enabled on this engine.
    #[must_use]
    pub const fn is_enabled(&self) -> bool {
        self.config.enabled
    }

    /// Returns the configured chunk size in bytes (`1 MiB` by default).
    #[must_use]
    pub const fn chunk_size(&self) -> usize {
        self.config.chunk_size
    }

    /// Returns a reference to the per-chunk singleflight [`ChunkLockTable`].
    #[must_use]
    pub const fn locks(&self) -> &ChunkLockTable {
        &self.locks
    }

    /// Returns a reference to the [`UncacheablePredictor`].
    #[must_use]
    pub const fn predictor(&self) -> &UncacheablePredictor {
        &self.predictor
    }

    /// Returns a reference to the [`VaryIndex`].
    #[must_use]
    pub const fn vary_index(&self) -> &VaryIndex {
        &self.vary_index
    }

    /// Returns a reference to [`InvalidationWatermarks`].
    #[must_use]
    pub const fn watermarks(&self) -> &InvalidationWatermarks {
        &self.watermarks
    }

    /// Returns the semaphore bounding concurrent background `SWR` revalidations.
    #[must_use]
    pub fn swr_semaphore(&self) -> Arc<Semaphore> {
        Arc::clone(&self.swr_sem)
    }

    /// Allocates a strictly monotonic logical timestamp sequence number for metadata creation or
    /// `304` revival.
    #[must_use]
    pub fn next_seq(&self) -> u64 {
        self.watermarks.next_seq()
    }

    /// Resolves the two-phase [`CacheKey`] for an incoming request, returning `None` when
    /// `Vary: *` has been recorded for `primary`.
    #[must_use]
    pub fn resolve_cache_key(
        &self,
        primary: PrimaryKey,
        req_headers: &HeaderMap,
        policy: &CachePolicyConfig,
    ) -> Option<CacheKey> {
        match self.vary_index.get(&primary) {
            Some(VarySpec::Star) => None,
            Some(VarySpec::Headers(names)) => {
                let var = VarianceKey::compute(&names, req_headers);
                Some(CacheKey::new(primary, var))
            }
            None => {
                if policy.vary_headers.is_empty() {
                    Some(CacheKey::new(primary, VarianceKey::NONE))
                } else {
                    let var = VarianceKey::compute(&policy.vary_headers, req_headers);
                    Some(CacheKey::new(primary, var))
                }
            }
        }
    }

    /// Looks up [`ObjectMeta`] in L1, falling back to L2 `NVMe` (and promoting back into L1),
    /// rejecting any metadata from a stale `cache_epoch` or unverified L2 volume.
    #[must_use]
    pub fn lookup_meta(&self, key: &CacheKey) -> Option<ObjectMeta> {
        let active_epoch = self.active_cache_epoch();
        if let Some(meta) = self.l1.get_meta(key)
            && meta.cache_epoch == active_epoch
        {
            return Some(meta);
        }
        let l2_opt = self.l2.read().as_ref().map(Arc::clone);
        if let Some(l2) = l2_opt
            && self.l2_epoch_verified.load(Ordering::Acquire)
            && l2.cache_epoch() == active_epoch
            && let Some(meta) = l2.get_meta(key)
            && meta.cache_epoch == active_epoch
        {
            self.l1.put_meta(meta.clone());
            return Some(meta);
        }
        None
    }

    /// Evaluates purge watermarks against `meta`.
    #[must_use]
    pub fn check_watermarks(&self, meta: &ObjectMeta) -> InvalidationState {
        self.watermarks.check_meta(meta)
    }

    /// Stores [`ObjectMeta`] in L1, L2 `NVMe` (if enabled), and updates [`VaryIndex`].
    pub fn put_meta(&self, mut meta: ObjectMeta) {
        if self.draining_readonly.load(Ordering::Acquire) {
            return;
        }
        let active = self.active_cache_epoch();
        if meta.cache_epoch != 0 && meta.cache_epoch != active {
            return;
        }
        meta.cache_epoch = active;
        self.put_meta_inner(meta);
    }

    /// Atomically verifies `req_epoch` and active `Purge` watermarks at `T4` under the
    /// watermark read lock before publishing `meta` (`CE-01`, `CE-02`, `CE-03`, `CE-04`).
    #[must_use]
    pub fn put_meta_for_epoch(&self, meta: ObjectMeta, req_epoch: u64) -> bool {
        self.put_meta_for_t1(meta, req_epoch, None)
    }

    /// Atomically verifies `req_epoch` AND `t1_seq` watermark continuity at `T4` (`CE-01`..`CE-09`).
    #[must_use]
    pub fn put_meta_for_t1(
        &self,
        mut meta: ObjectMeta,
        req_epoch: u64,
        t1_seq: Option<u64>,
    ) -> bool {
        if self.draining_readonly.load(Ordering::Acquire) {
            return false;
        }
        let check_meta = meta.clone();
        self.watermarks
            .verify_t1_and_commit_under_lock(&check_meta, t1_seq, || {
                if req_epoch != self.active_cache_epoch()
                    || self.draining_readonly.load(Ordering::Acquire)
                {
                    return false;
                }
                meta.cache_epoch = req_epoch;
                self.put_meta_inner(meta);
                true
            })
            == Some(true)
    }

    fn put_meta_inner(&self, meta: ObjectMeta) {
        if meta.vary_headers.is_empty() {
            self.vary_index
                .put(meta.cache_key.primary, VarySpec::Headers(Vec::new()));
        } else {
            self.vary_index.put(
                meta.cache_key.primary,
                VarySpec::Headers(meta.vary_headers.clone()),
            );
        }
        let l2_opt = self.l2.read().as_ref().map(Arc::clone);
        if let Some(l2) = l2_opt
            && let Err(err) = l2.put_meta_with_order(&meta, &self.watermarks.prior_purges(&meta))
        {
            tracing::warn!(error = %err, "failed to persist ObjectMeta to L2 NVMe");
        }
        self.l1.put_meta(meta);
    }

    /// Reads a cached chunk from L1, falling back to lock-free L2 `NVMe` `read_at` and promoting
    /// back into L1 on hit (only when L2 has passed `cache_epoch` verification).
    #[must_use]
    pub fn get_chunk(&self, key: &ChunkKey) -> Option<Bytes> {
        if let Some(bytes) = self.l1.get(key) {
            return Some(bytes);
        }
        let l2_opt = self.l2.read().as_ref().map(Arc::clone);
        if let Some(l2) = l2_opt
            && self.l2_epoch_verified.load(Ordering::Acquire)
            && l2.cache_epoch() == self.active_cache_epoch()
            && let Some(bytes) = l2.get_chunk(key)
        {
            let _ = self.l1.put(*key, bytes.clone());
            return Some(bytes);
        }
        None
    }

    /// Stores a chunk into L1 `S3-FIFO` and writes any L2-admitted chunks into the L2 `NVMe`
    /// sequential volume.
    pub fn put_chunk(&self, key: ChunkKey, data: Bytes) {
        if self.draining_readonly.load(Ordering::Acquire) {
            return;
        }
        self.put_chunk_inner(key, data);
    }

    /// Atomically verifies `req_epoch` and active `Purge` watermarks at `T4` under the
    /// watermark read lock before committing `data` for `meta` (`CE-01`..`CE-05`).
    #[must_use]
    pub fn put_chunk_for_epoch(
        &self,
        key: ChunkKey,
        data: Bytes,
        req_epoch: u64,
        meta: &ObjectMeta,
    ) -> bool {
        self.put_chunk_for_t1(key, data, req_epoch, None, meta)
    }

    /// Atomically verifies `req_epoch` AND `t1_seq` watermark continuity at `T4` (`CE-01`..`CE-09`).
    #[must_use]
    pub fn put_chunk_for_t1(
        &self,
        key: ChunkKey,
        data: Bytes,
        req_epoch: u64,
        t1_seq: Option<u64>,
        meta: &ObjectMeta,
    ) -> bool {
        if self.draining_readonly.load(Ordering::Acquire) {
            return false;
        }
        self.watermarks
            .verify_t1_and_commit_under_lock(meta, t1_seq, || {
                if req_epoch != self.active_cache_epoch()
                    || self.draining_readonly.load(Ordering::Acquire)
                {
                    return false;
                }
                self.put_chunk_inner(key, data);
                true
            })
            == Some(true)
    }

    fn put_chunk_inner(&self, key: ChunkKey, data: Bytes) {
        let admitted = self.l1.put(key, data);
        let l2_opt = self.l2.read().as_ref().map(Arc::clone);
        if let Some(l2) = l2_opt {
            for (ak, adata) in admitted {
                if let Err(err) = l2.put_chunk(ak, &adata) {
                    tracing::warn!(error = %err, "failed to write chunk to L2 NVMe");
                }
            }
        }
    }

    /// Applies an $O(1)$ invalidation purge watermark (`Delete` or `Expire`).
    pub fn apply_purge(&self, req: &PurgeRequest) {
        self.watermarks.apply_purge(req);
    }

    /// Enqueues URLs for deduplicated background cache warmup.
    #[must_use]
    pub fn enqueue_prefetch(&self, req: &PrefetchRequest) -> usize {
        self.prefetch.enqueue(req)
    }

    /// Starts the background prefetch worker using `fetcher` until `shutdown` fires.
    pub fn start_prefetch_worker(
        &self,
        fetcher: Arc<dyn PrefetchFetcher>,
        shutdown: watch::Receiver<bool>,
    ) -> Option<JoinHandle<()>> {
        self.prefetch
            .start_worker(fetcher, self.config.prefetch_concurrency, shutdown)
    }

    /// Flushes L2 `NVMe` sequential write buffers and atomically persists all per-shard
    /// checkpoints (`tmp -> sync_all -> rename`). Called during Graceful Drain.
    ///
    /// # Errors
    ///
    /// Returns [`CacheError`] if flushing or checkpoint persistence fails.
    pub fn flush_and_checkpoint(&self) -> Result<(), CacheError> {
        let l2_opt = self.l2.read().as_ref().map(Arc::clone);
        if let Some(l2) = l2_opt {
            l2.flush_and_checkpoint()?;
        }
        Ok(())
    }

    /// Returns current L1 `S3-FIFO` occupancy stats.
    #[must_use]
    pub fn l1_stats(&self) -> L1Stats {
        self.l1.stats()
    }

    /// Returns the L2 `NVMe` startup recovery report if L2 is enabled.
    #[must_use]
    pub fn l2_recovery_report(&self) -> Option<NvmeRecoveryReport> {
        self.l2.read().as_ref().map(|l2| l2.recovery_report())
    }

    /// Returns the L2 [`NvmeRegionStore`] reference if L2 is enabled.
    #[must_use]
    pub fn l2_store(&self) -> Option<Arc<NvmeRegionStore>> {
        self.l2.read().as_ref().map(Arc::clone)
    }
}
