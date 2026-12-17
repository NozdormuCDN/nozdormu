//! Unified multi-tier [`CacheEngine`] combining two-phase `Vary` keys, `UncacheablePredictor`,
//! per-chunk `CacheLock` + `watch` streaming, L1 `S3-FIFO`, L2 `NVMe` sequential regions,
//! $O(1)$ invalidation watermarks, and background `PrefetchQueue`.

use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use bytes::Bytes;
use http::HeaderMap;
use nozdormu_proto::{CachePolicyConfig, PrefetchRequest, PurgeRequest};
use tokio::sync::{Semaphore, watch};
use tokio::task::JoinHandle;

use crate::error::CacheError;
use crate::key::{CacheKey, ChunkKey, PrimaryKey, VarianceKey, VaryIndex, VarySpec};
use crate::l1_s3fifo::{L1Stats, L2AdmissionPolicy, ShardedS3Fifo};
use crate::l2_nvme::{DEFAULT_REGION_SIZE_BYTES, NvmeConfig, NvmeRecoveryReport, NvmeRegionStore};
use crate::lock::ChunkLockTable;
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
        }
    }
}

/// Multi-tier edge cache engine.
pub struct CacheEngine {
    config: CacheConfig,
    l1: ShardedS3Fifo,
    l2: Option<NvmeRegionStore>,
    locks: ChunkLockTable,
    predictor: UncacheablePredictor,
    vary_index: VaryIndex,
    watermarks: InvalidationWatermarks,
    prefetch: PrefetchQueue,
    swr_sem: Arc<Semaphore>,
}

impl std::fmt::Debug for CacheEngine {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CacheEngine")
            .field("enabled", &self.config.enabled)
            .field("shards", &self.config.shards)
            .field("chunk_size", &self.config.chunk_size)
            .field("l2_enabled", &self.l2.is_some())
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
            Some(NvmeRegionStore::open(NvmeConfig {
                dir: dir.clone(),
                shards,
                region_size_bytes: config.l2_region_size_bytes,
                max_total_bytes: config.l2_max_total_bytes,
                write_buffer_bytes: config.l2_write_buffer_bytes,
            })?)
        } else {
            None
        };

        Ok(Self {
            l1,
            l2,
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
            config,
        })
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

    /// Looks up [`ObjectMeta`] in L1, falling back to L2 `NVMe` (and promoting back into L1).
    #[must_use]
    pub fn lookup_meta(&self, key: &CacheKey) -> Option<ObjectMeta> {
        if let Some(meta) = self.l1.get_meta(key) {
            return Some(meta);
        }
        if let Some(l2) = &self.l2
            && let Some(meta) = l2.get_meta(key)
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
    pub fn put_meta(&self, meta: ObjectMeta) {
        if meta.vary_headers.is_empty() {
            self.vary_index
                .put(meta.cache_key.primary, VarySpec::Headers(Vec::new()));
        } else {
            self.vary_index.put(
                meta.cache_key.primary,
                VarySpec::Headers(meta.vary_headers.clone()),
            );
        }
        if let Some(l2) = &self.l2
            && let Err(err) = l2.put_meta_with_order(&meta, &self.watermarks.prior_purges(&meta))
        {
            tracing::warn!(error = %err, "failed to persist ObjectMeta to L2 NVMe");
        }
        self.l1.put_meta(meta);
    }

    /// Reads a cached chunk from L1, falling back to lock-free L2 `NVMe` `read_at` and promoting
    /// back into L1 on hit.
    #[must_use]
    pub fn get_chunk(&self, key: &ChunkKey) -> Option<Bytes> {
        if let Some(bytes) = self.l1.get(key) {
            return Some(bytes);
        }
        if let Some(l2) = &self.l2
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
        let admitted = self.l1.put(key, data);
        if let Some(l2) = &self.l2 {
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
        if let Some(l2) = &self.l2 {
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
        self.l2.as_ref().map(NvmeRegionStore::recovery_report)
    }

    /// Returns the L2 [`NvmeRegionStore`] reference if L2 is enabled.
    #[must_use]
    pub const fn l2_store(&self) -> Option<&NvmeRegionStore> {
        self.l2.as_ref()
    }
}
