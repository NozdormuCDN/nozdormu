//! L2 `NVMe` sequential region volume (`FileExt::write_at` / lock-free `FileExt::read_at`)
//! with `crc32fast` block headers and per-shard atomic checkpoints (`tmp -> sync_all -> rename`)
//! providing single-shard corruption isolation.

use std::collections::{HashMap, VecDeque};
use std::fs::{self, File, OpenOptions};
use std::io::Write as _;
use std::os::unix::fs::FileExt;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use bytes::Bytes;
use crc32fast::Hasher as Crc32;
use parking_lot::RwLock;
use serde::{Deserialize, Serialize};

use crate::error::CacheError;
use crate::key::{CacheKey, ChunkKey, PrimaryKey, VarianceKey};
use crate::meta::ObjectMeta;

const BLOCK_MAGIC: [u8; 4] = *b"NZC2";
const BLOCK_HEADER_LEN: usize = 28;
const BLOCK_KIND_CHUNK: u8 = 1;
const BLOCK_KIND_META: u8 = 2;

const CKPT_MAGIC: [u8; 4] = *b"NZCK";
const CKPT_VERSION_V1: u32 = 1;
const CKPT_VERSION: u32 = 2;
const CKPT_V1_HEADER_LEN: usize = 16;
const CKPT_V2_HEADER_LEN: usize = 32;

/// Default L2 region file size (`16 MiB`).
pub const DEFAULT_REGION_SIZE_BYTES: usize = 16 * 1024 * 1024;

/// Maximum L2 region file size (`64 MiB`).
pub const MAX_REGION_SIZE_BYTES: usize = 64 * 1024 * 1024;

/// Configuration for [`NvmeRegionStore`].
#[derive(Debug, Clone)]
pub struct NvmeConfig {
    /// Root cache directory containing `regions/` and `checkpoints/`.
    pub dir: PathBuf,
    /// Number of independent volume/checkpoint shards.
    pub shards: usize,
    /// Target size of each region file (`16..=64 MiB` in production; smaller allowed in tests).
    pub region_size_bytes: usize,
    /// Approximate total disk quota across all shards in bytes.
    pub max_total_bytes: u64,
    /// In-memory sequential write buffer threshold before issuing `FileExt::write_at`.
    pub write_buffer_bytes: usize,
}

impl NvmeConfig {
    /// Returns a production-oriented default configuration rooted at `dir`.
    #[must_use]
    pub fn with_dir(dir: PathBuf) -> Self {
        Self {
            dir,
            shards: 16,
            region_size_bytes: DEFAULT_REGION_SIZE_BYTES,
            max_total_bytes: 1024 * 1024 * 1024,
            write_buffer_bytes: 256 * 1024,
        }
    }
}

/// On-disk location of a cached chunk or object metadata block.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct DiskLocation {
    /// Region file identifier within the shard.
    pub region_id: u64,
    /// Byte offset inside the region file.
    pub offset: u64,
    /// Total encoded block length (header + key + payload).
    pub len: u32,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct ShardCheckpoint {
    shard_id: u32,
    active_region_id: u64,
    active_offset: u64,
    region_ids: Vec<u64>,
    chunk_entries: Vec<(ChunkKey, DiskLocation)>,
    meta_entries: Vec<(CacheKey, DiskLocation)>,
}

enum StagedKind {
    Chunk(ChunkKey),
    Meta(CacheKey),
}

struct StagedRecord {
    kind: StagedKind,
    rel_offset: usize,
    total_len: u32,
}

struct RegionShardState {
    shard_id: u32,
    regions_dir: PathBuf,
    region_size_bytes: usize,
    max_regions_per_shard: usize,
    write_buffer_bytes: usize,

    regions: HashMap<u64, Arc<File>>,
    region_order: VecDeque<u64>,
    active_region_id: u64,
    active_offset: u64,

    write_buf: Vec<u8>,
    staged_records: Vec<StagedRecord>,
    staging_chunks: HashMap<ChunkKey, Bytes>,
    staging_metas: HashMap<CacheKey, ObjectMeta>,

    chunk_index: HashMap<ChunkKey, DiskLocation>,
    meta_index: HashMap<CacheKey, DiskLocation>,
}

impl RegionShardState {
    fn region_path(regions_dir: &Path, shard_id: u32, region_id: u64) -> PathBuf {
        regions_dir.join(format!("shard_{shard_id:04}_reg_{region_id:06}.dat"))
    }

    fn open_region_file(&mut self, region_id: u64, create: bool) -> Result<Arc<File>, CacheError> {
        if let Some(f) = self.regions.get(&region_id) {
            return Ok(Arc::clone(f));
        }
        let path = Self::region_path(&self.regions_dir, self.shard_id, region_id);
        let file = OpenOptions::new()
            .read(true)
            .write(true)
            .create(create)
            .truncate(false)
            .open(&path)
            .map_err(|source| CacheError::IoPath { path, source })?;
        let arc = Arc::new(file);
        self.regions.insert(region_id, Arc::clone(&arc));
        Ok(arc)
    }

    fn ensure_active_region(&mut self) -> Result<Arc<File>, CacheError> {
        if self.active_region_id == 0 {
            self.active_region_id = 1;
            self.active_offset = 0;
            self.region_order.push_back(1);
        }
        self.open_region_file(self.active_region_id, true)
    }

    fn rotate_region(&mut self) -> Result<(), CacheError> {
        let next_id = self.active_region_id.saturating_add(1).max(1);
        self.active_region_id = next_id;
        self.active_offset = 0;
        self.region_order.push_back(next_id);
        let _ = self.open_region_file(next_id, true)?;

        while self.region_order.len() > self.max_regions_per_shard {
            let Some(evict_id) = self.region_order.pop_front() else {
                break;
            };
            if evict_id == self.active_region_id {
                self.region_order.push_back(evict_id);
                break;
            }
            self.regions.remove(&evict_id);
            self.chunk_index.retain(|_, loc| loc.region_id != evict_id);
            self.meta_index.retain(|_, loc| loc.region_id != evict_id);
            let old_path = Self::region_path(&self.regions_dir, self.shard_id, evict_id);
            let _ = fs::remove_file(old_path);
        }
        Ok(())
    }

    fn flush_write_buf(&mut self, sync_data: bool) -> Result<(), CacheError> {
        if self.write_buf.is_empty() {
            return Ok(());
        }
        let buf_len = u64::try_from(self.write_buf.len()).unwrap_or(u64::MAX);
        let region_limit = u64::try_from(self.region_size_bytes).unwrap_or(u64::MAX);

        if self.active_region_id == 0
            || (self.active_offset > 0 && self.active_offset.saturating_add(buf_len) > region_limit)
        {
            self.rotate_region()?;
        }

        let file = self.ensure_active_region()?;
        let base_offset = self.active_offset;
        write_all_at(&file, &self.write_buf, base_offset)?;
        if sync_data {
            file.sync_data()?;
        }

        let region_id = self.active_region_id;
        for rec in self.staged_records.drain(..) {
            let loc = DiskLocation {
                region_id,
                offset: base_offset.saturating_add(u64::try_from(rec.rel_offset).unwrap_or(0)),
                len: rec.total_len,
            };
            match rec.kind {
                StagedKind::Chunk(k) => {
                    self.chunk_index.insert(k, loc);
                    self.staging_chunks.remove(&k);
                }
                StagedKind::Meta(k) => {
                    self.meta_index.insert(k, loc);
                    self.staging_metas.remove(&k);
                }
            }
        }
        self.active_offset = base_offset.saturating_add(buf_len);
        self.write_buf.clear();
        Ok(())
    }

    fn append_record(
        &mut self,
        kind: u8,
        key_hash: u64,
        key_bytes: &[u8],
        payload: &[u8],
        staged_kind: StagedKind,
    ) -> Result<(), CacheError> {
        let body_len = key_bytes.len().saturating_add(payload.len());
        let total_len = BLOCK_HEADER_LEN.saturating_add(body_len);
        let total_len_u32 = u32::try_from(total_len)
            .map_err(|_| CacheError::Corrupt("record exceeds u32 length".to_owned()))?;

        // Flush existing buffer first if adding this record would overflow the active region or buffer.
        if !self.write_buf.is_empty()
            && (self.write_buf.len().saturating_add(total_len) > self.write_buffer_bytes
                || self
                    .active_offset
                    .saturating_add(u64::try_from(self.write_buf.len() + total_len).unwrap_or(0))
                    > u64::try_from(self.region_size_bytes).unwrap_or(u64::MAX))
        {
            self.flush_write_buf(false)?;
        }

        let mut hasher = Crc32::new();
        hasher.update(key_bytes);
        hasher.update(payload);
        let payload_crc = hasher.finalize();

        let body_len_u32 = u32::try_from(body_len)
            .map_err(|_| CacheError::Corrupt("payload exceeds u32 length".to_owned()))?;

        let mut hdr = [0u8; BLOCK_HEADER_LEN];
        hdr[0..4].copy_from_slice(&BLOCK_MAGIC);
        hdr[4] = kind;
        hdr[5] = 0;
        hdr[6..8].copy_from_slice(&0u16.to_le_bytes());
        hdr[8..16].copy_from_slice(&key_hash.to_le_bytes());
        hdr[16..20].copy_from_slice(&body_len_u32.to_le_bytes());
        hdr[20..24].copy_from_slice(&payload_crc.to_le_bytes());
        let hdr_crc = crc32fast::hash(&hdr[0..24]);
        hdr[24..28].copy_from_slice(&hdr_crc.to_le_bytes());

        let rel_offset = self.write_buf.len();
        self.write_buf.extend_from_slice(&hdr);
        self.write_buf.extend_from_slice(key_bytes);
        self.write_buf.extend_from_slice(payload);
        self.staged_records.push(StagedRecord {
            kind: staged_kind,
            rel_offset,
            total_len: total_len_u32,
        });

        if self.write_buf.len() >= self.write_buffer_bytes {
            self.flush_write_buf(false)?;
        }
        Ok(())
    }

    fn to_checkpoint(&self) -> ShardCheckpoint {
        ShardCheckpoint {
            shard_id: self.shard_id,
            active_region_id: self.active_region_id,
            active_offset: self.active_offset,
            region_ids: self.region_order.iter().copied().collect(),
            chunk_entries: self.chunk_index.iter().map(|(k, v)| (*k, *v)).collect(),
            meta_entries: self.meta_index.iter().map(|(k, v)| (*k, *v)).collect(),
        }
    }
}

/// Statistics for L2 `NVMe` volume recovery and occupancy.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct NvmeRecoveryReport {
    /// Number of shards successfully restored from valid checkpoints.
    pub healthy_shards: usize,
    /// Number of shards reset/degraded due to missing or corrupt checkpoints.
    pub degraded_shards: usize,
    /// Total chunk entries indexed after startup recovery.
    pub restored_chunks: usize,
    /// Total object metadata entries indexed after startup recovery.
    pub restored_metas: usize,
    /// Checkpoint `cache_epoch` observed across healthy restored shards (if any existed).
    pub restored_cache_epoch: Option<u64>,
    /// Maximum monotonic checkpoint sequence observed across shards.
    pub max_checkpoint_seq: u64,
    /// True if different shards reported different `cache_epoch` values on startup.
    pub mixed_cache_epochs: bool,
    /// True if at least one existing checkpoint file was restored cleanly.
    pub has_restored_checkpoints: bool,
}

/// Sharded sequential `NVMe` region volume store with atomic per-shard checkpoints.
pub struct NvmeRegionStore {
    config: NvmeConfig,
    checkpoints_dir: PathBuf,
    shards: Vec<RwLock<RegionShardState>>,
    recovery_report: NvmeRecoveryReport,
    cache_epoch: AtomicU64,
    checkpoint_seq: AtomicU64,
    sealed_generations: AtomicU64,
}

impl std::fmt::Debug for NvmeRegionStore {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("NvmeRegionStore")
            .field("dir", &self.config.dir)
            .field("shards", &self.shards.len())
            .field("recovery_report", &self.recovery_report)
            .finish_non_exhaustive()
    }
}

impl NvmeRegionStore {
    /// Opens or initializes an [`NvmeRegionStore`] at `config.dir`, recovering each shard's
    /// checkpoint independently so single-shard corruption never discards healthy shards.
    ///
    /// # Errors
    ///
    /// Returns [`CacheError`] if directories cannot be created or `config` is invalid.
    #[allow(clippy::too_many_lines)]
    pub fn open(config: NvmeConfig) -> Result<Self, CacheError> {
        if config.shards == 0 {
            return Err(CacheError::Config("shards must be >= 1".to_owned()));
        }
        if config.region_size_bytes < 4096 || config.region_size_bytes > MAX_REGION_SIZE_BYTES {
            return Err(CacheError::Config(format!(
                "region_size_bytes must be within 4096..={MAX_REGION_SIZE_BYTES}"
            )));
        }

        let regions_dir = config.dir.join("regions");
        let checkpoints_dir = config.dir.join("checkpoints");
        fs::create_dir_all(&regions_dir).map_err(|source| CacheError::IoPath {
            path: regions_dir.clone(),
            source,
        })?;
        fs::create_dir_all(&checkpoints_dir).map_err(|source| CacheError::IoPath {
            path: checkpoints_dir.clone(),
            source,
        })?;

        let per_shard_quota =
            config.max_total_bytes / u64::try_from(config.shards).unwrap_or(1).max(1);
        let region_u64 = u64::try_from(config.region_size_bytes).unwrap_or(1).max(1);
        let max_regions_per_shard =
            usize::try_from((per_shard_quota / region_u64).max(2)).unwrap_or(64);

        let mut shards = Vec::with_capacity(config.shards);
        let mut report = NvmeRecoveryReport::default();

        for idx in 0..config.shards {
            let shard_id = u32::try_from(idx).unwrap_or(0);
            let mut state = RegionShardState {
                shard_id,
                regions_dir: regions_dir.clone(),
                region_size_bytes: config.region_size_bytes,
                max_regions_per_shard,
                write_buffer_bytes: config.write_buffer_bytes.max(4096),
                regions: HashMap::new(),
                region_order: VecDeque::new(),
                active_region_id: 0,
                active_offset: 0,
                write_buf: Vec::new(),
                staged_records: Vec::new(),
                staging_chunks: HashMap::new(),
                staging_metas: HashMap::new(),
                chunk_index: HashMap::new(),
                meta_index: HashMap::new(),
            };

            let ckpt_path = checkpoints_dir.join(format!("shard_{shard_id:04}.ckpt"));
            match load_shard_checkpoint(&ckpt_path, shard_id) {
                Ok(Some((ckpt, ckpt_epoch, ckpt_seq))) => {
                    report.has_restored_checkpoints = true;
                    report.max_checkpoint_seq = report.max_checkpoint_seq.max(ckpt_seq);
                    if report
                        .restored_cache_epoch
                        .is_some_and(|prev| prev != ckpt_epoch)
                    {
                        report.mixed_cache_epochs = true;
                    } else {
                        report.restored_cache_epoch = Some(ckpt_epoch);
                    }
                    let mut valid_regions = VecDeque::new();
                    for rid in ckpt.region_ids {
                        let reg_path = RegionShardState::region_path(&regions_dir, shard_id, rid);
                        if reg_path.exists() && state.open_region_file(rid, false).is_ok() {
                            valid_regions.push_back(rid);
                        }
                    }
                    state.region_order = valid_regions;
                    state.active_region_id = ckpt.active_region_id;
                    state.active_offset = ckpt.active_offset;
                    for (k, loc) in ckpt.chunk_entries {
                        if state.regions.contains_key(&loc.region_id) {
                            state.chunk_index.insert(k, loc);
                        }
                    }
                    for (k, loc) in ckpt.meta_entries {
                        if state.regions.contains_key(&loc.region_id) {
                            state.meta_index.insert(k, loc);
                        }
                    }
                    report.healthy_shards += 1;
                    report.restored_chunks += state.chunk_index.len();
                    report.restored_metas += state.meta_index.len();
                }
                Ok(None) => {
                    report.healthy_shards += 1;
                }
                Err(err) => {
                    tracing::warn!(
                        shard_id,
                        path = %ckpt_path.display(),
                        error = %err,
                        "corrupt shard checkpoint detected; resetting only affected shard"
                    );
                    report.degraded_shards += 1;
                }
            }

            shards.push(RwLock::new(state));
        }

        let initial_epoch = report.restored_cache_epoch.unwrap_or(0);
        let initial_seq = report.max_checkpoint_seq;

        Ok(Self {
            config,
            checkpoints_dir,
            shards,
            recovery_report: report,
            cache_epoch: AtomicU64::new(initial_epoch),
            checkpoint_seq: AtomicU64::new(initial_seq),
            sealed_generations: AtomicU64::new(0),
        })
    }

    /// Returns the active `cache_epoch` recorded for this L2 store.
    #[must_use]
    pub fn cache_epoch(&self) -> u64 {
        self.cache_epoch.load(Ordering::Acquire)
    }

    /// Updates the active `cache_epoch` without discarding existing contents (only safe when L2
    /// has already been validated or initialized empty for `epoch`).
    pub fn set_cache_epoch(&self, epoch: u64) {
        self.cache_epoch.store(epoch, Ordering::Release);
    }

    /// Returns the current monotonic L2 checkpoint sequence counter.
    #[must_use]
    pub fn checkpoint_seq(&self) -> u64 {
        self.checkpoint_seq.load(Ordering::Acquire)
    }

    /// Returns how many times this `NvmeRegionStore` has quarantined/sealed stale L2 generations.
    #[must_use]
    pub fn sealed_generations(&self) -> u64 {
        self.sealed_generations.load(Ordering::Acquire)
    }

    /// Returns the startup recovery report (healthy vs degraded shards).
    #[must_use]
    pub const fn recovery_report(&self) -> NvmeRecoveryReport {
        self.recovery_report
    }

    fn shard_idx_chunk(&self, key: &ChunkKey) -> usize {
        usize::try_from(key.shard_hash() % u64::try_from(self.shards.len()).unwrap_or(1))
            .unwrap_or(0)
    }

    fn shard_idx_meta(&self, key: &CacheKey) -> usize {
        usize::try_from(key.shard_hash() % u64::try_from(self.shards.len()).unwrap_or(1))
            .unwrap_or(0)
    }

    /// Buffers a sequential write for `key -> data` into its shard's write buffer, flushing via
    /// `FileExt::write_at` when the buffer threshold is reached.
    ///
    /// # Errors
    ///
    /// Returns [`CacheError`] if encoding or disk I/O fails.
    pub fn put_chunk(&self, key: ChunkKey, data: &Bytes) -> Result<(), CacheError> {
        let idx = self.shard_idx_chunk(&key);
        let key_bytes = encode_chunk_key(&key);
        let mut shard = self.shards[idx].write();
        shard.staging_chunks.insert(key, data.clone());
        shard.append_record(
            BLOCK_KIND_CHUNK,
            key.shard_hash(),
            &key_bytes,
            data.as_ref(),
            StagedKind::Chunk(key),
        )
    }

    /// Buffers a sequential write for `ObjectMeta` into its shard's write buffer.
    ///
    /// # Errors
    ///
    /// Returns [`CacheError`] if serialization or disk I/O fails.
    pub fn put_meta(&self, meta: &ObjectMeta) -> Result<(), CacheError> {
        self.put_meta_with_order(meta, &meta.prior_purges)
    }

    pub(crate) fn put_meta_with_order(
        &self,
        meta: &ObjectMeta,
        prior: &[u64],
    ) -> Result<(), CacheError> {
        let idx = self.shard_idx_meta(&meta.cache_key);
        let key_bytes = encode_cache_key(&meta.cache_key);
        // Old readers decode just the postcard prefix. A process-local sequence
        // cannot be compared with their replay counter; use the number of
        // proven prior matches as a conservative lower bound instead.
        let mut disk = meta.clone();
        disk.created_seq = prior.len() as u64;
        let mut payload = postcard::to_allocvec(&disk)?;
        if !prior.is_empty() {
            payload.extend_from_slice(b"ORD1");
            payload.extend(postcard::to_allocvec(prior)?);
        }
        let mut shard = self.shards[idx].write();
        shard.staging_metas.insert(meta.cache_key, meta.clone());
        shard.append_record(
            BLOCK_KIND_META,
            meta.cache_key.shard_hash(),
            &key_bytes,
            &payload,
            StagedKind::Meta(meta.cache_key),
        )
    }

    /// Reads a cached chunk using lock-free `FileExt::read_at` after looking up `(region_id,
    /// offset, len)` in memory, verifying block header & payload `CRC32`.
    #[must_use]
    pub fn get_chunk(&self, key: &ChunkKey) -> Option<Bytes> {
        let idx = self.shard_idx_chunk(key);
        let (loc, file) = {
            let shard = self.shards[idx].read();
            if let Some(staged) = shard.staging_chunks.get(key) {
                return Some(staged.clone());
            }
            let loc = *shard.chunk_index.get(key)?;
            let file = Arc::clone(shard.regions.get(&loc.region_id)?);
            (loc, file)
        };
        // Lock released before disk read!

        let Ok(raw) = read_and_verify_block(&file, loc, BLOCK_KIND_CHUNK, key.shard_hash()) else {
            let mut shard = self.shards[idx].write();
            if shard.chunk_index.get(key) == Some(&loc) {
                shard.chunk_index.remove(key);
            }
            return None;
        };

        let expected_key = encode_chunk_key(key);
        if raw.len() < expected_key.len() || raw[..expected_key.len()] != expected_key {
            return None;
        }
        Some(Bytes::copy_from_slice(&raw[expected_key.len()..]))
    }

    /// Reads [`ObjectMeta`] using lock-free `FileExt::read_at`, verifying `CRC32`.
    #[must_use]
    pub fn get_meta(&self, key: &CacheKey) -> Option<ObjectMeta> {
        let idx = self.shard_idx_meta(key);
        let (loc, file) = {
            let shard = self.shards[idx].read();
            if let Some(staged) = shard.staging_metas.get(key) {
                return Some(staged.clone());
            }
            let loc = *shard.meta_index.get(key)?;
            let file = Arc::clone(shard.regions.get(&loc.region_id)?);
            (loc, file)
        };

        let Ok(raw) = read_and_verify_block(&file, loc, BLOCK_KIND_META, key.shard_hash()) else {
            let mut shard = self.shards[idx].write();
            if shard.meta_index.get(key) == Some(&loc) {
                shard.meta_index.remove(key);
            }
            return None;
        };

        let expected_key = encode_cache_key(key);
        if raw.len() < expected_key.len() || raw[..expected_key.len()] != expected_key {
            return None;
        }
        let (mut meta, tail) =
            postcard::take_from_bytes::<ObjectMeta>(&raw[expected_key.len()..]).ok()?;
        // Legacy records have no evidence of local ordering. Only matching
        // same-ms checks need to fall back to revalidation or a cold miss.
        meta.created_seq = 0;
        if !tail.is_empty() {
            meta.prior_purges = postcard::from_bytes(tail.strip_prefix(b"ORD1")?).ok()?;
        }
        Some(meta)
    }

    /// Flushes all buffered sequential writes to `NVMe` region files (`sync_data`) and atomically
    /// persists every shard's checkpoint (`tmp -> sync_all -> rename`).
    ///
    /// # Errors
    ///
    /// Returns [`CacheError`] if flushing or checkpoint persistence fails.
    pub fn flush_and_checkpoint(&self) -> Result<(), CacheError> {
        let epoch = self.cache_epoch.load(Ordering::Acquire);
        let seq = self.checkpoint_seq.fetch_add(1, Ordering::AcqRel) + 1;
        for (idx, shard_lock) in self.shards.iter().enumerate() {
            let ckpt = {
                let mut shard = shard_lock.write();
                shard.flush_write_buf(true)?;
                shard.to_checkpoint()
            };
            let ckpt_path = self.checkpoints_dir.join(format!("shard_{idx:04}.ckpt"));
            write_shard_checkpoint_atomic(&ckpt_path, &ckpt, epoch, seq)?;
        }
        Ok(())
    }

    /// Quarantines all existing region files and checkpoints into a sealed sibling directory and
    /// initializes a clean empty L2 store bound to `new_epoch`.
    ///
    /// # Errors
    ///
    /// Returns [`CacheError`] if filesystem quarantine or empty checkpoint creation fails.
    pub fn seal_and_reset(&self, new_epoch: u64) -> Result<PathBuf, CacheError> {
        let mut guards = Vec::with_capacity(self.shards.len());
        for shard_lock in &self.shards {
            guards.push(shard_lock.write());
        }

        let old_epoch = self.cache_epoch.swap(new_epoch, Ordering::AcqRel);
        let seal_seq = self.sealed_generations.fetch_add(1, Ordering::AcqRel) + 1;
        let seal_dir = self
            .config
            .dir
            .join("sealed")
            .join(format!("epoch_{old_epoch}_{seal_seq}"));
        let sealed_regions = seal_dir.join("regions");
        let sealed_checkpoints = seal_dir.join("checkpoints");
        fs::create_dir_all(&sealed_regions).map_err(|source| CacheError::IoPath {
            path: sealed_regions.clone(),
            source,
        })?;
        fs::create_dir_all(&sealed_checkpoints).map_err(|source| CacheError::IoPath {
            path: sealed_checkpoints.clone(),
            source,
        })?;

        let regions_dir = self.config.dir.join("regions");
        if regions_dir.exists() {
            for entry in fs::read_dir(&regions_dir).map_err(|source| CacheError::IoPath {
                path: regions_dir.clone(),
                source,
            })? {
                let entry = entry?;
                let dst = sealed_regions.join(entry.file_name());
                let _ = fs::rename(entry.path(), dst);
            }
        }
        if self.checkpoints_dir.exists() {
            for entry in
                fs::read_dir(&self.checkpoints_dir).map_err(|source| CacheError::IoPath {
                    path: self.checkpoints_dir.clone(),
                    source,
                })?
            {
                let entry = entry?;
                let dst = sealed_checkpoints.join(entry.file_name());
                let _ = fs::rename(entry.path(), dst);
            }
        }

        for guard in &mut guards {
            guard.regions.clear();
            guard.region_order.clear();
            guard.active_region_id = 0;
            guard.active_offset = 0;
            guard.write_buf.clear();
            guard.staged_records.clear();
            guard.staging_chunks.clear();
            guard.staging_metas.clear();
            guard.chunk_index.clear();
            guard.meta_index.clear();
        }

        let seq = self.checkpoint_seq.fetch_add(1, Ordering::AcqRel) + 1;
        for (idx, guard) in guards.iter().enumerate() {
            let ckpt_path = self.checkpoints_dir.join(format!("shard_{idx:04}.ckpt"));
            let ckpt = guard.to_checkpoint();
            write_shard_checkpoint_atomic(&ckpt_path, &ckpt, new_epoch, seq)?;
        }
        Ok(seal_dir)
    }

    /// Returns the path of shard `shard_idx`'s checkpoint file (useful for testing/diagnostics).
    #[must_use]
    pub fn checkpoint_path(&self, shard_idx: usize) -> PathBuf {
        self.checkpoints_dir
            .join(format!("shard_{shard_idx:04}.ckpt"))
    }

    /// Returns the number of configured shards.
    #[must_use]
    pub fn shard_count(&self) -> usize {
        self.shards.len()
    }
}

fn encode_cache_key(key: &CacheKey) -> [u8; 32] {
    let mut out = [0u8; 32];
    out[0..16].copy_from_slice(&key.primary.0);
    out[16..32].copy_from_slice(&key.variance.0);
    out
}

fn encode_chunk_key(key: &ChunkKey) -> [u8; 36] {
    let mut out = [0u8; 36];
    out[0..16].copy_from_slice(&key.cache_key.primary.0);
    out[16..32].copy_from_slice(&key.cache_key.variance.0);
    out[32..36].copy_from_slice(&key.chunk_idx.to_le_bytes());
    out
}

fn read_and_verify_block(
    file: &File,
    loc: DiskLocation,
    expected_kind: u8,
    expected_key_hash: u64,
) -> Result<Vec<u8>, CacheError> {
    let total = usize::try_from(loc.len)
        .map_err(|_| CacheError::Corrupt("block len overflow".to_owned()))?;
    if total < BLOCK_HEADER_LEN {
        return Err(CacheError::Corrupt("block smaller than header".to_owned()));
    }
    let mut buf = vec![0u8; total];
    read_exact_at(file, &mut buf, loc.offset)?;

    if buf[0..4] != BLOCK_MAGIC {
        return Err(CacheError::Corrupt("bad block magic".to_owned()));
    }
    if buf[4] != expected_kind {
        return Err(CacheError::Corrupt("unexpected block kind".to_owned()));
    }
    let stored_hdr_crc = u32::from_le_bytes([buf[24], buf[25], buf[26], buf[27]]);
    let actual_hdr_crc = crc32fast::hash(&buf[0..24]);
    if stored_hdr_crc != actual_hdr_crc {
        return Err(CacheError::Corrupt(
            "block header CRC32 mismatch".to_owned(),
        ));
    }
    let stored_hash = u64::from_le_bytes([
        buf[8], buf[9], buf[10], buf[11], buf[12], buf[13], buf[14], buf[15],
    ]);
    if stored_hash != expected_key_hash {
        return Err(CacheError::Corrupt("block key hash mismatch".to_owned()));
    }
    let body_len = u32::from_le_bytes([buf[16], buf[17], buf[18], buf[19]]) as usize;
    if BLOCK_HEADER_LEN + body_len != total {
        return Err(CacheError::Corrupt("block length mismatch".to_owned()));
    }
    let stored_payload_crc = u32::from_le_bytes([buf[20], buf[21], buf[22], buf[23]]);
    let body = &buf[BLOCK_HEADER_LEN..];
    if crc32fast::hash(body) != stored_payload_crc {
        return Err(CacheError::Corrupt(
            "block payload CRC32 mismatch".to_owned(),
        ));
    }
    Ok(body.to_vec())
}

fn write_shard_checkpoint_atomic(
    path: &Path,
    ckpt: &ShardCheckpoint,
    cache_epoch: u64,
    checkpoint_seq: u64,
) -> Result<(), CacheError> {
    let payload = postcard::to_allocvec(ckpt)?;
    let payload_len = u32::try_from(payload.len())
        .map_err(|_| CacheError::Corrupt("checkpoint exceeds u32 length".to_owned()))?;
    let crc = crc32fast::hash(&payload);

    let mut hdr = [0u8; CKPT_V2_HEADER_LEN];
    hdr[0..4].copy_from_slice(&CKPT_MAGIC);
    hdr[4..8].copy_from_slice(&CKPT_VERSION.to_le_bytes());
    hdr[8..12].copy_from_slice(&payload_len.to_le_bytes());
    hdr[12..16].copy_from_slice(&crc.to_le_bytes());
    hdr[16..24].copy_from_slice(&cache_epoch.to_le_bytes());
    hdr[24..32].copy_from_slice(&checkpoint_seq.to_le_bytes());

    let tmp_path = path.with_extension("ckpt.tmp");
    {
        let mut f = OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .open(&tmp_path)
            .map_err(|source| CacheError::IoPath {
                path: tmp_path.clone(),
                source,
            })?;
        f.write_all(&hdr)?;
        f.write_all(&payload)?;
        f.sync_all()?;
    }
    fs::rename(&tmp_path, path).map_err(|source| CacheError::IoPath {
        path: path.to_path_buf(),
        source,
    })?;
    if let Some(parent) = path.parent()
        && let Ok(dir) = File::open(parent)
    {
        let _ = dir.sync_all();
    }
    Ok(())
}

fn load_shard_checkpoint(
    path: &Path,
    expected_shard_id: u32,
) -> Result<Option<(ShardCheckpoint, u64, u64)>, CacheError> {
    if !path.exists() {
        return Ok(None);
    }
    let bytes = fs::read(path).map_err(|source| CacheError::IoPath {
        path: path.to_path_buf(),
        source,
    })?;
    if bytes.len() < CKPT_V1_HEADER_LEN {
        return Err(CacheError::Corrupt("checkpoint truncated".to_owned()));
    }
    if bytes[0..4] != CKPT_MAGIC {
        return Err(CacheError::Corrupt("bad checkpoint magic".to_owned()));
    }
    let version = u32::from_le_bytes([bytes[4], bytes[5], bytes[6], bytes[7]]);
    let (hdr_len, cache_epoch, checkpoint_seq) = match version {
        CKPT_VERSION_V1 => (CKPT_V1_HEADER_LEN, 0u64, 0u64),
        CKPT_VERSION => {
            if bytes.len() < CKPT_V2_HEADER_LEN {
                return Err(CacheError::Corrupt("v2 checkpoint truncated".to_owned()));
            }
            let epoch = u64::from_le_bytes([
                bytes[16], bytes[17], bytes[18], bytes[19], bytes[20], bytes[21], bytes[22],
                bytes[23],
            ]);
            let seq = u64::from_le_bytes([
                bytes[24], bytes[25], bytes[26], bytes[27], bytes[28], bytes[29], bytes[30],
                bytes[31],
            ]);
            (CKPT_V2_HEADER_LEN, epoch, seq)
        }
        _ => {
            return Err(CacheError::Corrupt(format!(
                "unsupported checkpoint version {version}"
            )));
        }
    };
    let payload_len = u32::from_le_bytes([bytes[8], bytes[9], bytes[10], bytes[11]]) as usize;
    let stored_crc = u32::from_le_bytes([bytes[12], bytes[13], bytes[14], bytes[15]]);
    if bytes.len() != hdr_len + payload_len {
        return Err(CacheError::Corrupt(
            "checkpoint payload length mismatch".to_owned(),
        ));
    }
    let payload = &bytes[hdr_len..];
    if crc32fast::hash(payload) != stored_crc {
        return Err(CacheError::Corrupt("checkpoint CRC32 mismatch".to_owned()));
    }
    let ckpt: ShardCheckpoint = postcard::from_bytes(payload)?;
    if ckpt.shard_id != expected_shard_id {
        return Err(CacheError::Corrupt(
            "checkpoint shard_id mismatch".to_owned(),
        ));
    }
    Ok(Some((ckpt, cache_epoch, checkpoint_seq)))
}

fn write_all_at(file: &File, mut buf: &[u8], mut offset: u64) -> Result<(), CacheError> {
    while !buf.is_empty() {
        match file.write_at(buf, offset) {
            Ok(0) => {
                return Err(CacheError::Io(std::io::Error::new(
                    std::io::ErrorKind::WriteZero,
                    "write_at returned 0 bytes",
                )));
            }
            Ok(n) => {
                buf = &buf[n..];
                offset = offset.saturating_add(u64::try_from(n).unwrap_or(0));
            }
            Err(err) if err.kind() == std::io::ErrorKind::Interrupted => {}
            Err(err) => return Err(CacheError::Io(err)),
        }
    }
    Ok(())
}

fn read_exact_at(file: &File, mut buf: &mut [u8], mut offset: u64) -> Result<(), CacheError> {
    while !buf.is_empty() {
        match file.read_at(buf, offset) {
            Ok(0) => {
                return Err(CacheError::Corrupt(
                    "unexpected EOF during read_at".to_owned(),
                ));
            }
            Ok(n) => {
                let (_, rest) = buf.split_at_mut(n);
                buf = rest;
                offset = offset.saturating_add(u64::try_from(n).unwrap_or(0));
            }
            Err(err) if err.kind() == std::io::ErrorKind::Interrupted => {}
            Err(err) => return Err(CacheError::Io(err)),
        }
    }
    Ok(())
}

// Keep unused imports warning-free for key types used in signatures.
const _: fn() = || {
    let _ = PrimaryKey([0; 16]);
    let _ = VarianceKey::NONE;
};

#[cfg(test)]
mod tests {
    use tempfile::TempDir;

    use super::*;

    fn make_key(i: u64) -> ChunkKey {
        let pk = PrimaryKey::compute("site", "GET", "https", "example.com", &format!("/r/{i}"));
        ChunkKey::new(CacheKey::new(pk, VarianceKey::NONE), 0)
    }

    #[test]
    fn region_write_read_checkpoint_and_single_shard_corruption_isolation() {
        let dir = TempDir::new().unwrap();
        let cfg = NvmeConfig {
            dir: dir.path().to_path_buf(),
            shards: 4,
            region_size_bytes: 64 * 1024,
            max_total_bytes: 1024 * 1024,
            write_buffer_bytes: 4096,
        };

        let mut keys = Vec::new();
        {
            let store = NvmeRegionStore::open(cfg.clone()).unwrap();
            for i in 0u64..40 {
                let k = make_key(i);
                let payload = Bytes::from(vec![u8::try_from(i % 251).unwrap(); 2048]);
                store.put_chunk(k, &payload).unwrap();
                keys.push((k, payload));
            }
            // Also read while some are staged & some flushed
            for (k, expected) in &keys {
                assert_eq!(store.get_chunk(k).as_ref(), Some(expected));
            }
            store.flush_and_checkpoint().unwrap();
        }

        // Corrupt ONLY shard 0's checkpoint!
        let corrupt_shard = 0usize;
        let ckpt0 = dir.path().join("checkpoints/shard_0000.ckpt");
        let mut bytes = fs::read(&ckpt0).unwrap();
        let last = bytes.len() - 1;
        bytes[last] ^= 0xFF;
        fs::write(&ckpt0, &bytes).unwrap();

        // Reopen store: shard 0 degrades cleanly while shards 1, 2, 3 remain intact!
        let reopened = NvmeRegionStore::open(cfg).unwrap();
        let report = reopened.recovery_report();
        assert_eq!(report.degraded_shards, 1);
        assert_eq!(report.healthy_shards, 3);

        let mut healthy_hits = 0usize;
        let mut degraded_misses = 0usize;
        for (k, expected) in &keys {
            let shard = usize::try_from(k.shard_hash() % 4).unwrap();
            if shard == corrupt_shard {
                assert!(reopened.get_chunk(k).is_none());
                degraded_misses += 1;
            } else {
                assert_eq!(reopened.get_chunk(k).as_ref(), Some(expected));
                healthy_hits += 1;
            }
        }
        assert!(healthy_hits > 0);
        assert!(degraded_misses > 0);
    }
}
