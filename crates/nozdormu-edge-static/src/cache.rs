//! Bounded 16-shard on-demand static file cache with immediate metadata revalidation.

use std::collections::VecDeque;
use std::fs::{self, Metadata};
use std::hash::{Hash as _, Hasher as _};
use std::path::Path;
use std::sync::atomic::{AtomicUsize, Ordering};

use bytes::Bytes;
use parking_lot::Mutex;
use rustc_hash::{FxHashMap, FxHasher};

const SHARD_COUNT: usize = 16;

/// Negotiated representation encoding stored in the cache key.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub(crate) enum StaticEncoding {
    Identity,
    Gzip,
    Brotli,
}

impl StaticEncoding {
    pub(crate) const fn content_encoding_header(self) -> Option<&'static str> {
        match self {
            Self::Identity => None,
            Self::Gzip => Some("gzip"),
            Self::Brotli => Some("br"),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub(crate) struct CacheKey {
    pub(crate) rel_key: String,
    pub(crate) encoding: StaticEncoding,
}

/// Filesystem identity fingerprint checked on every cache hit so disk replacements (including
/// same-length overwrites and atomic `mv` swaps) take effect on the very next request.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct FileFingerprint {
    len: u64,
    #[cfg(unix)]
    ino: u64,
    #[cfg(unix)]
    mtime_sec: i64,
    #[cfg(unix)]
    mtime_nsec: i64,
    #[cfg(not(unix))]
    modified: Option<std::time::SystemTime>,
}

impl FileFingerprint {
    fn from_meta(meta: &Metadata) -> Self {
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt as _;
            Self {
                len: meta.len(),
                ino: meta.ino(),
                mtime_sec: meta.mtime(),
                mtime_nsec: meta.mtime_nsec(),
            }
        }
        #[cfg(not(unix))]
        {
            Self {
                len: meta.len(),
                modified: meta.modified().ok(),
            }
        }
    }
}

struct CacheEntry {
    bytes: Bytes,
    fingerprint: FileFingerprint,
    size: usize,
}

struct Shard {
    entries: FxHashMap<CacheKey, CacheEntry>,
    order: VecDeque<CacheKey>,
    bytes_used: usize,
}

impl Shard {
    fn new() -> Self {
        Self {
            entries: FxHashMap::default(),
            order: VecDeque::new(),
            bytes_used: 0,
        }
    }
}

/// Bounded, sharded, on-demand static file cache that revalidates disk metadata on every hit.
///
/// The cache starts completely empty (zero startup preloading) and strictly enforces
/// `max_cache_bytes` across all shards.
pub(crate) struct RevalidatingCache {
    shards: Vec<Mutex<Shard>>,
    max_cache_bytes: usize,
    max_entry_bytes: usize,
    total_bytes: AtomicUsize,
}

impl std::fmt::Debug for RevalidatingCache {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RevalidatingCache")
            .field("max_cache_bytes", &self.max_cache_bytes)
            .field("max_entry_bytes", &self.max_entry_bytes)
            .field("total_bytes", &self.total_bytes.load(Ordering::Relaxed))
            .finish_non_exhaustive()
    }
}

impl RevalidatingCache {
    pub(crate) fn new(max_cache_bytes: usize, max_entry_bytes: usize) -> Self {
        let mut shards = Vec::with_capacity(SHARD_COUNT);
        for _ in 0..SHARD_COUNT {
            shards.push(Mutex::new(Shard::new()));
        }
        Self {
            shards,
            max_cache_bytes,
            max_entry_bytes: max_entry_bytes.min(max_cache_bytes),
            total_bytes: AtomicUsize::new(0),
        }
    }

    #[cfg(test)]
    pub(crate) fn cached_bytes(&self) -> usize {
        self.total_bytes.load(Ordering::Relaxed)
    }

    /// Reads `disk_path`, reusing a cached `Bytes` buffer if and only if its current filesystem
    /// fingerprint (`len`, `ino`, `mtime_sec`, `mtime_nsec`) matches identically.
    pub(crate) fn get_or_load(&self, key: &CacheKey, disk_path: &Path) -> std::io::Result<Bytes> {
        let meta = fs::metadata(disk_path)?;
        let fp = FileFingerprint::from_meta(&meta);
        let file_len = usize::try_from(meta.len()).unwrap_or(usize::MAX);

        if self.max_cache_bytes == 0 || file_len > self.max_entry_bytes {
            let data = fs::read(disk_path)?;
            return Ok(Bytes::from(data));
        }

        let shard_idx = shard_index(key);
        let shard_budget = (self.max_cache_bytes / SHARD_COUNT).max(file_len);

        {
            let shard = self.shards[shard_idx].lock();
            if let Some(entry) = shard.entries.get(key)
                && entry.fingerprint == fp
            {
                return Ok(entry.bytes.clone());
            }
        }

        let raw = fs::read(disk_path)?;
        let size = raw.len();
        let bytes = Bytes::from(raw);
        if size > self.max_entry_bytes {
            return Ok(bytes);
        }

        let mut shard = self.shards[shard_idx].lock();
        if let Some(prev) = shard.entries.remove(key) {
            shard.bytes_used = shard.bytes_used.saturating_sub(prev.size);
            self.total_bytes.fetch_sub(prev.size, Ordering::Relaxed);
        }

        // Enforce per-shard cap first so one shard cannot starve others.
        while shard.bytes_used.saturating_add(size) > shard_budget {
            let Some(evict_key) = shard.order.pop_front() else {
                break;
            };
            if let Some(evicted) = shard.entries.remove(&evict_key) {
                shard.bytes_used = shard.bytes_used.saturating_sub(evicted.size);
                self.total_bytes.fetch_sub(evicted.size, Ordering::Relaxed);
            }
        }

        // Also enforce strict global cap across all shards.
        if self
            .total_bytes
            .load(Ordering::Relaxed)
            .saturating_add(size)
            > self.max_cache_bytes
        {
            while shard.bytes_used > 0
                && self
                    .total_bytes
                    .load(Ordering::Relaxed)
                    .saturating_add(size)
                    > self.max_cache_bytes
            {
                let Some(evict_key) = shard.order.pop_front() else {
                    break;
                };
                if let Some(evicted) = shard.entries.remove(&evict_key) {
                    shard.bytes_used = shard.bytes_used.saturating_sub(evicted.size);
                    self.total_bytes.fetch_sub(evicted.size, Ordering::Relaxed);
                }
            }
        }

        if self
            .total_bytes
            .load(Ordering::Relaxed)
            .saturating_add(size)
            <= self.max_cache_bytes
        {
            shard.entries.insert(
                key.clone(),
                CacheEntry {
                    bytes: bytes.clone(),
                    fingerprint: fp,
                    size,
                },
            );
            shard.order.push_back(key.clone());
            shard.bytes_used = shard.bytes_used.saturating_add(size);
            self.total_bytes.fetch_add(size, Ordering::Relaxed);
        }
        drop(shard);

        // Opportunistic trim if concurrent shard insertions transiently exceeded the global cap.
        if self.total_bytes.load(Ordering::Relaxed) > self.max_cache_bytes {
            self.evict_excess();
        }

        Ok(bytes)
    }

    fn evict_excess(&self) {
        for shard_lock in &self.shards {
            if self.total_bytes.load(Ordering::Relaxed) <= self.max_cache_bytes {
                return;
            }
            let mut shard = shard_lock.lock();
            while self.total_bytes.load(Ordering::Relaxed) > self.max_cache_bytes {
                let Some(evict_key) = shard.order.pop_front() else {
                    break;
                };
                if let Some(evicted) = shard.entries.remove(&evict_key) {
                    shard.bytes_used = shard.bytes_used.saturating_sub(evicted.size);
                    self.total_bytes.fetch_sub(evicted.size, Ordering::Relaxed);
                }
            }
        }
    }
}

fn shard_index(key: &CacheKey) -> usize {
    let mut hasher = FxHasher::default();
    key.hash(&mut hasher);
    usize::try_from(hasher.finish()).unwrap_or(0) & (SHARD_COUNT - 1)
}
