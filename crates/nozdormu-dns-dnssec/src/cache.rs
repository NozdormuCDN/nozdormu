//! 64-shard bounded micro-cache for hot `RRSIG` signatures.

use std::collections::VecDeque;
use std::hash::{Hash, Hasher};
use std::sync::atomic::{AtomicU64, Ordering};

use nozdormu_dns_wire::RrsigData;
use parking_lot::Mutex;
use rustc_hash::{FxHashMap, FxHasher};

/// Number of independent lock shards in [`ShardedRrsigCache`].
pub const RRSIG_CACHE_SHARDS: usize = 64;

/// Default signature validity slot duration in seconds (`300` seconds = `5` minutes).
pub const DEFAULT_SIG_SLOT_SECS: u32 = 300;

/// Default signature inception backdate relative to slot start in seconds (`300` seconds).
pub const DEFAULT_INCEPTION_BACKDATE_SECS: u32 = 300;

/// Default signature expiration horizon relative to slot start in seconds (`3600` seconds).
pub const DEFAULT_EXPIRATION_HORIZON_SECS: u32 = 3600;

/// Default maximum cached `RRSIG` entries per shard (`64 * 256 = 16,384` total entries).
pub const DEFAULT_MAX_ENTRIES_PER_SHARD: usize = 256;

/// Composite lookup key for [`ShardedRrsigCache`].
///
/// Explicitly includes `key_tag` so `ZSK` rotations inside the same time slot never serve an
/// `RRSIG` produced by a retired or mismatched key.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct RrsigCacheKey {
    /// Hash of the canonical zone origin name.
    pub zone_hash: u64,
    /// Hash of the canonical signed owner name (`*.zone` for wildcard expansions).
    pub qname_hash: u64,
    /// Wire `RRTYPE` code of the covered `RRset`.
    pub rtype: u16,
    /// Signing `ZSK`/`KSK` key tag (`RFC 4034` Appendix B).
    pub key_tag: u16,
    /// Quantized time slot (`now_unix / slot_secs`).
    pub time_slot: u32,
    /// Hash of canonical `RRset` metadata (`labels`, `rclass`, `original_ttl`) and sorted `RDATA`.
    pub rrset_canonical_hash: u64,
}

/// Snapshot of [`ShardedRrsigCache`] hit/miss counters.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct RrsigCacheStats {
    /// Total number of cache hits.
    pub hits: u64,
    /// Total number of cache misses.
    pub misses: u64,
}

#[derive(Debug)]
struct ShardBucket {
    map: FxHashMap<RrsigCacheKey, RrsigData>,
    order: VecDeque<RrsigCacheKey>,
    max_entries: usize,
}

impl ShardBucket {
    fn new(max_entries: usize) -> Self {
        Self {
            map: FxHashMap::default(),
            order: VecDeque::new(),
            max_entries: max_entries.max(1),
        }
    }

    fn get(&self, key: &RrsigCacheKey) -> Option<RrsigData> {
        self.map.get(key).cloned()
    }

    fn insert(&mut self, key: RrsigCacheKey, value: RrsigData) {
        if let Some(existing) = self.map.get_mut(&key) {
            *existing = value;
            return;
        }
        while self.map.len() >= self.max_entries {
            let Some(evicted) = self.order.pop_front() else {
                self.map.clear();
                break;
            };
            self.map.remove(&evicted);
        }
        self.order.push_back(key);
        self.map.insert(key, value);
    }

    fn clear(&mut self) {
        self.map.clear();
        self.order.clear();
    }
}

/// 64-shard bounded `RRSIG` micro-cache protected by per-shard `parking_lot::Mutex`es.
#[derive(Debug)]
pub struct ShardedRrsigCache {
    shards: [Mutex<ShardBucket>; RRSIG_CACHE_SHARDS],
    slot_secs: u32,
    inception_backdate_secs: u32,
    expiration_horizon_secs: u32,
    hits: AtomicU64,
    misses: AtomicU64,
}

impl Default for ShardedRrsigCache {
    fn default() -> Self {
        Self::new()
    }
}

impl ShardedRrsigCache {
    /// Creates a new 64-shard cache with default capacity (`16,384` entries) and `300s` slots.
    #[must_use]
    pub fn new() -> Self {
        Self::with_config(
            DEFAULT_MAX_ENTRIES_PER_SHARD,
            DEFAULT_SIG_SLOT_SECS,
            DEFAULT_INCEPTION_BACKDATE_SECS,
            DEFAULT_EXPIRATION_HORIZON_SECS,
        )
    }

    /// Creates a new 64-shard cache bounded to `max_total_entries` across all 64 shards.
    #[must_use]
    pub fn with_capacity(max_total_entries: usize) -> Self {
        let per_shard = max_total_entries.div_ceil(RRSIG_CACHE_SHARDS).max(1);
        Self::with_config(
            per_shard,
            DEFAULT_SIG_SLOT_SECS,
            DEFAULT_INCEPTION_BACKDATE_SECS,
            DEFAULT_EXPIRATION_HORIZON_SECS,
        )
    }

    /// Creates a new 64-shard cache with explicit per-shard bound and signature timing parameters.
    #[must_use]
    pub fn with_config(
        max_entries_per_shard: usize,
        slot_secs: u32,
        inception_backdate_secs: u32,
        expiration_horizon_secs: u32,
    ) -> Self {
        let effective_slot_secs = slot_secs.max(1);
        let shards = std::array::from_fn(|_| Mutex::new(ShardBucket::new(max_entries_per_shard)));
        Self {
            shards,
            slot_secs: effective_slot_secs,
            inception_backdate_secs,
            expiration_horizon_secs,
            hits: AtomicU64::new(0),
            misses: AtomicU64::new(0),
        }
    }

    /// Returns the slot duration in seconds (`now_unix / slot_secs`).
    #[must_use]
    pub const fn slot_secs(&self) -> u32 {
        self.slot_secs
    }

    /// Computes `(time_slot, inception, expiration)` for `now_unix`.
    #[must_use]
    pub const fn slot_window(&self, now_unix: u32) -> (u32, u32, u32) {
        compute_slot_window(
            now_unix,
            self.slot_secs,
            self.inception_backdate_secs,
            self.expiration_horizon_secs,
        )
    }

    /// Looks up a cached [`RrsigData`] entry, updating atomic hit/miss counters.
    #[must_use]
    pub fn get(&self, key: &RrsigCacheKey) -> Option<RrsigData> {
        let shard = &self.shards[shard_index(key)];
        let hit = {
            let guard = shard.lock();
            guard.get(key)
        };
        if hit.is_some() {
            self.hits.fetch_add(1, Ordering::Relaxed);
        } else {
            self.misses.fetch_add(1, Ordering::Relaxed);
        }
        hit
    }

    /// Inserts or updates a cached [`RrsigData`] entry in its target shard.
    pub fn insert(&self, key: RrsigCacheKey, value: RrsigData) {
        let shard = &self.shards[shard_index(&key)];
        let mut guard = shard.lock();
        guard.insert(key, value);
    }

    /// Returns current hit/miss statistics.
    #[must_use]
    pub fn stats(&self) -> RrsigCacheStats {
        RrsigCacheStats {
            hits: self.hits.load(Ordering::Relaxed),
            misses: self.misses.load(Ordering::Relaxed),
        }
    }

    /// Returns total cache hits recorded so far.
    #[must_use]
    pub fn hits(&self) -> u64 {
        self.hits.load(Ordering::Relaxed)
    }

    /// Returns total cache misses recorded so far.
    #[must_use]
    pub fn misses(&self) -> u64 {
        self.misses.load(Ordering::Relaxed)
    }

    /// Returns the total number of entries currently stored across all 64 shards.
    #[must_use]
    pub fn len(&self) -> usize {
        self.shards.iter().map(|s| s.lock().map.len()).sum()
    }

    /// Returns `true` if all 64 shards are empty.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// Removes all cached entries across all 64 shards (preserving hit/miss counters).
    pub fn clear(&self) {
        for shard in &self.shards {
            shard.lock().clear();
        }
    }
}

/// Computes `(time_slot, inception, expiration)` from `now_unix` and timing parameters.
#[must_use]
pub const fn compute_slot_window(
    now_unix: u32,
    slot_secs: u32,
    inception_backdate_secs: u32,
    expiration_horizon_secs: u32,
) -> (u32, u32, u32) {
    let slot_len = if slot_secs == 0 { 1 } else { slot_secs };
    let time_slot = now_unix / slot_len;
    let slot_start = time_slot.saturating_mul(slot_len);
    let inception = slot_start.saturating_sub(inception_backdate_secs);
    let expiration = slot_start.saturating_add(expiration_horizon_secs);
    (time_slot, inception, expiration)
}

#[allow(clippy::cast_possible_truncation)]
fn shard_index(key: &RrsigCacheKey) -> usize {
    let mut hasher = FxHasher::default();
    key.hash(&mut hasher);
    (hasher.finish() as usize) & (RRSIG_CACHE_SHARDS - 1)
}
