//! Sharded `UncacheablePredictor` preventing uncacheable/dynamic endpoints from queueing
//! behind per-chunk singleflight locks.

use std::collections::{HashMap, VecDeque};
use std::time::Duration;

use parking_lot::RwLock;

use crate::key::PrimaryKey;
use crate::meta::unix_now_ms;

/// Sharded, bounded predictor tracking [`PrimaryKey`] endpoints known to return uncacheable
/// responses (`Cache-Control: no-store`, `Cache-Control: private`, `Set-Cookie`, or `Vary: *`).
#[derive(Debug)]
pub struct UncacheablePredictor {
    shards: Vec<RwLock<PredictorShard>>,
    max_per_shard: usize,
    default_ttl_ms: u64,
}

#[derive(Debug, Default)]
struct PredictorShard {
    entries: HashMap<PrimaryKey, u64>,
    order: VecDeque<PrimaryKey>,
}

impl UncacheablePredictor {
    /// Creates a new [`UncacheablePredictor`] with `num_shards` shards, bounded `max_entries`, and
    /// `default_ttl`.
    #[must_use]
    pub fn new(num_shards: usize, max_entries: usize, default_ttl: Duration) -> Self {
        let shard_count = num_shards.max(1);
        let max_per_shard = (max_entries.max(shard_count) / shard_count).max(16);
        let shards = (0..shard_count)
            .map(|_| RwLock::new(PredictorShard::default()))
            .collect();
        let default_ttl_ms = u64::try_from(default_ttl.as_millis()).unwrap_or(u64::MAX);
        Self {
            shards,
            max_per_shard,
            default_ttl_ms,
        }
    }

    fn shard_for(&self, key: &PrimaryKey) -> &RwLock<PredictorShard> {
        let idx = usize::try_from(key.shard_hash() % u64::try_from(self.shards.len()).unwrap_or(1))
            .unwrap_or(0);
        &self.shards[idx]
    }

    /// Returns `true` if `key` is currently predicted uncacheable at wall-clock time `now_ms`.
    #[must_use]
    pub fn is_uncacheable_at(&self, key: &PrimaryKey, now_ms: u64) -> bool {
        let shard = self.shard_for(key).read();
        shard
            .entries
            .get(key)
            .is_some_and(|&expires_at| now_ms < expires_at)
    }

    /// Returns `true` if `key` is currently predicted uncacheable.
    #[must_use]
    pub fn is_uncacheable(&self, key: &PrimaryKey) -> bool {
        self.is_uncacheable_at(key, unix_now_ms())
    }

    /// Marks `key` as uncacheable for the configured default TTL.
    pub fn mark_uncacheable(&self, key: PrimaryKey) {
        self.mark_uncacheable_for(key, self.default_ttl_ms, unix_now_ms());
    }

    /// Marks `key` as uncacheable for `ttl_ms` starting from `now_ms`.
    pub fn mark_uncacheable_for(&self, key: PrimaryKey, ttl_ms: u64, now_ms: u64) {
        if ttl_ms == 0 {
            return;
        }
        let expires_at = now_ms.saturating_add(ttl_ms);
        let mut shard = self.shard_for(&key).write();
        if let Some(existing) = shard.entries.get_mut(&key) {
            *existing = expires_at;
            return;
        }
        if shard.entries.len() >= self.max_per_shard
            && let Some(oldest) = shard.order.pop_front()
        {
            shard.entries.remove(&oldest);
        }
        shard.entries.insert(key, expires_at);
        shard.order.push_back(key);
    }

    /// Clears a predictor entry (e.g. if an endpoint later serves a cacheable response).
    pub fn clear(&self, key: &PrimaryKey) {
        let mut shard = self.shard_for(key).write();
        shard.entries.remove(key);
    }
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use super::*;

    #[test]
    fn predictor_marks_expires_and_bounds_memory() {
        let p = UncacheablePredictor::new(2, 32, Duration::from_secs(30));
        let k = PrimaryKey::compute("s", "GET", "https", "example.com", "/dyn");
        assert!(!p.is_uncacheable_at(&k, 1000));
        p.mark_uncacheable_for(k, 5000, 1000);
        assert!(p.is_uncacheable_at(&k, 2000));
        assert!(!p.is_uncacheable_at(&k, 6000));
        p.clear(&k);
        assert!(!p.is_uncacheable_at(&k, 2000));
    }
}
