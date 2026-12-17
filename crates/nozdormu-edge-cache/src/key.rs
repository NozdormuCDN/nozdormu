//! Two-phase `Vary` cache keys (`PrimaryKey`, `VarianceKey`, `CacheKey`, `ChunkKey`) and
//! bounded per-shard `Vary` header registry.

use std::collections::{HashMap, VecDeque};

use aws_lc_rs::digest::{Context, SHA256};
use http::HeaderMap;
use parking_lot::RwLock;
use serde::{Deserialize, Serialize};

/// 128-bit primary cache key derived via `SHA-256` over `(site_id, method, scheme, host,
/// path_and_query)`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
pub struct PrimaryKey(pub [u8; 16]);

impl PrimaryKey {
    /// Computes a 128-bit primary cache key using `aws_lc_rs::digest::SHA256`.
    #[must_use]
    pub fn compute(
        site_id: &str,
        method: &str,
        scheme: &str,
        host: &str,
        path_and_query: &str,
    ) -> Self {
        let mut ctx = Context::new(&SHA256);
        feed_len_prefixed(&mut ctx, b"primary-v1");
        feed_len_prefixed(&mut ctx, site_id.as_bytes());
        feed_len_prefixed(&mut ctx, method.to_ascii_uppercase().as_bytes());
        feed_len_prefixed(&mut ctx, scheme.to_ascii_lowercase().as_bytes());
        feed_len_prefixed(&mut ctx, host.to_ascii_lowercase().as_bytes());
        feed_len_prefixed(&mut ctx, path_and_query.as_bytes());
        let digest = ctx.finish();
        let mut out = [0u8; 16];
        out.copy_from_slice(&digest.as_ref()[..16]);
        Self(out)
    }

    /// Returns a 64-bit hash suitable for fast shard indexing.
    #[must_use]
    pub fn shard_hash(&self) -> u64 {
        let mut bytes = [0u8; 8];
        bytes.copy_from_slice(&self.0[..8]);
        u64::from_le_bytes(bytes)
    }
}

/// 128-bit secondary variance key derived from normalized `Vary` request header values.
#[derive(
    Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Default, Serialize, Deserialize,
)]
pub struct VarianceKey(pub [u8; 16]);

impl VarianceKey {
    /// Sentinel variance key used when no `Vary` headers apply.
    pub const NONE: Self = Self([0u8; 16]);

    /// Computes a 128-bit variance key from the sorted, lowercased header names and request headers.
    #[must_use]
    pub fn compute(vary_headers: &[String], req_headers: &HeaderMap) -> Self {
        if vary_headers.is_empty() {
            return Self::NONE;
        }
        let mut names: Vec<String> = vary_headers
            .iter()
            .map(|h| h.trim().to_ascii_lowercase())
            .filter(|h| !h.is_empty())
            .collect();
        names.sort();
        names.dedup();
        if names.is_empty() {
            return Self::NONE;
        }

        let mut ctx = Context::new(&SHA256);
        feed_len_prefixed(&mut ctx, b"vary-v1");
        for name in &names {
            feed_len_prefixed(&mut ctx, name.as_bytes());
            let mut vals: Vec<&str> = req_headers
                .get_all(name.as_str())
                .iter()
                .filter_map(|v| v.to_str().ok())
                .map(str::trim)
                .collect();
            // Join multi-valued headers consistently.
            let joined = if vals.len() <= 1 {
                vals.pop().unwrap_or("").to_owned()
            } else {
                vals.join(", ")
            };
            feed_len_prefixed(&mut ctx, joined.as_bytes());
        }

        let digest = ctx.finish();
        let mut out = [0u8; 16];
        out.copy_from_slice(&digest.as_ref()[..16]);
        Self(out)
    }
}

/// Composite two-phase cache key pairing [`PrimaryKey`] and [`VarianceKey`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
pub struct CacheKey {
    /// Primary request identity key.
    pub primary: PrimaryKey,
    /// Normalized `Vary` request header variance key.
    pub variance: VarianceKey,
}

impl CacheKey {
    /// Constructs a [`CacheKey`] from its primary and variance components.
    #[must_use]
    pub const fn new(primary: PrimaryKey, variance: VarianceKey) -> Self {
        Self { primary, variance }
    }

    /// Returns a 64-bit hash used for shard routing and quick checksum checks.
    #[must_use]
    pub fn shard_hash(&self) -> u64 {
        let mut a = [0u8; 8];
        let mut b = [0u8; 8];
        a.copy_from_slice(&self.primary.0[..8]);
        b.copy_from_slice(&self.variance.0[..8]);
        u64::from_le_bytes(a) ^ u64::from_le_bytes(b).rotate_left(17)
    }
}

/// Chunk-level cache key identifying a specific fixed-size chunk of an object.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
pub struct ChunkKey {
    /// Object cache key.
    pub cache_key: CacheKey,
    /// Zero-based `1 MiB` chunk index.
    pub chunk_idx: u32,
}

impl ChunkKey {
    /// Constructs a [`ChunkKey`] for `cache_key` and `chunk_idx`.
    #[must_use]
    pub const fn new(cache_key: CacheKey, chunk_idx: u32) -> Self {
        Self {
            cache_key,
            chunk_idx,
        }
    }

    /// Returns a 64-bit hash suitable for sharding chunk locks and arena shards.
    #[must_use]
    pub fn shard_hash(&self) -> u64 {
        self.cache_key
            .shard_hash()
            .wrapping_mul(0x9E37_79B9_7F4A_7C15)
            ^ u64::from(self.chunk_idx).wrapping_mul(0xBF58_476D_1CE4_E5B9)
    }
}

/// Recorded `Vary` specification for a [`PrimaryKey`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum VarySpec {
    /// Origin returned `Vary: *`, so responses cannot be cached.
    Star,
    /// Sorted, lowercased list of `Vary` header names.
    Headers(Vec<String>),
}

/// Sharded, bounded in-memory registry mapping [`PrimaryKey`] to its known [`VarySpec`] so Phase 1
/// lookup can resolve [`VarianceKey`] before accessing object metadata or chunks.
#[derive(Debug)]
pub struct VaryIndex {
    shards: Vec<RwLock<VaryShard>>,
    max_per_shard: usize,
}

#[derive(Debug, Default)]
struct VaryShard {
    entries: HashMap<PrimaryKey, VarySpec>,
    order: VecDeque<PrimaryKey>,
}

impl VaryIndex {
    /// Creates a new [`VaryIndex`] with `num_shards` shards and `max_entries` total capacity.
    #[must_use]
    pub fn new(num_shards: usize, max_entries: usize) -> Self {
        let shard_count = num_shards.max(1);
        let max_per_shard = (max_entries.max(shard_count) / shard_count).max(16);
        let shards = (0..shard_count)
            .map(|_| RwLock::new(VaryShard::default()))
            .collect();
        Self {
            shards,
            max_per_shard,
        }
    }

    fn shard_for(&self, key: &PrimaryKey) -> &RwLock<VaryShard> {
        let idx = usize::try_from(key.shard_hash() % u64::try_from(self.shards.len()).unwrap_or(1))
            .unwrap_or(0);
        &self.shards[idx]
    }

    /// Looks up the recorded [`VarySpec`] for `primary`.
    #[must_use]
    pub fn get(&self, primary: &PrimaryKey) -> Option<VarySpec> {
        self.shard_for(primary).read().entries.get(primary).cloned()
    }

    /// Inserts or updates the [`VarySpec`] for `primary`, evicting the oldest entry if the shard
    /// reaches capacity.
    pub fn put(&self, primary: PrimaryKey, spec: VarySpec) {
        let mut shard = self.shard_for(&primary).write();
        if let Some(existing) = shard.entries.get_mut(&primary) {
            *existing = spec;
            return;
        }
        if shard.entries.len() >= self.max_per_shard
            && let Some(oldest) = shard.order.pop_front()
        {
            shard.entries.remove(&oldest);
        }
        shard.entries.insert(primary, spec);
        shard.order.push_back(primary);
    }

    /// Removes any recorded [`VarySpec`] for `primary`.
    pub fn remove(&self, primary: &PrimaryKey) {
        let mut shard = self.shard_for(primary).write();
        shard.entries.remove(primary);
    }

    /// Clears all recorded [`VarySpec`] entries across all shards.
    pub fn clear(&self) {
        for shard in &self.shards {
            let mut guard = shard.write();
            guard.entries.clear();
            guard.order.clear();
        }
    }
}

fn feed_len_prefixed(ctx: &mut Context, bytes: &[u8]) {
    let len = u32::try_from(bytes.len()).unwrap_or(u32::MAX);
    ctx.update(&len.to_le_bytes());
    ctx.update(bytes);
}

#[cfg(test)]
mod tests {
    use http::{HeaderMap, HeaderValue};

    use super::*;

    #[test]
    fn primary_and_variance_keys_are_deterministic_and_normalized() {
        let p1 = PrimaryKey::compute("site-1", "get", "HTTPS", "Example.COM", "/a?b=1");
        let p2 = PrimaryKey::compute("site-1", "GET", "https", "example.com", "/a?b=1");
        assert_eq!(p1, p2);

        let p3 = PrimaryKey::compute("site-1", "GET", "https", "example.com", "/a?b=2");
        assert_ne!(p1, p3);

        let mut h1 = HeaderMap::new();
        h1.insert("accept-encoding", HeaderValue::from_static("br"));
        h1.insert("accept-language", HeaderValue::from_static("en-US"));

        let mut h2 = HeaderMap::new();
        h2.insert("Accept-Language", HeaderValue::from_static("en-US"));
        h2.insert("Accept-Encoding", HeaderValue::from_static("br"));

        let v1 = VarianceKey::compute(
            &["Accept-Encoding".to_owned(), "Accept-Language".to_owned()],
            &h1,
        );
        let v2 = VarianceKey::compute(
            &["accept-language".to_owned(), "accept-encoding".to_owned()],
            &h2,
        );
        assert_eq!(v1, v2);

        let mut h3 = HeaderMap::new();
        h3.insert("accept-encoding", HeaderValue::from_static("gzip"));
        h3.insert("accept-language", HeaderValue::from_static("en-US"));
        let v3 = VarianceKey::compute(
            &["Accept-Encoding".to_owned(), "Accept-Language".to_owned()],
            &h3,
        );
        assert_ne!(v1, v3);
        assert_eq!(VarianceKey::compute(&[], &h1), VarianceKey::NONE);
    }

    #[test]
    fn vary_index_respects_bounded_capacity() {
        let index = VaryIndex::new(1, 16);
        for i in 0u64..32 {
            let key = PrimaryKey::compute("s", "GET", "https", "h", &format!("/{i}"));
            index.put(key, VarySpec::Headers(vec!["accept-encoding".to_owned()]));
        }
        let oldest = PrimaryKey::compute("s", "GET", "https", "h", "/0");
        let newest = PrimaryKey::compute("s", "GET", "https", "h", "/31");
        assert!(index.get(&oldest).is_none());
        assert!(index.get(&newest).is_some());
    }
}
