//! 64-shard atomic GCRA rate limiter with bounded per-shard key capacity.

use std::collections::VecDeque;
use std::hash::{BuildHasher, Hasher};
use std::net::IpAddr;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

use http::HeaderMap;
use nozdormu_proto::{RateLimitConfig, RateLimitKey};
use parking_lot::RwLock;
use rustc_hash::{FxBuildHasher, FxHashMap};

/// Number of independent shards in [`GcraRateLimiter`].
pub const RATE_LIMIT_SHARDS: usize = 64;

/// Default maximum tracked distinct keys per shard (`64 * 4096 = 262,144` keys per site).
pub const DEFAULT_SHARD_CAPACITY: usize = 4096;

/// Outcome of a rate limit admission check.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RateLimitDecision {
    /// Request is within the sustained rate + burst allowance.
    Allowed,
    /// Request exceeded the rate limit and should be rejected with `429 Too Many Requests`.
    Limited {
        /// Suggested delay before retrying.
        retry_after: Duration,
    },
}

#[derive(Debug)]
struct ShardState {
    entries: FxHashMap<Box<[u8]>, AtomicU64>,
    fifo: VecDeque<Box<[u8]>>,
}

impl ShardState {
    fn new(capacity: usize) -> Self {
        Self {
            entries: FxHashMap::with_capacity_and_hasher(capacity.min(256), FxBuildHasher),
            fifo: VecDeque::with_capacity(capacity.min(256)),
        }
    }
}

/// 64-shard atomic GCRA rate limiter with bounded memory per shard.
#[derive(Debug)]
pub struct GcraRateLimiter {
    config: RateLimitConfig,
    emission_interval_ns: u64,
    delay_tolerance_ns: u64,
    max_entries_per_shard: usize,
    epoch: Instant,
    shards: [RwLock<ShardState>; RATE_LIMIT_SHARDS],
}

impl GcraRateLimiter {
    /// Creates a new [`GcraRateLimiter`] with [`DEFAULT_SHARD_CAPACITY`] entries per shard.
    #[must_use]
    pub fn new(config: RateLimitConfig) -> Self {
        Self::with_shard_capacity(config, DEFAULT_SHARD_CAPACITY)
    }

    /// Creates a new [`GcraRateLimiter`] with an explicit per-shard key capacity bound.
    #[must_use]
    pub fn with_shard_capacity(config: RateLimitConfig, max_entries_per_shard: usize) -> Self {
        let cap = max_entries_per_shard.max(1);
        let rps = config.requests_per_sec;
        let emission_interval_ns = 1_000_000_000_u64.checked_div(rps).map_or(0, |v| v.max(1));
        let burst_cap = config.burst.max(1);
        let delay_tolerance_ns = emission_interval_ns.saturating_mul(burst_cap - 1);
        let shards = std::array::from_fn(|_| RwLock::new(ShardState::new(cap)));

        Self {
            config,
            emission_interval_ns,
            delay_tolerance_ns,
            max_entries_per_shard: cap,
            epoch: Instant::now(),
            shards,
        }
    }

    /// Returns the underlying [`RateLimitConfig`].
    #[must_use]
    pub fn config(&self) -> &RateLimitConfig {
        &self.config
    }

    /// Evaluates the incoming request against its bucket key at the current wall-clock instant.
    #[must_use]
    pub fn check(&self, client_ip: IpAddr, headers: &HeaderMap) -> RateLimitDecision {
        self.check_at(client_ip, headers, Instant::now())
    }

    /// Evaluates the incoming request against its bucket key at a caller-supplied `now` instant.
    #[must_use]
    pub fn check_at(
        &self,
        client_ip: IpAddr,
        headers: &HeaderMap,
        now: Instant,
    ) -> RateLimitDecision {
        if self.config.requests_per_sec == 0 {
            return RateLimitDecision::Limited {
                retry_after: Duration::from_secs(1),
            };
        }

        let key_bytes = extract_rate_limit_key(&self.config.key_by, client_ip, headers);
        let now_ns =
            u64::try_from(now.saturating_duration_since(self.epoch).as_nanos()).unwrap_or(u64::MAX);
        self.check_raw_key(&key_bytes, now_ns)
    }

    /// Returns the total number of keys currently tracked across all 64 shards.
    #[must_use]
    pub fn tracked_keys(&self) -> usize {
        self.shards.iter().map(|s| s.read().entries.len()).sum()
    }

    fn check_raw_key(&self, key: &[u8], now_ns: u64) -> RateLimitDecision {
        let shard_idx = shard_index(key);
        let shard = &self.shards[shard_idx];

        // Fast path: shared read lock + lock-free atomic CAS on existing bucket.
        {
            let guard = shard.read();
            if let Some(tat_atom) = guard.entries.get(key) {
                return self.gcra_step(tat_atom, now_ns);
            }
        }

        // Cold path: insert new key with bounded per-shard eviction.
        let mut guard = shard.write();
        if let Some(tat_atom) = guard.entries.get(key) {
            return self.gcra_step(tat_atom, now_ns);
        }

        while guard.entries.len() >= self.max_entries_per_shard {
            let Some(oldest) = guard.fifo.pop_front() else {
                break;
            };
            guard.entries.remove(&oldest);
        }

        let boxed_key: Box<[u8]> = key.into();
        guard.fifo.push_back(boxed_key.clone());
        let tat_atom = guard
            .entries
            .entry(boxed_key)
            .or_insert_with(|| AtomicU64::new(0));
        self.gcra_step(tat_atom, now_ns)
    }

    fn gcra_step(&self, tat_atom: &AtomicU64, now_ns: u64) -> RateLimitDecision {
        loop {
            let tat = tat_atom.load(Ordering::Acquire);
            let allow_at = tat.saturating_sub(self.delay_tolerance_ns);
            if now_ns < allow_at {
                return RateLimitDecision::Limited {
                    retry_after: Duration::from_nanos(allow_at - now_ns),
                };
            }
            let new_tat = now_ns.max(tat).saturating_add(self.emission_interval_ns);
            if tat_atom
                .compare_exchange_weak(tat, new_tat, Ordering::AcqRel, Ordering::Acquire)
                .is_ok()
            {
                return RateLimitDecision::Allowed;
            }
        }
    }
}

fn shard_index(key: &[u8]) -> usize {
    let mut h = FxBuildHasher.build_hasher();
    h.write(key);
    usize::try_from(h.finish()).unwrap_or(0) & (RATE_LIMIT_SHARDS - 1)
}

fn extract_rate_limit_key(
    selector: &RateLimitKey,
    client_ip: IpAddr,
    headers: &HeaderMap,
) -> Vec<u8> {
    match selector {
        RateLimitKey::ClientIp => match client_ip.to_canonical() {
            IpAddr::V4(v4) => {
                let mut out = Vec::with_capacity(5);
                out.push(4);
                out.extend_from_slice(&v4.octets());
                out
            }
            IpAddr::V6(v6) => {
                let mut out = Vec::with_capacity(17);
                out.push(6);
                out.extend_from_slice(&v6.octets());
                out
            }
        },
        RateLimitKey::Header(name) => {
            if let Some(val) = headers
                .get(name.as_str())
                .and_then(|v| v.to_str().ok())
                .map(str::trim)
                .filter(|s| !s.is_empty())
            {
                let mut out = Vec::with_capacity(2 + val.len());
                out.extend_from_slice(b"h:");
                out.extend_from_slice(val.as_bytes());
                out
            } else {
                // Fall back to client IP when the rate-limit header is missing so an anonymous
                // client cannot exhaust a shared bucket for other unauthenticated traffic.
                let mut out = Vec::with_capacity(20);
                out.extend_from_slice(b"m:");
                match client_ip.to_canonical() {
                    IpAddr::V4(v4) => out.extend_from_slice(&v4.octets()),
                    IpAddr::V6(v6) => out.extend_from_slice(&v6.octets()),
                }
                out
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use http::HeaderValue;

    #[test]
    fn gcra_enforces_burst_and_recovery_without_unbounded_growth() {
        let limiter = GcraRateLimiter::with_shard_capacity(
            RateLimitConfig {
                requests_per_sec: 10,
                burst: 3,
                key_by: RateLimitKey::ClientIp,
            },
            4,
        );
        let ip: IpAddr = "192.0.2.10".parse().unwrap();
        let headers = HeaderMap::new();
        let t0 = limiter.epoch;

        assert_eq!(
            limiter.check_at(ip, &headers, t0),
            RateLimitDecision::Allowed
        );
        assert_eq!(
            limiter.check_at(ip, &headers, t0),
            RateLimitDecision::Allowed
        );
        assert_eq!(
            limiter.check_at(ip, &headers, t0),
            RateLimitDecision::Allowed
        );
        assert!(matches!(
            limiter.check_at(ip, &headers, t0),
            RateLimitDecision::Limited { .. }
        ));

        // After 100ms (1/10s), one token refills.
        let t1 = t0 + Duration::from_millis(100);
        assert_eq!(
            limiter.check_at(ip, &headers, t1),
            RateLimitDecision::Allowed
        );
        assert!(matches!(
            limiter.check_at(ip, &headers, t1),
            RateLimitDecision::Limited { .. }
        ));

        // Bounded per-shard capacity (`64 * 4 = 256` max keys) under flood of distinct IPs.
        for i in 0..1000u32 {
            let flood_ip = IpAddr::V4(std::net::Ipv4Addr::from(0x0a00_0000 + i));
            let _ = limiter.check_at(flood_ip, &headers, t1);
        }
        assert!(limiter.tracked_keys() <= RATE_LIMIT_SHARDS * 4);
    }

    #[test]
    fn header_key_selector_partitions_buckets() {
        let limiter = GcraRateLimiter::new(RateLimitConfig {
            requests_per_sec: 5,
            burst: 1,
            key_by: RateLimitKey::Header("x-api-key".to_owned()),
        });
        let ip: IpAddr = "127.0.0.1".parse().unwrap();
        let t0 = limiter.epoch;

        let mut h_a = HeaderMap::new();
        h_a.insert("x-api-key", HeaderValue::from_static("tenant-a"));
        let mut h_b = HeaderMap::new();
        h_b.insert("x-api-key", HeaderValue::from_static("tenant-b"));

        assert_eq!(limiter.check_at(ip, &h_a, t0), RateLimitDecision::Allowed);
        assert!(matches!(
            limiter.check_at(ip, &h_a, t0),
            RateLimitDecision::Limited { .. }
        ));
        assert_eq!(limiter.check_at(ip, &h_b, t0), RateLimitDecision::Allowed);
    }
}
