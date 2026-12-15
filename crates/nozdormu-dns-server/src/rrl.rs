//! 64-shard Response Rate Limiting (`RRL`) token bucket and `TC=1` Slip builder.

use std::hash::{Hash, Hasher};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

use nozdormu_dns_wire::{DnsHeader, DnsMessage, DnsName, RCode, RecordType};
use parking_lot::Mutex;
use rustc_hash::{FxHashMap, FxHasher};

/// Fixed shard count for [`ShardedRrlLimiter`] (`64` independent mutex-protected shards).
pub const RRL_SHARDS: usize = 64;

/// Configuration for [`ShardedRrlLimiter`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RrlConfig {
    /// Enables or disables `RRL` enforcement on the `UDP` response path.
    pub enabled: bool,
    /// Steady-state token refill rate per second per `(client_subnet, qname, qtype)` bucket.
    pub responses_per_sec: u32,
    /// Maximum token bucket capacity (burst allowance) per key.
    pub burst: u32,
    /// Slip ratio `N`: `1` out of every `N` over-limit responses is sent as a truncated (`TC=1`)
    /// Slip packet; `0` silently drops all over-limit responses.
    pub slip_ratio: u32,
    /// `IPv4` prefix length used to aggregate client addresses into subnet buckets (default `/24`).
    pub ipv4_prefix_len: u8,
    /// `IPv6` prefix length used to aggregate client addresses into subnet buckets (default `/56`).
    pub ipv6_prefix_len: u8,
    /// Maximum tracked keys retained per shard before evicting the stalest bucket.
    pub max_entries_per_shard: usize,
}

impl Default for RrlConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            responses_per_sec: 100,
            burst: 200,
            slip_ratio: 2,
            ipv4_prefix_len: 24,
            ipv6_prefix_len: 56,
            max_entries_per_shard: 4096,
        }
    }
}

/// Outcome returned by [`ShardedRrlLimiter::check`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RrlDecision {
    /// Request is within budget and should be answered normally.
    Allow,
    /// Request exceeded the rate limit and was selected to receive a truncated (`TC=1`) Slip reply.
    Slip,
    /// Request exceeded the rate limit and must be silently dropped.
    Drop,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
enum ClientSubnetKey {
    V4(u32),
    V6(u128),
}

impl ClientSubnetKey {
    fn from_ip(ip: IpAddr, ipv4_prefix: u8, ipv6_prefix: u8) -> Self {
        match ip {
            IpAddr::V4(v4) => Self::V4(mask_ipv4(v4, ipv4_prefix)),
            IpAddr::V6(v6) => Self::V6(mask_ipv6(v6, ipv6_prefix)),
        }
    }
}

const fn mask_ipv4(ip: Ipv4Addr, prefix_len: u8) -> u32 {
    let raw = u32::from_be_bytes(ip.octets());
    if prefix_len == 0 {
        0
    } else if prefix_len >= 32 {
        raw
    } else {
        let mask = !0u32 << (32 - prefix_len);
        raw & mask
    }
}

const fn mask_ipv6(ip: Ipv6Addr, prefix_len: u8) -> u128 {
    let raw = u128::from_be_bytes(ip.octets());
    if prefix_len == 0 {
        0
    } else if prefix_len >= 128 {
        raw
    } else {
        let mask = !0u128 << (128 - prefix_len);
        raw & mask
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
struct RrlKey {
    subnet: ClientSubnetKey,
    qname_hash: u64,
    qtype: u16,
}

#[derive(Debug, Clone, Copy)]
struct TokenBucket {
    tokens: f64,
    last_refill: Instant,
    last_seen_seq: u64,
    over_limit_hits: u64,
}

#[derive(Debug, Default)]
struct RrlShard {
    buckets: FxHashMap<RrlKey, TokenBucket>,
    seq: u64,
}

impl RrlShard {
    fn evict_if_full(&mut self, max_entries: usize, now: Instant, idle_ttl: Duration) {
        if self.buckets.len() < max_entries {
            return;
        }
        self.buckets
            .retain(|_, bucket| now.saturating_duration_since(bucket.last_refill) < idle_ttl);
        if self.buckets.len() < max_entries {
            return;
        }
        if let Some((&oldest_key, _)) = self
            .buckets
            .iter()
            .min_by_key(|(_, bucket)| bucket.last_seen_seq)
        {
            self.buckets.remove(&oldest_key);
        }
    }
}

/// 64-shard `parking_lot::Mutex` token-bucket Response Rate Limiter (`RRL`) keyed by
/// `(client_subnet, qname_hash, qtype)`.
#[derive(Debug)]
pub struct ShardedRrlLimiter {
    config: RrlConfig,
    shards: [Mutex<RrlShard>; RRL_SHARDS],
    rrl_slipped_total: AtomicU64,
    rrl_dropped_total: AtomicU64,
}

impl ShardedRrlLimiter {
    /// Creates a new [`ShardedRrlLimiter`] using the supplied [`RrlConfig`].
    #[must_use]
    pub fn new(config: RrlConfig) -> Self {
        let shards = std::array::from_fn(|_| Mutex::new(RrlShard::default()));
        Self {
            config,
            shards,
            rrl_slipped_total: AtomicU64::new(0),
            rrl_dropped_total: AtomicU64::new(0),
        }
    }

    /// Returns whether `RRL` enforcement is enabled.
    #[must_use]
    pub const fn is_enabled(&self) -> bool {
        self.config.enabled
    }

    /// Returns the active [`RrlConfig`].
    #[must_use]
    pub const fn config(&self) -> RrlConfig {
        self.config
    }

    /// Returns total over-limit queries answered with a `TC=1` Slip response.
    #[must_use]
    pub fn slipped_total(&self) -> u64 {
        self.rrl_slipped_total.load(Ordering::Relaxed)
    }

    /// Returns total over-limit queries silently dropped.
    #[must_use]
    pub fn dropped_total(&self) -> u64 {
        self.rrl_dropped_total.load(Ordering::Relaxed)
    }

    /// Evaluates a response against the rate limiter at [`Instant::now`].
    #[must_use]
    pub fn check(&self, client_ip: IpAddr, qname: &DnsName, qtype: RecordType) -> RrlDecision {
        self.check_at(client_ip, qname, qtype, Instant::now())
    }

    /// Evaluates a response against the rate limiter at an explicit timestamp `now`
    /// (deterministic helper for unit tests).
    #[must_use]
    pub fn check_at(
        &self,
        client_ip: IpAddr,
        qname: &DnsName,
        qtype: RecordType,
        now: Instant,
    ) -> RrlDecision {
        if !self.config.enabled {
            return RrlDecision::Allow;
        }

        let key = build_rrl_key(
            client_ip,
            qname,
            qtype,
            self.config.ipv4_prefix_len,
            self.config.ipv6_prefix_len,
        );
        let shard_idx = shard_index(&key);
        let rate = f64::from(self.config.responses_per_sec);
        let capacity = f64::from(self.config.burst);
        let max_entries = self.config.max_entries_per_shard.max(1);
        let idle_ttl = Duration::from_secs(60);

        let decision = {
            let mut shard = self.shards[shard_idx].lock();
            shard.seq = shard.seq.saturating_add(1);
            let seq = shard.seq;

            if !shard.buckets.contains_key(&key) {
                shard.evict_if_full(max_entries, now, idle_ttl);
            }

            let bucket = shard.buckets.entry(key).or_insert_with(|| TokenBucket {
                tokens: capacity,
                last_refill: now,
                last_seen_seq: seq,
                over_limit_hits: 0,
            });

            bucket.last_seen_seq = seq;
            let elapsed = now
                .saturating_duration_since(bucket.last_refill)
                .as_secs_f64();
            if elapsed > 0.0 && rate > 0.0 {
                bucket.tokens = (bucket.tokens + elapsed * rate).min(capacity);
                bucket.last_refill = now;
            } else if elapsed > 0.0 {
                bucket.last_refill = now;
            }

            if bucket.tokens >= 1.0 {
                bucket.tokens -= 1.0;
                bucket.over_limit_hits = 0;
                RrlDecision::Allow
            } else {
                let hit_idx = bucket.over_limit_hits;
                bucket.over_limit_hits = bucket.over_limit_hits.saturating_add(1);
                if self.config.slip_ratio > 0
                    && hit_idx.is_multiple_of(u64::from(self.config.slip_ratio))
                {
                    RrlDecision::Slip
                } else {
                    RrlDecision::Drop
                }
            }
        };

        match decision {
            RrlDecision::Allow => {}
            RrlDecision::Slip => {
                self.rrl_slipped_total.fetch_add(1, Ordering::Relaxed);
            }
            RrlDecision::Drop => {
                self.rrl_dropped_total.fetch_add(1, Ordering::Relaxed);
            }
        }
        decision
    }
}

/// Builds a strict `RRL` Slip response (`QR=1, TC=1, RCODE=NoError, AN=0, NS=0, AR=0`) preserving
/// the original `id`, `opcode`, `rd`, and `Question` section.
#[must_use]
pub fn build_slip_response(query: &DnsMessage, aa: bool) -> DnsMessage {
    DnsMessage {
        header: DnsHeader {
            id: query.header.id,
            qr: true,
            opcode: query.header.opcode,
            aa,
            tc: true,
            rd: query.header.rd,
            ra: false,
            z: false,
            ad: false,
            cd: query.header.cd,
            rcode: RCode::NoError,
            qd_count: u16::try_from(query.questions.len()).unwrap_or(u16::MAX),
            an_count: 0,
            ns_count: 0,
            ar_count: 0,
        },
        questions: query.questions.clone(),
        answers: Vec::new(),
        authorities: Vec::new(),
        additionals: Vec::new(),
        edns: None,
    }
}

fn build_rrl_key(
    client_ip: IpAddr,
    qname: &DnsName,
    qtype: RecordType,
    ipv4_prefix: u8,
    ipv6_prefix: u8,
) -> RrlKey {
    let mut hasher = FxHasher::default();
    qname.canonical_wire().hash(&mut hasher);
    RrlKey {
        subnet: ClientSubnetKey::from_ip(client_ip, ipv4_prefix, ipv6_prefix),
        qname_hash: hasher.finish(),
        qtype: qtype.to_u16(),
    }
}

fn shard_index(key: &RrlKey) -> usize {
    let mut hasher = FxHasher::default();
    key.hash(&mut hasher);
    #[allow(clippy::cast_possible_truncation)]
    let idx = (hasher.finish() as usize) & (RRL_SHARDS - 1);
    idx
}

#[cfg(test)]
mod tests {
    use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
    use std::str::FromStr;
    use std::time::{Duration, Instant};

    use nozdormu_dns_wire::{DnsName, DnsQuestion, Opcode, RCode, RecordType};

    use super::{RrlConfig, RrlDecision, ShardedRrlLimiter, build_slip_response};

    #[test]
    fn subnet_grouping_and_slip_ratio_work_deterministically() {
        let limiter = ShardedRrlLimiter::new(RrlConfig {
            enabled: true,
            responses_per_sec: 1,
            burst: 2,
            slip_ratio: 2,
            ipv4_prefix_len: 24,
            ipv6_prefix_len: 56,
            max_entries_per_shard: 128,
        });
        let qname = DnsName::from_str("www.example.com.").expect("valid name");
        let start = Instant::now();

        let ip1 = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 10));
        let ip2 = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 99)); // same /24
        let ip_other = IpAddr::V4(Ipv4Addr::new(198, 51, 100, 10));

        assert_eq!(
            limiter.check_at(ip1, &qname, RecordType::A, start),
            RrlDecision::Allow
        );
        assert_eq!(
            limiter.check_at(ip2, &qname, RecordType::A, start),
            RrlDecision::Allow
        );
        // Burst exhausted for 192.0.2.0/24 -> alternating Slip / Drop with slip_ratio = 2.
        assert_eq!(
            limiter.check_at(ip1, &qname, RecordType::A, start),
            RrlDecision::Slip
        );
        assert_eq!(
            limiter.check_at(ip2, &qname, RecordType::A, start),
            RrlDecision::Drop
        );
        assert_eq!(
            limiter.check_at(ip1, &qname, RecordType::A, start),
            RrlDecision::Slip
        );
        assert_eq!(
            limiter.check_at(ip2, &qname, RecordType::A, start),
            RrlDecision::Drop
        );
        assert_eq!(limiter.slipped_total(), 2);
        assert_eq!(limiter.dropped_total(), 2);

        // Unrelated subnet is unaffected.
        assert_eq!(
            limiter.check_at(ip_other, &qname, RecordType::A, start),
            RrlDecision::Allow
        );

        // Refill after 2 seconds restores tokens.
        assert_eq!(
            limiter.check_at(ip1, &qname, RecordType::A, start + Duration::from_secs(2)),
            RrlDecision::Allow
        );
    }

    #[test]
    fn slip_ratio_zero_drops_all_over_limit_and_ipv6_prefix_masks() {
        let limiter = ShardedRrlLimiter::new(RrlConfig {
            enabled: true,
            responses_per_sec: 0,
            burst: 1,
            slip_ratio: 0,
            ipv4_prefix_len: 24,
            ipv6_prefix_len: 56,
            max_entries_per_shard: 64,
        });
        let qname = DnsName::from_str("api.example.com.").expect("valid name");
        let now = Instant::now();
        let v6_a = IpAddr::V6(Ipv6Addr::from_str("2001:db8:1234:5600::1").expect("v6"));
        let v6_b = IpAddr::V6(Ipv6Addr::from_str("2001:db8:1234:56ff::99").expect("v6"));

        assert_eq!(
            limiter.check_at(v6_a, &qname, RecordType::AAAA, now),
            RrlDecision::Allow
        );
        assert_eq!(
            limiter.check_at(v6_b, &qname, RecordType::AAAA, now),
            RrlDecision::Drop
        );
        assert_eq!(limiter.slipped_total(), 0);
        assert_eq!(limiter.dropped_total(), 1);
    }

    #[test]
    fn slip_response_preserves_id_opcode_rd_question_and_sets_tc() {
        let qname = DnsName::from_str("slip.example.com.").expect("valid name");
        let mut query = nozdormu_dns_wire::DnsMessage::new_query(
            0xBEEF,
            DnsQuestion::new(qname.clone(), RecordType::TXT),
        );
        query.header.opcode = Opcode::Query;
        query.header.rd = true;

        let slip = build_slip_response(&query, true);
        assert_eq!(slip.header.id, 0xBEEF);
        assert!(slip.header.qr);
        assert!(slip.header.aa);
        assert!(slip.header.tc);
        assert!(slip.header.rd);
        assert_eq!(slip.header.opcode, Opcode::Query);
        assert_eq!(slip.header.rcode, RCode::NoError);
        assert_eq!(slip.questions.len(), 1);
        assert_eq!(slip.questions[0].name, qname);
        assert_eq!(slip.answers.len(), 0);
        assert_eq!(slip.authorities.len(), 0);
        assert_eq!(slip.additionals.len(), 0);
        assert!(slip.edns.is_none());
    }
}
