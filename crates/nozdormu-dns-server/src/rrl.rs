//! Cache-line-aligned 64-shard 4-way set-associative `O(1)` Response Rate Limiter (`RRL`)
//! with Zone-Origin `NXDOMAIN` water-torture aggregation and `TC=1` Slip builder.

use std::hash::{Hash, Hasher};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

use nozdormu_dns_wire::{DnsHeader, DnsMessage, DnsName, RCode, RecordType};
use parking_lot::Mutex;
use rustc_hash::FxHasher;

/// Fixed shard count for [`ShardedRrlLimiter`] (`64` independent cache-line-aligned shards).
pub const RRL_SHARDS: usize = 64;

/// Associativity ways per set inside each [`ShardedRrlLimiter`] shard (`4-way` set-associative).
const RRL_WAYS: usize = 4;

/// Fixed-point token scale (`1_000_000` micro-tokens = `1` response token).
const TOKEN_SCALE: u64 = 1_000_000;

/// Idle bucket expiration window (`60s`) eligible for immediate slot reclamation.
const IDLE_TTL: Duration = Duration::from_secs(60);

/// Configuration for [`ShardedRrlLimiter`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RrlConfig {
    /// Enables or disables `RRL` enforcement on the `UDP` response path.
    pub enabled: bool,
    /// Steady-state token refill rate per second per bucket.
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
    /// Target tracked buckets per shard (rounded up to a power-of-two count of 4-way sets).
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

/// Response category used to aggregate `RRL` buckets and defeat random-subdomain floods.
#[derive(Debug, Clone, Copy)]
pub enum RrlTarget<'a> {
    /// Existing domain name inside an authoritative zone (`key = (subnet, qname_hash, qtype)`).
    PositiveOrNoData {
        /// Canonical lowercase uncompressed `QNAME` wire bytes.
        canonical_qname_wire: &'a [u8],
        /// Queried `RRTYPE`.
        qtype: RecordType,
    },
    /// Guaranteed `NXDOMAIN` within an authoritative zone (`key = (subnet, zone_origin_hash, NXDOMAIN)`).
    ///
    /// Aggregates all non-existent random-prefix queries under the same zone origin per client subnet.
    ZoneNxDomain {
        /// Canonical lowercase uncompressed zone origin wire bytes.
        canonical_zone_origin_wire: &'a [u8],
    },
    /// Unhosted domain outside all configured authoritative zones (`key = (subnet, REFUSED)`).
    Refused,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
enum ClientSubnetKey {
    V4(u32),
    V6(u128),
}

impl ClientSubnetKey {
    #[inline]
    const fn from_ip(ip: IpAddr, ipv4_prefix: u8, ipv6_prefix: u8) -> Self {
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
enum RrlDomainKey {
    Record { qname_hash: u64, qtype: u16 },
    ZoneNxDomain { zone_origin_hash: u64 },
    Refused,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
struct RrlKey {
    subnet: ClientSubnetKey,
    domain: RrlDomainKey,
}

impl Default for RrlKey {
    fn default() -> Self {
        Self {
            subnet: ClientSubnetKey::V4(0),
            domain: RrlDomainKey::Refused,
        }
    }
}

#[derive(Debug, Clone, Copy)]
struct RrlSlot {
    key: RrlKey,
    tokens_micro: u64,
    last_refill: Instant,
    last_seen_seq: u64,
    over_limit_hits: u64,
    occupied: bool,
}

impl RrlSlot {
    fn empty(anchor: Instant) -> Self {
        Self {
            key: RrlKey::default(),
            tokens_micro: 0,
            last_refill: anchor,
            last_seen_seq: 0,
            over_limit_hits: 0,
            occupied: false,
        }
    }
}

#[derive(Debug)]
struct RrlShard {
    sets: Box<[[RrlSlot; RRL_WAYS]]>,
    set_mask: usize,
    seq: u64,
}

impl RrlShard {
    fn with_capacity(max_entries: usize, anchor: Instant) -> Self {
        let num_sets = max_entries
            .max(RRL_WAYS)
            .div_ceil(RRL_WAYS)
            .next_power_of_two();
        let empty = RrlSlot::empty(anchor);
        let sets = vec![[empty; RRL_WAYS]; num_sets].into_boxed_slice();
        Self {
            sets,
            set_mask: num_sets - 1,
            seq: 0,
        }
    }
}

#[repr(align(64))]
#[derive(Debug)]
struct AlignedShard {
    inner: Mutex<RrlShard>,
}

/// 64-shard cache-line-aligned 4-way set-associative `O(1)` Response Rate Limiter (`RRL`).
#[derive(Debug)]
pub struct ShardedRrlLimiter {
    config: RrlConfig,
    shards: [AlignedShard; RRL_SHARDS],
    rrl_slipped_total: AtomicU64,
    rrl_dropped_total: AtomicU64,
}

impl ShardedRrlLimiter {
    /// Creates a new [`ShardedRrlLimiter`] using the supplied [`RrlConfig`].
    #[must_use]
    pub fn new(config: RrlConfig) -> Self {
        let anchor = Instant::now();
        let max_entries = config.max_entries_per_shard.max(RRL_WAYS);
        let shards = std::array::from_fn(|_| AlignedShard {
            inner: Mutex::new(RrlShard::with_capacity(max_entries, anchor)),
        });
        Self {
            config,
            shards,
            rrl_slipped_total: AtomicU64::new(0),
            rrl_dropped_total: AtomicU64::new(0),
        }
    }

    /// Returns whether `RRL` enforcement is enabled.
    #[must_use]
    #[inline]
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
        let domain = RrlDomainKey::Record {
            qname_hash: hash_wire_case_insensitive(qname.as_wire()),
            qtype: qtype.to_u16(),
        };
        self.evaluate_domain_key(client_ip, domain, now)
    }

    /// Evaluates a pre-classified [`RrlTarget`] (including Zone-Origin `NXDOMAIN` aggregation)
    /// at an explicit batch timestamp `now` (`0` heap allocations, `O(1)` 4-way set lookup).
    #[must_use]
    pub fn check_target_at(
        &self,
        client_ip: IpAddr,
        target: RrlTarget<'_>,
        now: Instant,
    ) -> RrlDecision {
        if !self.config.enabled {
            return RrlDecision::Allow;
        }
        let domain = match target {
            RrlTarget::PositiveOrNoData {
                canonical_qname_wire,
                qtype,
            } => RrlDomainKey::Record {
                qname_hash: hash_canonical_wire(canonical_qname_wire),
                qtype: qtype.to_u16(),
            },
            RrlTarget::ZoneNxDomain {
                canonical_zone_origin_wire,
            } => RrlDomainKey::ZoneNxDomain {
                zone_origin_hash: hash_canonical_wire(canonical_zone_origin_wire),
            },
            RrlTarget::Refused => RrlDomainKey::Refused,
        };
        self.evaluate_domain_key(client_ip, domain, now)
    }

    fn evaluate_domain_key(
        &self,
        client_ip: IpAddr,
        domain: RrlDomainKey,
        now: Instant,
    ) -> RrlDecision {
        let key = RrlKey {
            subnet: ClientSubnetKey::from_ip(
                client_ip,
                self.config.ipv4_prefix_len,
                self.config.ipv6_prefix_len,
            ),
            domain,
        };
        let key_hash = hash_rrl_key(&key);
        #[allow(clippy::cast_possible_truncation)]
        let shard_idx = (key_hash as usize) & (RRL_SHARDS - 1);
        #[allow(clippy::cast_possible_truncation)]
        let set_hash = (key_hash >> 6) as usize;

        let rate = u64::from(self.config.responses_per_sec);
        let capacity_micro = u64::from(self.config.burst).saturating_mul(TOKEN_SCALE);

        let decision = {
            let mut shard = self.shards[shard_idx].inner.lock();
            shard.seq = shard.seq.saturating_add(1);
            let seq = shard.seq;
            let set_idx = set_hash & shard.set_mask;
            let set = &mut shard.sets[set_idx];

            let slot = find_or_evict_way(set, &key, capacity_micro, now, seq);
            slot.last_seen_seq = seq;

            let elapsed = now.saturating_duration_since(slot.last_refill);
            if !elapsed.is_zero() {
                if rate > 0 {
                    let elapsed_ns = u128::from(elapsed.as_secs())
                        .saturating_mul(1_000_000_000)
                        .saturating_add(u128::from(elapsed.subsec_nanos()));
                    // 1 token/sec * 1e9 ns / 1000 = 1_000_000 micro-tokens.
                    let refill_micro_u128 = elapsed_ns.saturating_mul(u128::from(rate)) / 1_000;
                    let refill_micro = u64::try_from(refill_micro_u128).unwrap_or(u64::MAX);
                    slot.tokens_micro = slot
                        .tokens_micro
                        .saturating_add(refill_micro)
                        .min(capacity_micro);
                }
                slot.last_refill = now;
            }

            if slot.tokens_micro >= TOKEN_SCALE {
                slot.tokens_micro -= TOKEN_SCALE;
                slot.over_limit_hits = 0;
                RrlDecision::Allow
            } else {
                let hit_idx = slot.over_limit_hits;
                slot.over_limit_hits = slot.over_limit_hits.saturating_add(1);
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

#[inline]
fn find_or_evict_way<'a>(
    set: &'a mut [RrlSlot; RRL_WAYS],
    key: &RrlKey,
    capacity_micro: u64,
    now: Instant,
    seq: u64,
) -> &'a mut RrlSlot {
    // Pass 1: exact key hit across the 4 ways.
    let mut hit_way = None;
    let mut free_way = None;
    let mut expired_way = None;
    let mut oldest_way = 0usize;
    let mut oldest_seq = u64::MAX;

    for (way_idx, slot) in set.iter().enumerate() {
        if slot.occupied {
            if slot.key == *key {
                hit_way = Some(way_idx);
                break;
            }
            if expired_way.is_none() && now.saturating_duration_since(slot.last_refill) >= IDLE_TTL
            {
                expired_way = Some(way_idx);
            }
            if slot.last_seen_seq < oldest_seq {
                oldest_seq = slot.last_seen_seq;
                oldest_way = way_idx;
            }
        } else if free_way.is_none() {
            free_way = Some(way_idx);
        }
    }

    if let Some(idx) = hit_way {
        return &mut set[idx];
    }

    let target_idx = free_way.or(expired_way).unwrap_or(oldest_way);
    set[target_idx] = RrlSlot {
        key: *key,
        tokens_micro: capacity_micro,
        last_refill: now,
        last_seen_seq: seq,
        over_limit_hits: 0,
        occupied: true,
    };
    &mut set[target_idx]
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

#[inline]
fn hash_canonical_wire(canonical_wire: &[u8]) -> u64 {
    let mut hasher = FxHasher::default();
    canonical_wire.hash(&mut hasher);
    hasher.finish()
}

#[inline]
fn hash_wire_case_insensitive(wire: &[u8]) -> u64 {
    // Must produce the exact same FxHasher digest as `canonical_wire.hash(&mut hasher)`
    // (`&[u8]::hash` writes `wire.len()` followed by the lowercased octets).
    let mut lower = [0u8; 256];
    let len = wire.len().min(255);
    lower[..len].copy_from_slice(&wire[..len]);
    let mut idx = 0usize;
    while idx < len {
        let label_len = usize::from(lower[idx]);
        if label_len == 0 {
            break;
        }
        let end = (idx + 1 + label_len).min(len);
        for b in &mut lower[idx + 1..end] {
            *b = b.to_ascii_lowercase();
        }
        idx = end;
    }
    let mut hasher = FxHasher::default();
    lower[..len].hash(&mut hasher);
    hasher.finish()
}

#[inline]
fn hash_rrl_key(key: &RrlKey) -> u64 {
    let mut hasher = FxHasher::default();
    key.hash(&mut hasher);
    hasher.finish()
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
    use std::str::FromStr;
    use std::time::{Duration, Instant};

    use nozdormu_dns_wire::{DnsName, DnsQuestion, Opcode, RCode, RecordType};

    use super::{RrlConfig, RrlDecision, RrlTarget, ShardedRrlLimiter, build_slip_response};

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
    fn zone_nxdomain_aggregation_defeats_random_subdomain_water_torture() {
        let limiter = ShardedRrlLimiter::new(RrlConfig {
            enabled: true,
            responses_per_sec: 0,
            burst: 3,
            slip_ratio: 2,
            ipv4_prefix_len: 24,
            ipv6_prefix_len: 56,
            max_entries_per_shard: 64,
        });
        let origin = DnsName::from_str("example.com.").expect("origin");
        let now = Instant::now();
        let attacker_ip = IpAddr::V4(Ipv4Addr::new(203, 0, 113, 42));

        // Even if every packet queries a brand-new random subdomain, ZoneNxDomain shares one bucket!
        for i in 0..3 {
            let decision = limiter.check_target_at(
                attacker_ip,
                RrlTarget::ZoneNxDomain {
                    canonical_zone_origin_wire: origin.as_wire(),
                },
                now,
            );
            assert_eq!(decision, RrlDecision::Allow, "burst packet {i}");
        }
        assert_eq!(
            limiter.check_target_at(
                attacker_ip,
                RrlTarget::ZoneNxDomain {
                    canonical_zone_origin_wire: origin.as_wire(),
                },
                now,
            ),
            RrlDecision::Slip
        );
        assert_eq!(
            limiter.check_target_at(
                attacker_ip,
                RrlTarget::ZoneNxDomain {
                    canonical_zone_origin_wire: origin.as_wire(),
                },
                now,
            ),
            RrlDecision::Drop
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
