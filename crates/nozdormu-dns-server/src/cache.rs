//! Bounded 64-shard TTL forward DNS cache supporting positive and `RFC 2308` negative entries.

use std::collections::VecDeque;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

use nozdormu_dns_wire::{
    DnsHeader, DnsMessage, DnsName, DnsQuestion, DnsRecord, Edns0Opt, Opcode, RCode, RecordClass,
    RecordType, encode_message_into,
};
use parking_lot::Mutex;
use rustc_hash::FxHashMap;

/// Number of lock-striped shards in [`ShardedForwardCache`].
const CACHE_SHARDS: usize = 64;

/// Default `EDNS0` UDP payload size advertised on cached forwarded replies.
const FORWARD_EDNS_UDP_SIZE: u16 = 1232;

/// Lookup key normalizing `(canonical_qname, qtype, qclass, do_bit)`.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub(crate) struct ForwardCacheKey {
    pub(crate) qname: DnsName,
    pub(crate) qtype: RecordType,
    pub(crate) qclass: RecordClass,
    pub(crate) do_bit: bool,
}

impl ForwardCacheKey {
    pub(crate) fn new(
        qname: &DnsName,
        qtype: RecordType,
        qclass: RecordClass,
        do_bit: bool,
    ) -> Self {
        Self {
            qname: qname.to_canonical(),
            qtype,
            qclass,
            do_bit,
        }
    }
}

/// Cached DNS reply payload with original insertion timestamp and effective TTL.
#[derive(Debug, Clone)]
pub(crate) struct CachedEntry {
    pub(crate) rcode: RCode,
    pub(crate) answers: Vec<DnsRecord>,
    pub(crate) authorities: Vec<DnsRecord>,
    pub(crate) additionals: Vec<DnsRecord>,
    inserted_at: Instant,
    expires_at: Instant,
    ttl_secs: u32,
}

impl CachedEntry {
    pub(crate) fn from_uncached(resp: &DnsMessage, now: Instant) -> Self {
        Self {
            rcode: resp.header.rcode,
            answers: resp.answers.clone(),
            authorities: resp.authorities.clone(),
            additionals: resp.additionals.clone(),
            inserted_at: now,
            expires_at: now + Duration::from_secs(1),
            ttl_secs: 0,
        }
    }

    fn remaining_ttl(&self, now: Instant) -> Option<u32> {
        if self.ttl_secs == 0 {
            return Some(0);
        }
        if now >= self.expires_at {
            return None;
        }
        let elapsed = now.saturating_duration_since(self.inserted_at).as_secs();
        let rem = u64::from(self.ttl_secs).saturating_sub(elapsed);
        if rem == 0 {
            return None;
        }
        u32::try_from(rem).ok()
    }

    #[allow(clippy::too_many_arguments, clippy::fn_params_excessive_bools)]
    pub(crate) fn to_response(
        &self,
        id: u16,
        rd: bool,
        cd: bool,
        question: DnsQuestion,
        with_edns: bool,
        do_bit: bool,
        now: Instant,
    ) -> Option<DnsMessage> {
        let rem = self.remaining_ttl(now)?;
        let dec = |rr: &DnsRecord| DnsRecord {
            name: rr.name.clone(),
            rtype: rr.rtype,
            rclass: rr.rclass,
            ttl: rr.ttl.min(rem),
            rdata: rr.rdata.clone(),
        };
        let answers: Vec<DnsRecord> = self.answers.iter().map(dec).collect();
        let authorities: Vec<DnsRecord> = self.authorities.iter().map(dec).collect();
        let additionals: Vec<DnsRecord> = self.additionals.iter().map(dec).collect();
        let edns = if with_edns {
            Some(Edns0Opt {
                udp_payload_size: FORWARD_EDNS_UDP_SIZE,
                extended_rcode: 0,
                version: 0,
                do_bit,
                options: Vec::new(),
            })
        } else {
            None
        };
        let ar_count = u16::try_from(additionals.len().saturating_add(usize::from(with_edns)))
            .unwrap_or(u16::MAX);
        Some(DnsMessage {
            header: DnsHeader {
                id,
                qr: true,
                opcode: Opcode::Query,
                aa: false,
                tc: false,
                rd,
                ra: true,
                z: false,
                ad: false,
                cd,
                rcode: self.rcode,
                qd_count: 1,
                an_count: u16::try_from(answers.len()).unwrap_or(u16::MAX),
                ns_count: u16::try_from(authorities.len()).unwrap_or(u16::MAX),
                ar_count,
            },
            questions: vec![question],
            answers,
            authorities,
            additionals,
            edns,
        })
    }
}

#[derive(Default)]
struct CacheShard {
    map: FxHashMap<ForwardCacheKey, CachedEntry>,
    order: VecDeque<ForwardCacheKey>,
}

/// Thread-safe 64-shard bounded TTL cache for forwarded DNS queries.
pub struct ShardedForwardCache {
    shards: Box<[Mutex<CacheShard>]>,
    per_shard_cap: usize,
    min_ttl_secs: u32,
    max_ttl_secs: u32,
    negative_ttl_secs: u32,
    hits: AtomicU64,
}

impl std::fmt::Debug for ShardedForwardCache {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ShardedForwardCache")
            .field("shards", &self.shards.len())
            .field("per_shard_cap", &self.per_shard_cap)
            .field("max_ttl_secs", &self.max_ttl_secs)
            .field("negative_ttl_secs", &self.negative_ttl_secs)
            .finish_non_exhaustive()
    }
}

impl ShardedForwardCache {
    /// Creates a new [`ShardedForwardCache`] with total capacity `max_entries`.
    #[must_use]
    pub fn new(
        max_entries: usize,
        min_ttl_secs: u32,
        max_ttl_secs: u32,
        negative_ttl_secs: u32,
    ) -> Self {
        let per_shard_cap = (max_entries / CACHE_SHARDS).max(1);
        let mut shards = Vec::with_capacity(CACHE_SHARDS);
        for _ in 0..CACHE_SHARDS {
            shards.push(Mutex::new(CacheShard::default()));
        }
        Self {
            shards: shards.into_boxed_slice(),
            per_shard_cap,
            min_ttl_secs: min_ttl_secs.max(1),
            max_ttl_secs: max_ttl_secs.max(min_ttl_secs.max(1)),
            negative_ttl_secs,
            hits: AtomicU64::new(0),
        }
    }

    /// Returns cumulative cache hits.
    #[must_use]
    pub fn hits_total(&self) -> u64 {
        self.hits.load(Ordering::Relaxed)
    }

    #[allow(clippy::cast_possible_truncation)]
    fn shard_for(&self, key: &ForwardCacheKey) -> &Mutex<CacheShard> {
        let mut h: u64 = 0xcbf2_9ce4_8422_2325;
        for &b in key.qname.as_wire() {
            h ^= u64::from(b);
            h = h.wrapping_mul(0x0100_0000_01b3);
        }
        h ^= u64::from(key.qtype.to_u16());
        h = h.wrapping_mul(0x0100_0000_01b3);
        h ^= u64::from(key.do_bit);
        let idx = (h as usize) & (CACHE_SHARDS - 1);
        &self.shards[idx]
    }

    /// Looks up a cached reply and returns a fresh [`CachedEntry`] clone if unexpired.
    pub(crate) fn get(&self, key: &ForwardCacheKey, now: Instant) -> Option<CachedEntry> {
        let mut shard = self.shard_for(key).lock();
        if let Some(entry) = shard.map.get(key) {
            if entry.remaining_ttl(now).is_some() {
                let cloned = entry.clone();
                drop(shard);
                self.hits.fetch_add(1, Ordering::Relaxed);
                return Some(cloned);
            }
            shard.map.remove(key);
        }
        None
    }

    /// Looks up a cached reply and synchronously encodes it into `tx_out` for UDP fast-path.
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn try_encode_udp_into(
        &self,
        key: &ForwardCacheKey,
        id: u16,
        rd: bool,
        cd: bool,
        question: DnsQuestion,
        with_edns: bool,
        max_bytes: usize,
        now: Instant,
        tx_out: &mut [u8],
        encode_scratch: &mut Vec<u8>,
    ) -> Option<usize> {
        let entry = self.get(key, now)?;
        let resp = entry.to_response(id, rd, cd, question, with_edns, key.do_bit, now)?;
        encode_scratch.clear();
        encode_message_into(&resp, max_bytes, encode_scratch).ok()?;
        let len = encode_scratch.len();
        if len > tx_out.len() {
            return None;
        }
        tx_out[..len].copy_from_slice(encode_scratch);
        Some(len)
    }

    /// Stores a positive or `RFC 2308` negative response in the cache if its TTL is non-zero.
    pub(crate) fn insert_response(&self, key: ForwardCacheKey, resp: &DnsMessage, now: Instant) {
        let effective_ttl = match resp.header.rcode {
            RCode::NoError if !resp.answers.is_empty() => {
                let min_ans = resp.answers.iter().map(|r| r.ttl).min().unwrap_or(0);
                if min_ans == 0 {
                    return;
                }
                min_ans.clamp(self.min_ttl_secs, self.max_ttl_secs)
            }
            RCode::NoError | RCode::NxDomain => {
                if self.negative_ttl_secs == 0 {
                    return;
                }
                let soa_min = resp
                    .authorities
                    .iter()
                    .find_map(|rr| match &rr.rdata {
                        nozdormu_dns_wire::RData::SOA { minimum, .. } => Some(rr.ttl.min(*minimum)),
                        _ => None,
                    })
                    .unwrap_or(self.negative_ttl_secs);
                soa_min.clamp(1, self.negative_ttl_secs)
            }
            _ => return,
        };

        let entry = CachedEntry {
            rcode: resp.header.rcode,
            answers: resp.answers.clone(),
            authorities: resp.authorities.clone(),
            additionals: resp.additionals.clone(),
            inserted_at: now,
            expires_at: now + Duration::from_secs(u64::from(effective_ttl)),
            ttl_secs: effective_ttl,
        };

        let mut shard = self.shard_for(&key).lock();
        if let std::collections::hash_map::Entry::Occupied(mut occupied) =
            shard.map.entry(key.clone())
        {
            occupied.insert(entry);
            return;
        }
        while shard.map.len() >= self.per_shard_cap {
            let Some(oldest) = shard.order.pop_front() else {
                break;
            };
            shard.map.remove(&oldest);
        }
        shard.order.push_back(key.clone());
        shard.map.insert(key, entry);
    }
}
