//! L1 sharded `S3-FIFO` compact-array arena with lazy saturating `AtomicU8` access bit (`0..=3`),
//! dual byte-weight + entry-count watermarks, P2C shard eviction, and L2 `NVMe` admission filter.

use std::collections::{HashMap, VecDeque};
use std::sync::atomic::AtomicU8;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};

use bytes::Bytes;
use parking_lot::RwLock;

use crate::key::{CacheKey, ChunkKey};
use crate::meta::ObjectMeta;

/// Compact `u32` index into a shard's contiguous `Vec<Slot>` arena.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct CompactIndex(pub u32);

/// Queue membership inside an `S3-FIFO` shard.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum QueueKind {
    Empty,
    Small,
    Main,
}

/// Policy controlling when L1 chunks are admitted into the L2 `NVMe` sequential volume.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum L2AdmissionPolicy {
    /// Only admit chunks that survive `Small` (`freq > 0` promotion to `Main`) or hit `Ghost`,
    /// protecting `NVMe` endurance from one-hit-wonder scan traffic.
    #[default]
    S3FifoFilter,
    /// Admit every inserted chunk into L2 `NVMe`.
    Always,
}

#[derive(Debug)]
struct Slot {
    key: ChunkKey,
    data: Bytes,
    weight: usize,
    freq: AtomicU8,
    queue: QueueKind,
    admitted_l2: bool,
}

impl Slot {
    fn empty() -> Self {
        Self {
            key: ChunkKey::new(
                CacheKey::new(
                    crate::key::PrimaryKey([0; 16]),
                    crate::key::VarianceKey::NONE,
                ),
                0,
            ),
            data: Bytes::new(),
            weight: 0,
            freq: AtomicU8::new(0),
            queue: QueueKind::Empty,
            admitted_l2: false,
        }
    }
}

#[derive(Debug)]
struct S3FifoShard {
    slots: Vec<Slot>,
    free_list: Vec<u32>,
    index: HashMap<ChunkKey, CompactIndex>,
    small: VecDeque<CompactIndex>,
    main: VecDeque<CompactIndex>,
    ghost: VecDeque<ChunkKey>,
    ghost_set: std::collections::HashSet<ChunkKey>,
    small_bytes: usize,
    main_bytes: usize,
    entry_count: usize,
    max_ghost_entries: usize,
    meta_map: HashMap<CacheKey, ObjectMeta>,
    meta_order: VecDeque<CacheKey>,
    max_meta_entries: usize,
}

impl S3FifoShard {
    fn new(max_ghost_entries: usize, max_meta_entries: usize) -> Self {
        Self {
            slots: Vec::new(),
            free_list: Vec::new(),
            index: HashMap::new(),
            small: VecDeque::new(),
            main: VecDeque::new(),
            ghost: VecDeque::new(),
            ghost_set: std::collections::HashSet::new(),
            small_bytes: 0,
            main_bytes: 0,
            entry_count: 0,
            max_ghost_entries: max_ghost_entries.max(8),
            meta_map: HashMap::new(),
            meta_order: VecDeque::new(),
            max_meta_entries: max_meta_entries.max(16),
        }
    }

    fn total_bytes(&self) -> usize {
        self.small_bytes + self.main_bytes
    }

    fn alloc_slot(&mut self, slot: Slot) -> CompactIndex {
        if let Some(idx) = self.free_list.pop() {
            self.slots[idx as usize] = slot;
            CompactIndex(idx)
        } else {
            let idx = u32::try_from(self.slots.len()).unwrap_or(u32::MAX);
            self.slots.push(slot);
            CompactIndex(idx)
        }
    }

    fn free_slot(&mut self, idx: CompactIndex) {
        let slot = &mut self.slots[idx.0 as usize];
        *slot = Slot::empty();
        self.free_list.push(idx.0);
    }

    fn push_ghost(&mut self, key: ChunkKey) {
        if self.ghost_set.contains(&key) {
            return;
        }
        while self.ghost.len() >= self.max_ghost_entries {
            if let Some(old) = self.ghost.pop_front() {
                self.ghost_set.remove(&old);
            }
        }
        self.ghost_set.insert(key);
        self.ghost.push_back(key);
    }
}

/// Statistics snapshot for L1 `S3-FIFO` arena.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct L1Stats {
    /// Total cached chunk bytes in L1.
    pub bytes_used: usize,
    /// Total cached chunk entries in L1.
    pub entries: usize,
    /// Total items currently in `Small` FIFO queues.
    pub small_entries: usize,
    /// Total items currently in `Main` FIFO queues.
    pub main_entries: usize,
    /// Total keys currently tracked in `Ghost` queues.
    pub ghost_entries: usize,
}

/// Sharded L1 `S3-FIFO` compact-array arena.
#[derive(Debug)]
pub struct ShardedS3Fifo {
    shards: Vec<RwLock<S3FifoShard>>,
    max_total_bytes: usize,
    max_total_entries: usize,
    shard_byte_budget: usize,
    shard_entry_budget: usize,
    total_bytes: AtomicUsize,
    total_entries: AtomicUsize,
    admission: L2AdmissionPolicy,
    rng_state: AtomicU64,
}

impl ShardedS3Fifo {
    /// Creates a new [`ShardedS3Fifo`] arena with `num_shards`, dual watermarks (`max_total_bytes`
    /// and `max_total_entries`), and L2 admission policy.
    #[must_use]
    pub fn new(
        num_shards: usize,
        max_total_bytes: usize,
        max_total_entries: usize,
        admission: L2AdmissionPolicy,
    ) -> Self {
        let count = num_shards.max(1);
        let max_bytes = max_total_bytes.max(1024);
        let max_entries = max_total_entries.max(count);
        let shard_byte_budget = (max_bytes / count).max(512);
        let shard_entry_budget = (max_entries / count).max(4);
        let shards = (0..count)
            .map(|_| {
                RwLock::new(S3FifoShard::new(
                    shard_entry_budget * 2,
                    shard_entry_budget * 2,
                ))
            })
            .collect();
        Self {
            shards,
            max_total_bytes: max_bytes,
            max_total_entries: max_entries,
            shard_byte_budget,
            shard_entry_budget,
            total_bytes: AtomicUsize::new(0),
            total_entries: AtomicUsize::new(0),
            admission,
            rng_state: AtomicU64::new(0x517C_C1B7_2722_0A95),
        }
    }

    fn shard_idx_chunk(&self, key: &ChunkKey) -> usize {
        usize::try_from(key.shard_hash() % u64::try_from(self.shards.len()).unwrap_or(1))
            .unwrap_or(0)
    }

    fn shard_idx_meta(&self, key: &CacheKey) -> usize {
        usize::try_from(key.shard_hash() % u64::try_from(self.shards.len()).unwrap_or(1))
            .unwrap_or(0)
    }

    /// Reads [`ObjectMeta`] from L1 under a shared read lock.
    #[must_use]
    pub fn get_meta(&self, key: &CacheKey) -> Option<ObjectMeta> {
        let idx = self.shard_idx_meta(key);
        self.shards[idx].read().meta_map.get(key).cloned()
    }

    /// Inserts or updates [`ObjectMeta`] in L1.
    pub fn put_meta(&self, meta: ObjectMeta) {
        let idx = self.shard_idx_meta(&meta.cache_key);
        let mut shard = self.shards[idx].write();
        let key = meta.cache_key;
        if let Some(existing) = shard.meta_map.get_mut(&key) {
            *existing = meta;
            return;
        }
        while shard.meta_map.len() >= shard.max_meta_entries {
            let Some(oldest) = shard.meta_order.pop_front() else {
                break;
            };
            shard.meta_map.remove(&oldest);
        }
        shard.meta_order.push_back(key);
        shard.meta_map.insert(key, meta);
    }

    /// Reads a cached chunk under a shared read lock (`RwLock::read`).
    ///
    /// When `slot.freq > 0`, this performs **zero write lock** and **zero atomic write**, returning
    /// a zero-copy [`Bytes`] handle. When `slot.freq == 0`, it lazily flips `0 -> 1` via relaxed
    /// `compare_exchange` (bounded in `0..=3`).
    #[must_use]
    pub fn get(&self, key: &ChunkKey) -> Option<Bytes> {
        let idx = self.shard_idx_chunk(key);
        let shard = self.shards[idx].read();
        let &compact = shard.index.get(key)?;
        let slot = &shard.slots[compact.0 as usize];
        let freq = slot.freq.load(Ordering::Relaxed);
        if freq == 0 {
            let _ = slot
                .freq
                .compare_exchange(0, 1, Ordering::Relaxed, Ordering::Relaxed);
        }
        Some(slot.data.clone())
    }

    /// Returns the current lazy access counter (`0..=3`) for `key` if present in L1.
    #[must_use]
    pub fn inspect_freq(&self, key: &ChunkKey) -> Option<u8> {
        let idx = self.shard_idx_chunk(key);
        let shard = self.shards[idx].read();
        let &compact = shard.index.get(key)?;
        Some(shard.slots[compact.0 as usize].freq.load(Ordering::Relaxed))
    }

    /// Returns `true` if `key` currently resides in the `Main` FIFO queue.
    #[must_use]
    pub fn is_in_main(&self, key: &ChunkKey) -> bool {
        let idx = self.shard_idx_chunk(key);
        let shard = self.shards[idx].read();
        let Some(&compact) = shard.index.get(key) else {
            return false;
        };
        shard.slots[compact.0 as usize].queue == QueueKind::Main
    }

    /// Returns `true` if `key` currently resides in the `Small` FIFO queue.
    #[must_use]
    pub fn is_in_small(&self, key: &ChunkKey) -> bool {
        let idx = self.shard_idx_chunk(key);
        let shard = self.shards[idx].read();
        let Some(&compact) = shard.index.get(key) else {
            return false;
        };
        shard.slots[compact.0 as usize].queue == QueueKind::Small
    }

    /// Inserts a chunk into L1 `S3-FIFO`, returning any chunks admitted to L2 `NVMe` by the
    /// admission filter.
    pub fn put(&self, key: ChunkKey, data: Bytes) -> Vec<(ChunkKey, Bytes)> {
        let weight = data.len();
        if weight > self.max_total_bytes {
            return Vec::new();
        }

        let shard_idx = self.shard_idx_chunk(&key);
        let mut admitted = Vec::new();

        {
            let mut shard = self.shards[shard_idx].write();

            if let Some(&existing_idx) = shard.index.get(&key) {
                let (old_weight, old_queue, was_admitted) = {
                    let slot = &mut shard.slots[existing_idx.0 as usize];
                    let prev_w = slot.weight;
                    let q = slot.queue;
                    let adm = slot.admitted_l2;
                    slot.data = data.clone();
                    slot.weight = weight;
                    let cur_f = slot.freq.load(Ordering::Relaxed);
                    slot.freq
                        .store(cur_f.saturating_add(1).min(3), Ordering::Relaxed);
                    (prev_w, q, adm)
                };
                match old_queue {
                    QueueKind::Small => {
                        shard.small_bytes = shard.small_bytes.saturating_sub(old_weight) + weight;
                    }
                    QueueKind::Main => {
                        shard.main_bytes = shard.main_bytes.saturating_sub(old_weight) + weight;
                    }
                    QueueKind::Empty => {}
                }
                if weight >= old_weight {
                    self.total_bytes
                        .fetch_add(weight - old_weight, Ordering::Relaxed);
                } else {
                    self.total_bytes
                        .fetch_sub(old_weight - weight, Ordering::Relaxed);
                }
                if !was_admitted {
                    shard.slots[existing_idx.0 as usize].admitted_l2 = true;
                    admitted.push((key, data));
                }
            } else {
                let in_ghost = shard.ghost_set.remove(&key);
                let queue = if in_ghost {
                    QueueKind::Main
                } else {
                    QueueKind::Small
                };
                let admit_now = in_ghost || self.admission == L2AdmissionPolicy::Always;
                let slot = Slot {
                    key,
                    data: data.clone(),
                    weight,
                    freq: AtomicU8::new(0),
                    queue,
                    admitted_l2: admit_now,
                };
                if admit_now {
                    admitted.push((key, data));
                }
                let compact = shard.alloc_slot(slot);
                shard.index.insert(key, compact);
                shard.entry_count += 1;
                match queue {
                    QueueKind::Small => {
                        shard.small.push_back(compact);
                        shard.small_bytes += weight;
                    }
                    QueueKind::Main => {
                        shard.main.push_back(compact);
                        shard.main_bytes += weight;
                    }
                    QueueKind::Empty => {}
                }
                self.total_bytes.fetch_add(weight, Ordering::Relaxed);
                self.total_entries.fetch_add(1, Ordering::Relaxed);
            }

            // Local shard budget check (10% Small / 90% Main)
            while shard.total_bytes() > self.shard_byte_budget
                || shard.entry_count > self.shard_entry_budget
            {
                let mut promoted = self.evict_one_in_shard(&mut shard);
                admitted.append(&mut promoted);
            }
        }

        // Global dual watermark enforcement via P2C shard eviction
        let mut guard = 0usize;
        while (self.total_bytes.load(Ordering::Relaxed) > self.max_total_bytes
            || self.total_entries.load(Ordering::Relaxed) > self.max_total_entries)
            && guard < 64
        {
            guard += 1;
            let target = self.pick_p2c_shard();
            let mut shard = self.shards[target].write();
            if shard.entry_count == 0 {
                continue;
            }
            let mut promoted = self.evict_one_in_shard(&mut shard);
            admitted.append(&mut promoted);
        }

        admitted
    }

    fn evict_one_in_shard(&self, shard: &mut S3FifoShard) -> Vec<(ChunkKey, Bytes)> {
        let mut promoted = Vec::new();
        let small_byte_limit = (self.shard_byte_budget / 10).max(1);
        let small_entry_limit = (self.shard_entry_budget / 10).max(1);

        loop {
            let prefer_small = !shard.small.is_empty()
                && (shard.small_bytes > small_byte_limit
                    || shard.small.len() > small_entry_limit
                    || shard.main.is_empty());

            if prefer_small {
                let Some(idx) = shard.small.pop_front() else {
                    break;
                };
                let (key, weight, freq, data, was_admitted) = {
                    let s = &shard.slots[idx.0 as usize];
                    (
                        s.key,
                        s.weight,
                        s.freq.load(Ordering::Relaxed),
                        s.data.clone(),
                        s.admitted_l2,
                    )
                };
                if freq > 0 {
                    // Promote from Small -> Main!
                    shard.small_bytes = shard.small_bytes.saturating_sub(weight);
                    shard.main_bytes += weight;
                    {
                        let s = &mut shard.slots[idx.0 as usize];
                        s.queue = QueueKind::Main;
                        s.freq.store(0, Ordering::Relaxed);
                        if !was_admitted {
                            s.admitted_l2 = true;
                            promoted.push((key, data));
                        }
                    }
                    shard.main.push_back(idx);
                    continue;
                }

                // Evict from Small -> Ghost
                shard.small_bytes = shard.small_bytes.saturating_sub(weight);
                shard.entry_count = shard.entry_count.saturating_sub(1);
                shard.index.remove(&key);
                shard.free_slot(idx);
                shard.push_ghost(key);
                self.total_bytes.fetch_sub(weight, Ordering::Relaxed);
                self.total_entries.fetch_sub(1, Ordering::Relaxed);
                break;
            }

            if let Some(idx) = shard.main.pop_front() {
                let freq = shard.slots[idx.0 as usize].freq.load(Ordering::Relaxed);
                if freq > 0 {
                    shard.slots[idx.0 as usize]
                        .freq
                        .store(freq.saturating_sub(1).min(3), Ordering::Relaxed);
                    shard.main.push_back(idx);
                    continue;
                }
                let key = shard.slots[idx.0 as usize].key;
                let weight = shard.slots[idx.0 as usize].weight;
                shard.main_bytes = shard.main_bytes.saturating_sub(weight);
                shard.entry_count = shard.entry_count.saturating_sub(1);
                shard.index.remove(&key);
                shard.free_slot(idx);
                self.total_bytes.fetch_sub(weight, Ordering::Relaxed);
                self.total_entries.fetch_sub(1, Ordering::Relaxed);
                break;
            }

            break;
        }
        promoted
    }

    fn pick_p2c_shard(&self) -> usize {
        let len = self.shards.len();
        if len <= 1 {
            return 0;
        }
        let a = usize::try_from(self.next_rand() % u64::try_from(len).unwrap_or(1)).unwrap_or(0);
        let mut b =
            usize::try_from(self.next_rand() % u64::try_from(len).unwrap_or(1)).unwrap_or(0);
        if a == b {
            b = (a + 1) % len;
        }
        let score_a = {
            let s = self.shards[a].read();
            s.total_bytes().max(s.entry_count.saturating_mul(1024))
        };
        let score_b = {
            let s = self.shards[b].read();
            s.total_bytes().max(s.entry_count.saturating_mul(1024))
        };
        if score_a >= score_b { a } else { b }
    }

    fn next_rand(&self) -> u64 {
        // xorshift64* via fetch_update
        let mut cur = self.rng_state.load(Ordering::Relaxed);
        loop {
            let mut x = cur;
            x ^= x >> 12;
            x ^= x << 25;
            x ^= x >> 27;
            let next = x.wrapping_mul(0x2545_F491_4F6C_DD1D);
            match self.rng_state.compare_exchange_weak(
                cur,
                next,
                Ordering::Relaxed,
                Ordering::Relaxed,
            ) {
                Ok(_) => return next,
                Err(actual) => cur = actual,
            }
        }
    }

    /// Clears all cached chunks, metadata, and ghost entries across every L1 shard.
    pub fn clear(&self) {
        for s in &self.shards {
            let mut guard = s.write();
            guard.slots.clear();
            guard.free_list.clear();
            guard.index.clear();
            guard.small.clear();
            guard.main.clear();
            guard.ghost.clear();
            guard.ghost_set.clear();
            guard.small_bytes = 0;
            guard.main_bytes = 0;
            guard.entry_count = 0;
            guard.meta_map.clear();
            guard.meta_order.clear();
        }
        self.total_bytes.store(0, Ordering::Relaxed);
        self.total_entries.store(0, Ordering::Relaxed);
    }

    /// Returns a snapshot of current L1 occupancy statistics.
    #[must_use]
    pub fn stats(&self) -> L1Stats {
        let mut st = L1Stats::default();
        for s in &self.shards {
            let guard = s.read();
            st.bytes_used += guard.total_bytes();
            st.entries += guard.entry_count;
            st.small_entries += guard.small.len();
            st.main_entries += guard.main.len();
            st.ghost_entries += guard.ghost.len();
        }
        st
    }
}

#[cfg(test)]
mod tests {
    use crate::key::{CacheKey, PrimaryKey, VarianceKey};

    use super::*;

    fn chunk_key(i: u64) -> ChunkKey {
        let pk = PrimaryKey::compute("site", "GET", "https", "example.com", &format!("/obj/{i}"));
        ChunkKey::new(CacheKey::new(pk, VarianceKey::NONE), 0)
    }

    #[test]
    fn s3fifo_scan_resistance_and_ghost_promotion() {
        // 1 shard, 100 entries budget (10 Small, 90 Main)
        let arena = ShardedS3Fifo::new(1, 1024 * 1024, 100, L2AdmissionPolicy::S3FifoFilter);

        // Insert 20 hot items and hit each once -> freq=1 so they promote to Main
        for i in 0u64..20 {
            let k = chunk_key(i);
            let admitted = arena.put(k, Bytes::from(vec![b'H'; 256]));
            assert!(
                admitted.is_empty(),
                "first insert into Small must not admit to L2"
            );
            assert_eq!(arena.get(&k).unwrap().len(), 256);
            assert_eq!(arena.inspect_freq(&k), Some(1));
            // Second read hit sees freq > 0 -> zero atomic write, returns data cleanly
            assert_eq!(arena.get(&k).unwrap().len(), 256);
            assert_eq!(arena.inspect_freq(&k), Some(1));
        }

        // Flood with 200 one-hit scan items (never read again!)
        let mut scan_admitted = 0usize;
        for i in 1000u64..1200 {
            let k = chunk_key(i);
            let admitted = arena.put(k, Bytes::from(vec![b'S'; 256]));
            scan_admitted += admitted.iter().filter(|(ak, _)| *ak == k).count();
        }
        // Scan items must NOT be admitted to L2 NVMe!
        assert_eq!(scan_admitted, 0);

        // Hot items were promoted to Main and survived the 200-item scan flood!
        let mut survived = 0usize;
        for i in 0u64..20 {
            if arena.get(&chunk_key(i)).is_some() {
                survived += 1;
            }
        }
        assert!(
            survived >= 18,
            "hot items should survive scan flood (survived={survived})"
        );
    }

    #[test]
    fn p2c_shard_eviction_and_read_lock_concurrency() {
        let arena = ShardedS3Fifo::new(8, 16 * 1024, 64, L2AdmissionPolicy::S3FifoFilter);
        for i in 0u64..80 {
            let _ = arena.put(chunk_key(i), Bytes::from(vec![b'X'; 512]));
        }
        let st = arena.stats();
        assert!(st.bytes_used <= 16 * 1024);
        assert!(st.entries <= 64);

        // Verify shared read-lock hit works when freq > 0 without write lock
        let k = chunk_key(79);
        assert!(arena.get(&k).is_some());
        assert_eq!(arena.inspect_freq(&k), Some(1));
        let idx = arena.shard_idx_chunk(&k);
        let _read_guard = arena.shards[idx].read();
        // If `get` attempted a write lock, this would deadlock!
        assert!(arena.get(&k).is_some());
    }
}
