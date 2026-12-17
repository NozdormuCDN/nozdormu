//! Per-`ChunkKey` singleflight `CacheLock` with `WritePermit` `Drop` `Dangling` self-healing and
//! `tokio::sync::watch` header-ready streaming with cursor-isolated concurrent readers.

use std::collections::HashMap;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use bytes::Bytes;
use parking_lot::{Mutex, RwLock};
use tokio::sync::watch;

use crate::key::ChunkKey;
use crate::meta::ObjectMeta;

/// Terminal or intermediate state of an in-flight chunk fill.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FlightState {
    /// Waiting for upstream headers / first chunk frame.
    Pending,
    /// Headers received and frames may be streaming.
    Streaming,
    /// Chunk body completed cleanly.
    Completed,
    /// Upstream response proved uncacheable; waiters should bypass cache directly.
    UncacheableBypass,
    /// Upstream request failed; waiters may attempt `SIE` fallback or return error.
    Failed,
    /// Writer dropped its [`WritePermit`] without committing (`Dangling` self-healing trigger).
    Dangling,
}

#[derive(Debug)]
struct ChunkFrames {
    meta: Option<Arc<ObjectMeta>>,
    frames: Vec<Bytes>,
    state: FlightState,
}

#[derive(Debug)]
struct ChunkFlight {
    id: u64,
    cache_epoch: u64,
    t1_purge_seq: u64,
    inner: RwLock<ChunkFrames>,
    tx: watch::Sender<u64>,
}

/// Outcome of calling [`ChunkLockTable::acquire`].
#[derive(Debug)]
pub enum LockOutcome {
    /// Caller won the singleflight lock and must drive the upstream fill or release cleanly.
    Write(WritePermit),
    /// Another task is already filling this chunk; follow via `watch` streaming cursor.
    Wait(ReadWatcher),
}

/// Sharded per-`ChunkKey` singleflight lock table.
#[derive(Debug, Clone)]
pub struct ChunkLockTable {
    inner: Arc<LockTableInner>,
}

#[derive(Debug)]
struct LockTableInner {
    shards: Vec<Mutex<HashMap<ChunkKey, Arc<ChunkFlight>>>>,
    next_id: AtomicU64,
}

impl ChunkLockTable {
    /// Creates a new [`ChunkLockTable`] with `num_shards` lock shards.
    #[must_use]
    pub fn new(num_shards: usize) -> Self {
        let count = num_shards.max(1);
        let shards = (0..count).map(|_| Mutex::new(HashMap::new())).collect();
        Self {
            inner: Arc::new(LockTableInner {
                shards,
                next_id: AtomicU64::new(1),
            }),
        }
    }

    fn shard_idx(&self, key: &ChunkKey) -> usize {
        usize::try_from(key.shard_hash() % u64::try_from(self.inner.shards.len()).unwrap_or(1))
            .unwrap_or(0)
    }

    /// Acquires either a [`WritePermit`] (if no flight is active for `key`) or a [`ReadWatcher`]
    /// attached to the active flight.
    #[must_use]
    pub fn acquire(&self, key: ChunkKey) -> LockOutcome {
        self.acquire_epoch_scoped(key, 0, 0, |_, _| false)
    }

    /// Acquires either a [`WritePermit`] or a [`ReadWatcher`] bound to `(cache_epoch, t1_purge_seq)`
    /// at `T1` (`D2.1` `CE-02`/`CE-03`).
    ///
    /// Existing flights from an earlier `cache_epoch` or invalidated by a subsequent Purge
    /// (`is_stale_flight(existing_epoch, existing_t1_seq) == true`) are detached from the active
    /// lock map so new requests NEVER join an old-epoch or post-Purge `ReadWatcher`, while
    /// existing subscribers of the old flight finish naturally.
    #[must_use]
    pub fn acquire_epoch_scoped(
        &self,
        key: ChunkKey,
        cache_epoch: u64,
        t1_purge_seq: u64,
        is_stale_flight: impl FnOnce(u64, u64) -> bool,
    ) -> LockOutcome {
        let shard_idx = self.shard_idx(&key);
        let mut map = self.inner.shards[shard_idx].lock();
        if let Some(existing) = map.get(&key) {
            if existing.cache_epoch == cache_epoch
                && !is_stale_flight(existing.cache_epoch, existing.t1_purge_seq)
            {
                let rx = existing.tx.subscribe();
                return LockOutcome::Wait(ReadWatcher {
                    flight: Arc::clone(existing),
                    rx,
                    cursor: 0,
                });
            }
            // Detach stale old-epoch or post-Purge flight so new requests start a clean flight
            // while existing subscribers finish their original stream cleanly.
            map.remove(&key);
        }

        let id = self.inner.next_id.fetch_add(1, Ordering::Relaxed);
        let (tx, _rx) = watch::channel(0u64);
        let flight = Arc::new(ChunkFlight {
            id,
            cache_epoch,
            t1_purge_seq,
            inner: RwLock::new(ChunkFrames {
                meta: None,
                frames: Vec::new(),
                state: FlightState::Pending,
            }),
            tx,
        });
        map.insert(key, Arc::clone(&flight));

        LockOutcome::Write(WritePermit {
            key,
            shard_idx,
            table: Arc::clone(&self.inner),
            flight,
            committed: false,
        })
    }
}

impl LockTableInner {
    fn remove_if_match(&self, shard_idx: usize, key: &ChunkKey, flight_id: u64) {
        let mut map = self.shards[shard_idx].lock();
        if map.get(key).is_some_and(|f| f.id == flight_id) {
            map.remove(key);
        }
    }
}

/// Exclusive write permit for a single [`ChunkKey`].
///
/// If dropped without calling [`WritePermit::finish`], [`WritePermit::abort_uncacheable`], or
/// [`WritePermit::fail`], `Drop` automatically removes the lock entry and broadcasts
/// [`FlightState::Dangling`] so waiting readers self-heal immediately.
#[derive(Debug)]
pub struct WritePermit {
    key: ChunkKey,
    shard_idx: usize,
    table: Arc<LockTableInner>,
    flight: Arc<ChunkFlight>,
    committed: bool,
}

impl WritePermit {
    /// Publishes response headers (`ObjectMeta`) immediately upon receipt from upstream, waking
    /// waiting readers before the body stream finishes.
    pub fn publish_headers(&self, meta: Arc<ObjectMeta>) {
        {
            let mut inner = self.flight.inner.write();
            inner.meta = Some(meta);
            if inner.state == FlightState::Pending {
                inner.state = FlightState::Streaming;
            }
        }
        self.flight.tx.send_modify(|v| *v = v.wrapping_add(1));
    }

    /// Appends a [`Bytes`] body frame to the chunk stream and notifies all waiting readers.
    pub fn push_frame(&self, frame: Bytes) {
        if frame.is_empty() {
            return;
        }
        {
            let mut inner = self.flight.inner.write();
            inner.frames.push(frame);
            if inner.state == FlightState::Pending {
                inner.state = FlightState::Streaming;
            }
        }
        self.flight.tx.send_modify(|v| *v = v.wrapping_add(1));
    }

    /// Marks the chunk flight completed cleanly and releases the lock slot.
    pub fn finish(mut self, final_meta: Option<Arc<ObjectMeta>>) {
        self.committed = true;
        self.table
            .remove_if_match(self.shard_idx, &self.key, self.flight.id);
        {
            let mut inner = self.flight.inner.write();
            if let Some(m) = final_meta {
                inner.meta = Some(m);
            }
            inner.state = FlightState::Completed;
        }
        self.flight.tx.send_modify(|v| *v = v.wrapping_add(1));
    }

    /// Marks the response uncacheable (`no-store`/`private`/`Set-Cookie`) so waiters bypass cache
    /// directly without queueing.
    pub fn abort_uncacheable(mut self) {
        self.committed = true;
        self.table
            .remove_if_match(self.shard_idx, &self.key, self.flight.id);
        {
            let mut inner = self.flight.inner.write();
            inner.state = FlightState::UncacheableBypass;
        }
        self.flight.tx.send_modify(|v| *v = v.wrapping_add(1));
    }

    /// Marks the upstream request failed so waiters can handle error / `SIE`.
    pub fn fail(mut self) {
        self.committed = true;
        self.table
            .remove_if_match(self.shard_idx, &self.key, self.flight.id);
        {
            let mut inner = self.flight.inner.write();
            inner.state = FlightState::Failed;
        }
        self.flight.tx.send_modify(|v| *v = v.wrapping_add(1));
    }
}

impl Drop for WritePermit {
    fn drop(&mut self) {
        if !self.committed {
            self.table
                .remove_if_match(self.shard_idx, &self.key, self.flight.id);
            {
                let mut inner = self.flight.inner.write();
                inner.state = FlightState::Dangling;
            }
            self.flight.tx.send_modify(|v| *v = v.wrapping_add(1));
        }
    }
}

/// Snapshot returned when waiting for response headers on a [`ReadWatcher`].
#[derive(Debug)]
pub enum HeaderWaitOutcome {
    /// Response headers are ready; caller may start streaming immediately.
    Ready(Arc<ObjectMeta>),
    /// Writer determined the response is uncacheable; bypass cache directly.
    UncacheableBypass,
    /// Writer failed upstream fetch.
    Failed,
    /// Writer dropped without committing (`Dangling`); caller should re-acquire the lock.
    Dangling,
}

/// Incremental batch of body frames returned by [`ReadWatcher::next_frames`].
#[derive(Debug)]
pub enum FrameBatch {
    /// Zero-copy [`Bytes`] frames emitted since this reader's previous cursor position.
    Frames {
        /// New frames to yield downstream.
        frames: Vec<Bytes>,
        /// True when the chunk stream reached EOF cleanly.
        eof: bool,
    },
    /// Writer failed mid-stream.
    Failed,
    /// Writer dropped mid-stream (`Dangling`); caller may retry/heal.
    Dangling,
}

/// Independent cursor-isolated reader attached to an active chunk flight's `watch` channel.
#[derive(Debug)]
pub struct ReadWatcher {
    flight: Arc<ChunkFlight>,
    rx: watch::Receiver<u64>,
    cursor: usize,
}

impl ReadWatcher {
    /// Waits until response headers (`ObjectMeta`) are published or a terminal state is reached.
    pub async fn wait_headers(&mut self) -> HeaderWaitOutcome {
        loop {
            {
                let inner = self.flight.inner.read();
                match inner.state {
                    FlightState::Dangling => return HeaderWaitOutcome::Dangling,
                    FlightState::UncacheableBypass => return HeaderWaitOutcome::UncacheableBypass,
                    FlightState::Failed => return HeaderWaitOutcome::Failed,
                    FlightState::Streaming | FlightState::Completed => {
                        if let Some(meta) = &inner.meta {
                            return HeaderWaitOutcome::Ready(Arc::clone(meta));
                        }
                        if inner.state == FlightState::Completed {
                            return HeaderWaitOutcome::Failed;
                        }
                    }
                    FlightState::Pending => {}
                }
            }
            if self.rx.changed().await.is_err() {
                let inner = self.flight.inner.read();
                return match inner.state {
                    FlightState::UncacheableBypass => HeaderWaitOutcome::UncacheableBypass,
                    FlightState::Failed => HeaderWaitOutcome::Failed,
                    FlightState::Streaming | FlightState::Completed => inner
                        .meta
                        .as_ref()
                        .map_or(HeaderWaitOutcome::Dangling, |m| {
                            HeaderWaitOutcome::Ready(Arc::clone(m))
                        }),
                    FlightState::Pending | FlightState::Dangling => HeaderWaitOutcome::Dangling,
                };
            }
        }
    }

    /// Waits for and returns the next unseen [`Bytes`] frames from this reader's independent
    /// cursor.
    pub async fn next_frames(&mut self) -> FrameBatch {
        loop {
            {
                let inner = self.flight.inner.read();
                if self.cursor < inner.frames.len() {
                    let frames = inner.frames[self.cursor..].to_vec();
                    self.cursor = inner.frames.len();
                    let eof = inner.state == FlightState::Completed;
                    return FrameBatch::Frames { frames, eof };
                }
                match inner.state {
                    FlightState::Completed => {
                        return FrameBatch::Frames {
                            frames: Vec::new(),
                            eof: true,
                        };
                    }
                    FlightState::Dangling => return FrameBatch::Dangling,
                    FlightState::Failed | FlightState::UncacheableBypass => {
                        return FrameBatch::Failed;
                    }
                    FlightState::Pending | FlightState::Streaming => {}
                }
            }
            if self.rx.changed().await.is_err() {
                let inner = self.flight.inner.read();
                if self.cursor < inner.frames.len() {
                    let frames = inner.frames[self.cursor..].to_vec();
                    self.cursor = inner.frames.len();
                    let eof = inner.state == FlightState::Completed;
                    return FrameBatch::Frames { frames, eof };
                }
                return match inner.state {
                    FlightState::Completed => FrameBatch::Frames {
                        frames: Vec::new(),
                        eof: true,
                    },
                    FlightState::Failed | FlightState::UncacheableBypass => FrameBatch::Failed,
                    FlightState::Pending | FlightState::Streaming | FlightState::Dangling => {
                        FrameBatch::Dangling
                    }
                };
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use crate::key::{CacheKey, PrimaryKey, VarianceKey};
    use crate::meta::DEFAULT_CHUNK_SIZE;

    use super::*;

    fn sample_meta(key: CacheKey) -> Arc<ObjectMeta> {
        Arc::new(ObjectMeta {
            cache_key: key,
            site_id: "site-1".to_owned(),
            url_key: "/file".to_owned(),
            status: 200,
            headers: vec![(
                "content-type".to_owned(),
                "application/octet-stream".to_owned(),
            )],
            etag: None,
            last_modified: None,
            cache_tags: Vec::new(),
            vary_headers: Vec::new(),
            content_length: Some(11),
            created_at_ms: 1000,
            created_seq: 1,
            prior_purges: Vec::new(),
            expires_at_ms: 61_000,
            swr_until_ms: 61_000,
            sie_until_ms: 61_000,
            chunk_size: u32::try_from(DEFAULT_CHUNK_SIZE).unwrap_or(1_048_576),
            total_chunks: Some(1),
            chunk_bitmap: vec![1],
            cache_epoch: 0,
        })
    }

    #[tokio::test]
    async fn dangling_write_permit_self_heals_waiting_readers() {
        let table = Arc::new(ChunkLockTable::new(8));
        let ck = CacheKey::new(
            PrimaryKey::compute("s", "GET", "https", "example.com", "/heal"),
            VarianceKey::NONE,
        );
        let chunk_key = ChunkKey::new(ck, 0);

        let LockOutcome::Write(permit) = table.acquire(chunk_key) else {
            panic!("expected write permit");
        };

        let table2 = Arc::clone(&table);
        let waiter_task = tokio::spawn(async move {
            let LockOutcome::Wait(mut watcher) = table2.acquire(chunk_key) else {
                panic!("expected wait");
            };
            assert!(matches!(
                watcher.wait_headers().await,
                HeaderWaitOutcome::Dangling
            ));

            // Re-acquire after Dangling self-heal
            match table2.acquire(chunk_key) {
                LockOutcome::Write(healed_permit) => {
                    let meta = sample_meta(ck);
                    healed_permit.publish_headers(Arc::clone(&meta));
                    healed_permit.push_frame(Bytes::from_static(b"hello-world"));
                    healed_permit.finish(Some(meta));
                    "healed"
                }
                LockOutcome::Wait(_) => "waited",
            }
        });

        tokio::time::sleep(Duration::from_millis(20)).await;
        // Drop permit without committing -> triggers Dangling
        drop(permit);

        assert_eq!(waiter_task.await.unwrap(), "healed");
    }

    #[tokio::test]
    async fn header_ready_watch_and_cursor_isolated_streaming() {
        let table = Arc::new(ChunkLockTable::new(8));
        let ck = CacheKey::new(
            PrimaryKey::compute("s", "GET", "https", "example.com", "/stream"),
            VarianceKey::NONE,
        );
        let chunk_key = ChunkKey::new(ck, 0);

        let LockOutcome::Write(permit) = table.acquire(chunk_key) else {
            panic!("expected write permit");
        };

        let mut fast_watcher = match table.acquire(chunk_key) {
            LockOutcome::Wait(w) => w,
            LockOutcome::Write(_) => panic!("expected wait"),
        };
        let mut slow_watcher = match table.acquire(chunk_key) {
            LockOutcome::Wait(w) => w,
            LockOutcome::Write(_) => panic!("expected wait"),
        };

        let meta = sample_meta(ck);
        permit.publish_headers(Arc::clone(&meta));

        // Headers are available immediately before any body frame is pushed!
        assert!(matches!(
            fast_watcher.wait_headers().await,
            HeaderWaitOutcome::Ready(_)
        ));
        assert!(matches!(
            slow_watcher.wait_headers().await,
            HeaderWaitOutcome::Ready(_)
        ));

        permit.push_frame(Bytes::from_static(b"part1-"));
        let fast_task = tokio::spawn(async move {
            let mut out = Vec::new();
            loop {
                match fast_watcher.next_frames().await {
                    FrameBatch::Frames { frames, eof } => {
                        for f in frames {
                            out.extend_from_slice(&f);
                        }
                        if eof {
                            break;
                        }
                    }
                    _ => panic!("unexpected failure"),
                }
            }
            out
        });

        tokio::time::sleep(Duration::from_millis(20)).await;
        permit.push_frame(Bytes::from_static(b"part2"));
        permit.finish(Some(meta));

        // Slow watcher starts reading frames after writer already finished
        let mut slow_out = Vec::new();
        loop {
            match slow_watcher.next_frames().await {
                FrameBatch::Frames { frames, eof } => {
                    for f in frames {
                        slow_out.extend_from_slice(&f);
                    }
                    if eof {
                        break;
                    }
                }
                _ => panic!("unexpected failure"),
            }
        }

        let fast_out = fast_task.await.unwrap();
        assert_eq!(fast_out, b"part1-part2");
        assert_eq!(slow_out, b"part1-part2");
    }
}
