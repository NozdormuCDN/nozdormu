//! Inline zero-channel, reusable-buffer HTTP/1.1 upstream transport with a two-tier
//! (worker-local L1 + global cross-reactor L2) global-bounded connection pool.
//!
//! Avoids spawning a background `hyper::client::conn::http1` driver task and eliminates the
//! per-request dispatch/oneshot/`Incoming` channel hops on plain-TCP reverse-proxy requests while
//! strictly bounding simultaneous connections per endpoint across all worker threads.

use std::cell::RefCell;
use std::collections::VecDeque;
use std::io::{self, IoSlice};
use std::pin::Pin;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Weak};
use std::task::{Context, Poll};
use std::time::{Duration, Instant};

use bytes::{Buf as _, Bytes, BytesMut};
use http::header::{CONNECTION, CONTENT_LENGTH, HeaderName, HeaderValue, TRANSFER_ENCODING};
use http::{Method, Request, Response, StatusCode, Version};
use http_body_util::BodyExt as _;
use hyper::body::{Body, Frame, SizeHint};
use parking_lot::Mutex;
use rustc_hash::FxHashMap;
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
use tokio::net::TcpStream;
use tokio::sync::{Notify, OwnedSemaphorePermit, Semaphore};

use crate::body::{BoxBody, EdgeBody};
use crate::error::UpstreamError;
use crate::pool::EndpointState;

const INITIAL_BUF_CAP: usize = 16 * 1024;
const MAX_RETAINED_BUF_CAP: usize = 256 * 1024;
const MAX_HEADER_BYTES: usize = 64 * 1024;
const MAX_TRAILER_BYTES: usize = 64 * 1024;
const MAX_LOCAL_IDLE_PER_EP: usize = 8;
const L1_MIN_GLOBAL_CAP: usize = 64;
const IDLE_LIVENESS_THRESHOLD: Duration = Duration::from_millis(200);
const PRUNE_INTERVAL: u32 = 256;

/// Global monotonic epoch bumped whenever an upstream endpoint is removed during diff reconcile
/// so idle worker threads promptly drop dead `Weak<EndpointState>` pool buckets.
static ENDPOINT_GC_EPOCH: AtomicU64 = AtomicU64::new(0);

/// Signals all worker threads that one or more endpoints were removed and dead local pool
/// buckets should be swept promptly.
pub fn bump_endpoint_gc_epoch() {
    ENDPOINT_GC_EPOCH.fetch_add(1, Ordering::Release);
}

/// Returns the current global endpoint garbage-collection epoch.
#[must_use]
pub fn current_endpoint_gc_epoch() -> u64 {
    ENDPOINT_GC_EPOCH.load(Ordering::Acquire)
}

/// Default maximum simultaneous direct HTTP/1.1 upstream connections per endpoint across all
/// worker threads.
pub const DEFAULT_MAX_CONNS_PER_ENDPOINT: usize = 256;

/// Default soft per-connection outbound request-body byte limit (`2 GiB`) before recycling an
/// idle upstream connection cleanly after a response completes.
pub const DEFAULT_MAX_CONN_BODY_BYTES: u64 = 2 * 1024 * 1024 * 1024;

/// Configuration limits for the two-tier global-bounded direct HTTP/1.1 upstream pool.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DirectH1PoolLimits {
    /// Maximum simultaneous open TCP connections per endpoint across all workers.
    pub max_conns_per_endpoint: usize,
    /// Soft outbound request-body byte budget per connection before graceful recycle.
    pub max_conn_body_bytes: u64,
}

impl Default for DirectH1PoolLimits {
    fn default() -> Self {
        Self {
            max_conns_per_endpoint: DEFAULT_MAX_CONNS_PER_ENDPOINT,
            max_conn_body_bytes: DEFAULT_MAX_CONN_BODY_BYTES,
        }
    }
}

impl DirectH1PoolLimits {
    /// Returns the production default global limits for the direct HTTP/1.1 upstream pool.
    #[must_use]
    pub const fn production_defaults() -> Self {
        Self {
            max_conns_per_endpoint: DEFAULT_MAX_CONNS_PER_ENDPOINT,
            max_conn_body_bytes: DEFAULT_MAX_CONN_BODY_BYTES,
        }
    }
}

/// Cross-reactor global connection bound and L2 idle pool owned by an [`EndpointState`].
pub(crate) struct DirectH1GlobalPool {
    max_conns: usize,
    max_conn_body_bytes: u64,
    conns_sem: Arc<Semaphore>,
    waiters: AtomicUsize,
    idle_l2: Mutex<Vec<DetachedH1Conn>>,
    idle_notify: Notify,
}

impl std::fmt::Debug for DirectH1GlobalPool {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("DirectH1GlobalPool")
            .field("max_conns", &self.max_conns)
            .field("max_conn_body_bytes", &self.max_conn_body_bytes)
            .field("available_permits", &self.conns_sem.available_permits())
            .field("waiters", &self.waiters.load(Ordering::Relaxed))
            .field("idle_l2_len", &self.idle_l2.lock().len())
            .finish_non_exhaustive()
    }
}

impl DirectH1GlobalPool {
    pub(crate) fn new(limits: DirectH1PoolLimits) -> Self {
        let max_conns = limits.max_conns_per_endpoint.max(1);
        Self {
            max_conns,
            max_conn_body_bytes: limits.max_conn_body_bytes.max(1),
            conns_sem: Arc::new(Semaphore::new(max_conns)),
            waiters: AtomicUsize::new(0),
            idle_l2: Mutex::new(Vec::with_capacity(max_conns.min(64))),
            idle_notify: Notify::new(),
        }
    }

    #[inline]
    fn is_high_pressure(&self) -> bool {
        self.max_conns < L1_MIN_GLOBAL_CAP
            || self.waiters.load(Ordering::Relaxed) > 0
            || self.conns_sem.available_permits() <= (self.max_conns / 2)
    }

    #[inline]
    fn pop_l2(&self) -> Option<DetachedH1Conn> {
        let mut guard = self.idle_l2.lock();
        guard.pop()
    }

    #[inline]
    fn push_l2(&self, conn: DetachedH1Conn) {
        {
            let mut guard = self.idle_l2.lock();
            guard.push(conn);
        }
        self.idle_notify.notify_one();
    }

    fn push_l2_batch(&self, batch: Vec<DetachedH1Conn>) {
        if batch.is_empty() {
            return;
        }
        let count = batch.len();
        {
            let mut guard = self.idle_l2.lock();
            guard.extend(batch);
        }
        if count == 1 {
            self.idle_notify.notify_one();
        } else {
            self.idle_notify.notify_waiters();
        }
    }
}

struct WaiterGuard<'a>(&'a AtomicUsize);

impl<'a> WaiterGuard<'a> {
    fn enter(counter: &'a AtomicUsize) -> Self {
        counter.fetch_add(1, Ordering::Relaxed);
        Self(counter)
    }
}

impl Drop for WaiterGuard<'_> {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::Relaxed);
    }
}

pub(crate) struct DetachedH1Conn {
    std_stream: std::net::TcpStream,
    read_buf: BytesMut,
    write_buf: BytesMut,
    endpoint_id: u64,
    weak_ep: Weak<EndpointState>,
    returned_at: Instant,
    body_bytes_sent: u64,
    permit: OwnedSemaphorePermit,
}

impl DetachedH1Conn {
    fn into_direct(self, rt_id: tokio::runtime::Id) -> Option<DirectH1Conn> {
        let stream = TcpStream::from_std(self.std_stream).ok()?;
        Some(DirectH1Conn {
            stream,
            read_buf: self.read_buf,
            write_buf: self.write_buf,
            runtime_id: rt_id,
            endpoint_id: self.endpoint_id,
            weak_ep: self.weak_ep,
            returned_at: self.returned_at,
            body_bytes_sent: self.body_bytes_sent,
            permit: self.permit,
        })
    }
}

pub(crate) struct DirectH1Conn {
    stream: TcpStream,
    read_buf: BytesMut,
    write_buf: BytesMut,
    runtime_id: tokio::runtime::Id,
    endpoint_id: u64,
    weak_ep: Weak<EndpointState>,
    returned_at: Instant,
    body_bytes_sent: u64,
    permit: OwnedSemaphorePermit,
}

impl DirectH1Conn {
    fn into_detached(self) -> Option<DetachedH1Conn> {
        let std_stream = self.stream.into_std().ok()?;
        let _ = std_stream.set_nonblocking(true);
        Some(DetachedH1Conn {
            std_stream,
            read_buf: self.read_buf,
            write_buf: self.write_buf,
            endpoint_id: self.endpoint_id,
            weak_ep: self.weak_ep,
            returned_at: self.returned_at,
            body_bytes_sent: self.body_bytes_sent,
            permit: self.permit,
        })
    }
}

fn prepare_conn_for_pool(conn: &mut DirectH1Conn) {
    if conn.read_buf.capacity() > MAX_RETAINED_BUF_CAP {
        conn.read_buf = BytesMut::with_capacity(INITIAL_BUF_CAP);
    }
    if conn.write_buf.capacity() > MAX_RETAINED_BUF_CAP {
        conn.write_buf = BytesMut::with_capacity(INITIAL_BUF_CAP);
    }
    conn.returned_at = Instant::now();
}

struct EndpointBucket {
    weak_ep: Weak<EndpointState>,
    conns: Vec<DirectH1Conn>,
}

#[derive(Default)]
struct LocalH1Pool {
    runtime_id: Option<tokio::runtime::Id>,
    buckets: FxHashMap<u64, EndpointBucket>,
    ops: u32,
    last_gc_epoch: u64,
}

impl LocalH1Pool {
    fn sync_runtime(&mut self, cur_rt: tokio::runtime::Id) {
        if self.runtime_id != Some(cur_rt) {
            self.buckets.clear();
            self.runtime_id = Some(cur_rt);
            self.last_gc_epoch = current_endpoint_gc_epoch();
        }
    }

    fn sweep_dead(&mut self) {
        self.last_gc_epoch = current_endpoint_gc_epoch();
        self.buckets
            .retain(|_, bucket| bucket.weak_ep.strong_count() > 0 && !bucket.conns.is_empty());
    }

    fn maybe_prune(&mut self) {
        self.ops = self.ops.wrapping_add(1);
        let cur_gc = current_endpoint_gc_epoch();
        if cur_gc != self.last_gc_epoch || self.ops.is_multiple_of(PRUNE_INTERVAL) {
            self.last_gc_epoch = cur_gc;
            self.buckets
                .retain(|_, bucket| bucket.weak_ep.strong_count() > 0 && !bucket.conns.is_empty());
        }
    }

    fn pop(&mut self, cur_rt: tokio::runtime::Id, endpoint_id: u64) -> Option<DirectH1Conn> {
        self.sync_runtime(cur_rt);
        self.maybe_prune();
        self.buckets.get_mut(&endpoint_id)?.conns.pop()
    }

    fn drain_endpoint(
        &mut self,
        cur_rt: tokio::runtime::Id,
        endpoint_id: u64,
    ) -> Vec<DirectH1Conn> {
        self.sync_runtime(cur_rt);
        self.buckets
            .remove(&endpoint_id)
            .map(|b| b.conns)
            .unwrap_or_default()
    }

    fn push(&mut self, mut conn: DirectH1Conn) -> Option<DirectH1Conn> {
        let Ok(handle) = tokio::runtime::Handle::try_current() else {
            return Some(conn);
        };
        let cur_rt = handle.id();
        if conn.runtime_id != cur_rt {
            return Some(conn);
        }
        self.sync_runtime(cur_rt);
        prepare_conn_for_pool(&mut conn);
        let ep_id = conn.endpoint_id;
        let bucket = self.buckets.entry(ep_id).or_insert_with(|| EndpointBucket {
            weak_ep: Weak::clone(&conn.weak_ep),
            conns: Vec::with_capacity(MAX_LOCAL_IDLE_PER_EP),
        });
        if bucket.conns.len() < MAX_LOCAL_IDLE_PER_EP {
            bucket.conns.push(conn);
            None
        } else {
            Some(conn)
        }
    }

    fn clear(&mut self) {
        self.buckets.clear();
        self.runtime_id = None;
    }
}

thread_local! {
    static LOCAL_H1_POOL: RefCell<LocalH1Pool> = RefCell::new(LocalH1Pool::default());
}

/// Drops all idle direct HTTP/1.1 upstream connections cached on the current thread.
///
/// Called by dedicated `current_thread` I/O worker threads before their Tokio runtime shuts down.
pub fn clear_thread_local_h1_pool() {
    LOCAL_H1_POOL.with(|cell| cell.borrow_mut().clear());
}

/// Immediately drops cached buckets belonging to removed endpoints on the current thread.
///
/// Safe to invoke periodically from low-traffic I/O worker threads so terminated Kubernetes Pods
/// never leave stale TCP FDs pinned inside thread-local pools.
pub fn sweep_dead_local_h1_endpoints() {
    LOCAL_H1_POOL.with(|cell| cell.borrow_mut().sweep_dead());
}

fn pop_local_conn(rt_id: tokio::runtime::Id, endpoint_id: u64) -> Option<DirectH1Conn> {
    LOCAL_H1_POOL.with(|cell| cell.borrow_mut().pop(rt_id, endpoint_id))
}

fn drain_local_endpoint(rt_id: tokio::runtime::Id, endpoint_id: u64) -> Vec<DirectH1Conn> {
    LOCAL_H1_POOL.with(|cell| cell.borrow_mut().drain_endpoint(rt_id, endpoint_id))
}

fn push_local_conn(conn: DirectH1Conn) -> Option<DirectH1Conn> {
    LOCAL_H1_POOL.with(|cell| cell.borrow_mut().push(conn))
}

fn return_conn_to_pool(conn: DirectH1Conn) {
    let Some(ep) = conn.weak_ep.upgrade() else {
        // Endpoint dropped; closing `conn` drops permit cleanly.
        return;
    };
    let global = &ep.direct_pool;

    if !conn.read_buf.is_empty() || conn.body_bytes_sent >= global.max_conn_body_bytes {
        // Close dirty or soft-aged connection immediately, releasing its semaphore permit.
        drop(conn);
        global.idle_notify.notify_one();
        return;
    }

    let rt_id = conn.runtime_id;
    let cur_rt = tokio::runtime::Handle::try_current().ok().map(|h| h.id());
    if cur_rt == Some(rt_id) && !global.is_high_pressure() {
        if let Some(overflow) = push_local_conn(conn)
            && let Some(detached) = overflow.into_detached()
        {
            global.push_l2(detached);
        } else {
            // Wake any waiter if pressure flipped concurrently during push.
            if global.is_high_pressure() {
                let drained = drain_local_endpoint(rt_id, ep.endpoint_id);
                let mut detached_batch = Vec::with_capacity(drained.len());
                for c in drained {
                    if let Some(d) = c.into_detached() {
                        detached_batch.push(d);
                    }
                }
                if !detached_batch.is_empty() {
                    global.push_l2_batch(detached_batch);
                }
            }
        }
        return;
    }

    // High pressure or cross-runtime return: flush any L1 conns for this endpoint into L2 too.
    let mut detached_batch = Vec::new();
    if cur_rt == Some(rt_id) {
        for c in drain_local_endpoint(rt_id, ep.endpoint_id) {
            if let Some(d) = c.into_detached() {
                detached_batch.push(d);
            }
        }
    }
    let mut conn = conn;
    prepare_conn_for_pool(&mut conn);
    if let Some(d) = conn.into_detached() {
        detached_batch.push(d);
    }
    if detached_batch.is_empty() {
        global.idle_notify.notify_one();
    } else {
        global.push_l2_batch(detached_batch);
    }
}

fn discard_conn(conn: DirectH1Conn) {
    let ep_opt = conn.weak_ep.upgrade();
    drop(conn);
    if let Some(ep) = ep_opt {
        ep.direct_pool.idle_notify.notify_one();
    }
}

/// Returns `true` when `req` is eligible for the inline direct HTTP/1.1 transport.
pub(crate) fn is_direct_h1_eligible(ep_tls: bool, force_h1: bool, req: &Request<BoxBody>) -> bool {
    !ep_tls
        && !force_h1
        && req.method() != Method::CONNECT
        && req.headers().contains_key(http::header::HOST)
        && !req.headers().contains_key(http::header::EXPECT)
        && !req.headers().contains_key(http::header::UPGRADE)
}

async fn dial_conn_with_permit(
    ep: &Arc<EndpointState>,
    rt_id: tokio::runtime::Id,
    deadline: tokio::time::Instant,
    permit: OwnedSemaphorePermit,
) -> Result<DirectH1Conn, UpstreamError> {
    let stream = tokio::time::timeout_at(deadline, TcpStream::connect(&ep.addr))
        .await
        .map_err(|_| UpstreamError::Timeout)??;
    crate::tuning::apply_tcp_tuning(&stream, &ep.tcp_tuning.load());
    Ok(DirectH1Conn {
        stream,
        read_buf: BytesMut::with_capacity(INITIAL_BUF_CAP),
        write_buf: BytesMut::with_capacity(INITIAL_BUF_CAP),
        runtime_id: rt_id,
        endpoint_id: ep.endpoint_id,
        weak_ep: Arc::downgrade(ep),
        returned_at: Instant::now(),
        body_bytes_sent: 0,
        permit,
    })
}

fn is_conn_alive_for_reuse(conn: &mut DirectH1Conn, must_probe: bool) -> bool {
    if !conn.read_buf.is_empty() {
        return false;
    }
    if must_probe || conn.returned_at.elapsed() > IDLE_LIVENESS_THRESHOLD {
        return matches!(
            conn.stream.try_read_buf(&mut conn.read_buf),
            Err(ref e) if e.kind() == io::ErrorKind::WouldBlock
        ) && conn.read_buf.is_empty();
    }
    true
}

fn pop_valid_local_or_spill_l2(
    ep: &Arc<EndpointState>,
    rt_id: tokio::runtime::Id,
    must_probe: bool,
) -> Option<DirectH1Conn> {
    let global = &ep.direct_pool;
    if global.is_high_pressure() {
        let mut drained = drain_local_endpoint(rt_id, ep.endpoint_id);
        let mut chosen: Option<DirectH1Conn> = None;
        let mut spill = Vec::new();
        while let Some(mut c) = drained.pop() {
            if c.body_bytes_sent >= global.max_conn_body_bytes {
                discard_conn(c);
                continue;
            }
            if chosen.is_none() && is_conn_alive_for_reuse(&mut c, must_probe) {
                chosen = Some(c);
            } else if c.read_buf.is_empty() {
                if let Some(d) = c.into_detached() {
                    spill.push(d);
                }
            } else {
                discard_conn(c);
            }
        }
        if !spill.is_empty() {
            global.push_l2_batch(spill);
        }
        return chosen;
    }

    while let Some(mut conn) = pop_local_conn(rt_id, ep.endpoint_id) {
        if conn.body_bytes_sent >= global.max_conn_body_bytes {
            discard_conn(conn);
            continue;
        }
        if is_conn_alive_for_reuse(&mut conn, must_probe) {
            return Some(conn);
        }
        discard_conn(conn);
    }
    None
}

fn pop_valid_l2(
    ep: &Arc<EndpointState>,
    rt_id: tokio::runtime::Id,
    must_probe: bool,
) -> Option<DirectH1Conn> {
    let global = &ep.direct_pool;
    while let Some(detached) = global.pop_l2() {
        if detached.body_bytes_sent >= global.max_conn_body_bytes {
            drop(detached);
            continue;
        }
        if let Some(mut conn) = detached.into_direct(rt_id) {
            if is_conn_alive_for_reuse(&mut conn, must_probe) {
                return Some(conn);
            }
            discard_conn(conn);
        }
    }
    None
}

async fn acquire_direct_h1_conn(
    ep: &Arc<EndpointState>,
    rt_id: tokio::runtime::Id,
    connect_timeout: Duration,
    must_probe: bool,
    prefer_fresh: bool,
) -> Result<(DirectH1Conn, bool), UpstreamError> {
    let global = &ep.direct_pool;
    let deadline = tokio::time::Instant::now() + connect_timeout;

    if !prefer_fresh {
        if let Some(conn) = pop_valid_local_or_spill_l2(ep, rt_id, must_probe) {
            return Ok((conn, true));
        }
        if let Some(conn) = pop_valid_l2(ep, rt_id, must_probe) {
            return Ok((conn, true));
        }
    }

    // Try opening a fresh connection within the global per-endpoint bound.
    if let Ok(permit) = Arc::clone(&global.conns_sem).try_acquire_owned() {
        let conn = dial_conn_with_permit(ep, rt_id, deadline, permit).await?;
        return Ok((conn, false));
    }

    // Global connection cap reached: coordinate across workers via L2 pool + Notify.
    let _waiter_guard = WaiterGuard::enter(&global.waiters);
    if let Some(conn) = pop_valid_local_or_spill_l2(ep, rt_id, must_probe) {
        return Ok((conn, true));
    }

    loop {
        let notified = global.idle_notify.notified();
        tokio::pin!(notified);
        notified.as_mut().enable();

        if let Some(conn) = pop_valid_l2(ep, rt_id, must_probe) {
            return Ok((conn, true));
        }
        if let Ok(permit) = Arc::clone(&global.conns_sem).try_acquire_owned() {
            let conn = dial_conn_with_permit(ep, rt_id, deadline, permit).await?;
            return Ok((conn, false));
        }
        if tokio::time::Instant::now() >= deadline {
            return Err(UpstreamError::Timeout);
        }

        tokio::select! {
            biased;
            res = Arc::clone(&global.conns_sem).acquire_owned() => {
                if let Ok(permit) = res {
                    let conn = dial_conn_with_permit(ep, rt_id, deadline, permit).await?;
                    return Ok((conn, false));
                }
                return Err(UpstreamError::Timeout);
            }
            () = &mut notified => {}
            () = tokio::time::sleep_until(deadline) => {
                return Err(UpstreamError::Timeout);
            }
        }
    }
}

/// Leased direct HTTP/1.1 upstream connection backed by the two-tier global-bounded pool.
///
/// Used by `nozdormu-edge-proxy`'s zero-`HeaderMap` HTTP/1.1 ingress fast path so both paths
/// share identical connection bounds, circuit breakers, EWMA sampling, and soft body recycling.
pub struct DirectH1Lease {
    conn: Option<DirectH1Conn>,
    endpoint: Arc<EndpointState>,
    from_pool: bool,
    started: Option<Instant>,
    track_inflight: bool,
    settled: bool,
}

impl std::fmt::Debug for DirectH1Lease {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("DirectH1Lease")
            .field("endpoint_addr", &self.endpoint.addr)
            .field("from_pool", &self.from_pool)
            .finish_non_exhaustive()
    }
}

impl DirectH1Lease {
    pub(crate) fn new(
        conn: DirectH1Conn,
        endpoint: Arc<EndpointState>,
        from_pool: bool,
        started: Option<Instant>,
        track_inflight: bool,
    ) -> Self {
        Self {
            conn: Some(conn),
            endpoint,
            from_pool,
            started,
            track_inflight,
            settled: false,
        }
    }

    /// Returns `true` if this connection was reused from the L1 or L2 idle pool.
    #[must_use]
    pub const fn is_from_pool(&self) -> bool {
        self.from_pool
    }

    /// Returns mutable references to the TCP stream, read buffer, and write buffer simultaneously.
    ///
    /// # Returns
    ///
    /// `None` only if the lease has already been consumed.
    pub fn split_parts(&mut self) -> Option<(&mut TcpStream, &mut BytesMut, &mut BytesMut)> {
        let c = self.conn.as_mut()?;
        Some((&mut c.stream, &mut c.read_buf, &mut c.write_buf))
    }

    /// Returns a mutable reference to the reusable outbound request write buffer.
    pub fn write_buf_mut(&mut self) -> Option<&mut BytesMut> {
        self.conn.as_mut().map(|c| &mut c.write_buf)
    }

    /// Returns a mutable reference to the reusable inbound response read buffer.
    pub fn read_buf_mut(&mut self) -> Option<&mut BytesMut> {
        self.conn.as_mut().map(|c| &mut c.read_buf)
    }

    /// Returns a mutable reference to the underlying TCP stream.
    pub fn stream_mut(&mut self) -> Option<&mut TcpStream> {
        self.conn.as_mut().map(|c| &mut c.stream)
    }

    /// Accounts outbound request body bytes for soft connection recycling.
    pub fn add_body_bytes_sent(&mut self, bytes: u64) {
        if let Some(c) = self.conn.as_mut() {
            c.body_bytes_sent = c.body_bytes_sent.saturating_add(bytes);
        }
    }

    /// Returns `true` when this connection should be closed cleanly after the current response
    /// completes due to soft per-connection body-byte recycling.
    #[must_use]
    pub fn should_recycle_after_response(&self) -> bool {
        self.conn
            .as_ref()
            .is_some_and(|c| c.body_bytes_sent >= self.endpoint.direct_pool.max_conn_body_bytes)
    }

    /// Returns the connection to the two-tier pool and records a successful request completion.
    pub fn return_to_pool(mut self) {
        self.settled = true;
        self.endpoint
            .record_success_fast(self.started.map(|s| s.elapsed()));
        if let Some(c) = self.conn.take() {
            return_conn_to_pool(c);
        }
    }

    /// Closes the connection cleanly without tripping the circuit breaker (e.g. `Connection: close`
    /// or soft recycling), and records a successful request completion.
    pub fn finish_close(mut self) {
        self.settled = true;
        self.endpoint
            .record_success_fast(self.started.map(|s| s.elapsed()));
        if let Some(c) = self.conn.take() {
            discard_conn(c);
        }
    }

    /// Closes the connection and records a transport failure on the endpoint circuit breaker.
    pub fn discard_on_error(mut self) {
        self.settled = true;
        self.endpoint.record_failure();
        if let Some(c) = self.conn.take() {
            discard_conn(c);
        }
    }

    /// Closes the connection silently after a downstream client disconnect or abort
    /// without penalizing the upstream endpoint's circuit breaker.
    pub fn discard_client_abort(mut self) {
        self.settled = true;
        self.endpoint.release_half_open_probe();
        if let Some(c) = self.conn.take() {
            discard_conn(c);
        }
    }

    /// Closes a stale pooled connection silently without recording a failure (used prior to a
    /// transparent 1-shot retry on a fresh connection).
    pub fn discard_stale(mut self) {
        self.settled = true;
        self.endpoint.release_half_open_probe();
        if let Some(c) = self.conn.take() {
            discard_conn(c);
        }
    }
}

impl Drop for DirectH1Lease {
    fn drop(&mut self) {
        if let Some(c) = self.conn.take() {
            discard_conn(c);
        }
        if !self.settled {
            self.endpoint.release_half_open_probe();
        }
        if self.track_inflight {
            self.endpoint.inflight.fetch_sub(1, Ordering::Relaxed);
        }
    }
}

pub(crate) async fn acquire_lease_for_endpoint(
    ep: &Arc<EndpointState>,
    rt_id: tokio::runtime::Id,
    connect_timeout: Duration,
    must_probe: bool,
    prefer_fresh: bool,
    started: Option<Instant>,
    track_inflight: bool,
) -> Result<DirectH1Lease, UpstreamError> {
    let (conn, from_pool) =
        acquire_direct_h1_conn(ep, rt_id, connect_timeout, must_probe, prefer_fresh).await?;
    Ok(DirectH1Lease::new(
        conn,
        Arc::clone(ep),
        from_pool,
        started,
        track_inflight,
    ))
}

/// Executes a plain-TCP HTTP/1.1 request inline on the current worker thread without spawning a
/// driver task or bouncing across internal channels.
pub(crate) async fn send_direct_h1(
    ep: &Arc<EndpointState>,
    rt_id: tokio::runtime::Id,
    mut req: Request<BoxBody>,
    connect_timeout: Duration,
) -> Result<Response<BoxBody>, UpstreamError> {
    let req_is_head = *req.method() == Method::HEAD;
    let is_replayable = matches!(req.body(), EdgeBody::Empty | EdgeBody::Full(_))
        || (matches!(*req.method(), Method::GET | Method::HEAD) && req.body().is_end_stream());

    let mut conn =
        acquire_direct_h1_conn(ep, rt_id, connect_timeout, !is_replayable, false).await?;

    loop {
        let (mut c, from_pool) = conn;
        let body_consumed = match write_request_head_and_body(&mut c, &mut req, is_replayable).await
        {
            Ok(consumed) => consumed,
            Err((err, consumed)) => {
                discard_conn(c);
                if from_pool && (is_replayable || !consumed) {
                    conn = acquire_direct_h1_conn(ep, rt_id, connect_timeout, true, true).await?;
                    continue;
                }
                return Err(err);
            }
        };

        match read_response_head(c, req_is_head).await {
            Ok(resp) => return Ok(resp),
            Err(ReadHeadError::StaleEof) if from_pool && (is_replayable || !body_consumed) => {
                conn = acquire_direct_h1_conn(ep, rt_id, connect_timeout, true, true).await?;
            }
            Err(ReadHeadError::StaleEof) => {
                return Err(UpstreamError::Connect(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "upstream closed connection before sending response headers",
                )));
            }
            Err(ReadHeadError::Other(err)) => return Err(err),
        }
    }
}

enum ReadHeadError {
    StaleEof,
    Other(UpstreamError),
}

fn serialize_request_head(
    write_buf: &mut BytesMut,
    req: &Request<BoxBody>,
) -> (bool, Option<u64>, bool) {
    write_buf.clear();
    if write_buf.capacity() > MAX_RETAINED_BUF_CAP {
        *write_buf = BytesMut::with_capacity(INITIAL_BUF_CAP);
    }

    let method = req.method();
    let path_and_query = req
        .uri()
        .path_and_query()
        .map_or("/", http::uri::PathAndQuery::as_str);

    write_buf.extend_from_slice(method.as_str().as_bytes());
    write_buf.extend_from_slice(b" ");
    write_buf.extend_from_slice(path_and_query.as_bytes());
    write_buf.extend_from_slice(b" HTTP/1.1\r\n");

    let mut has_cl = false;
    let mut has_te = false;
    for (name, value) in req.headers() {
        let name_bytes = name.as_str().as_bytes();
        if name == CONTENT_LENGTH {
            has_cl = true;
        } else if name == TRANSFER_ENCODING {
            has_te = true;
        }
        write_buf.extend_from_slice(name_bytes);
        write_buf.extend_from_slice(b": ");
        write_buf.extend_from_slice(value.as_bytes());
        write_buf.extend_from_slice(b"\r\n");
    }

    let body = req.body();
    if body.is_end_stream() {
        if !has_cl && !has_te && matches!(*method, Method::POST | Method::PUT | Method::PATCH) {
            write_buf.extend_from_slice(b"content-length: 0\r\n");
        }
        write_buf.extend_from_slice(b"\r\n");
        (true, Some(0), false)
    } else if has_te {
        write_buf.extend_from_slice(b"\r\n");
        (false, None, true)
    } else if has_cl {
        // Request already carries Content-Length; stream raw body bytes without chunk framing.
        write_buf.extend_from_slice(b"\r\n");
        (false, Some(body.size_hint().exact().unwrap_or(0)), false)
    } else if let Some(exact) = body.size_hint().exact() {
        write_buf.extend_from_slice(b"content-length: ");
        push_decimal_u64(write_buf, exact);
        write_buf.extend_from_slice(b"\r\n\r\n");
        (false, Some(exact), false)
    } else {
        write_buf.extend_from_slice(b"transfer-encoding: chunked\r\n\r\n");
        (false, None, true)
    }
}

async fn write_request_head_and_body(
    conn: &mut DirectH1Conn,
    req: &mut Request<BoxBody>,
    is_replayable: bool,
) -> Result<bool, (UpstreamError, bool)> {
    let (empty_body, exact_len, use_chunked) = serialize_request_head(&mut conn.write_buf, req);

    if empty_body {
        conn.stream
            .write_all(&conn.write_buf)
            .await
            .map_err(|e| (e.into(), false))?;
        return Ok(false);
    }

    if is_replayable {
        if let EdgeBody::Full(Some(ref bytes)) = *req.body() {
            if conn.write_buf.len() + bytes.len() <= INITIAL_BUF_CAP {
                conn.write_buf.extend_from_slice(bytes);
                conn.stream
                    .write_all(&conn.write_buf)
                    .await
                    .map_err(|e| (e.into(), false))?;
            } else {
                write_vectored_pair(&mut conn.stream, &conn.write_buf, bytes)
                    .await
                    .map_err(|e| (e.into(), false))?;
            }
            conn.body_bytes_sent = conn.body_bytes_sent.saturating_add(bytes.len() as u64);
            return Ok(false);
        }
        conn.stream
            .write_all(&conn.write_buf)
            .await
            .map_err(|e| (e.into(), false))?;
        return Ok(false);
    }

    if exact_len.is_some() {
        let mut wrote_head = false;
        let mut body_consumed = false;
        while let Some(frame_res) = req.body_mut().frame().await {
            let frame = frame_res.map_err(|e| (e, body_consumed))?;
            if let Some(data) = frame.data_ref()
                && !data.is_empty()
            {
                body_consumed = true;
                if wrote_head {
                    conn.stream
                        .write_all(data)
                        .await
                        .map_err(|e| (e.into(), true))?;
                } else {
                    write_vectored_pair(&mut conn.stream, &conn.write_buf, data)
                        .await
                        .map_err(|e| (e.into(), true))?;
                    wrote_head = true;
                }
                conn.body_bytes_sent = conn.body_bytes_sent.saturating_add(data.len() as u64);
            }
        }
        if !wrote_head {
            conn.stream
                .write_all(&conn.write_buf)
                .await
                .map_err(|e| (e.into(), body_consumed))?;
        }
        return Ok(body_consumed);
    }

    if use_chunked {
        conn.stream
            .write_all(&conn.write_buf)
            .await
            .map_err(|e| (e.into(), false))?;
        let mut body_consumed = false;
        while let Some(frame_res) = req.body_mut().frame().await {
            let frame = frame_res.map_err(|e| (e, body_consumed))?;
            if let Some(data) = frame.data_ref()
                && !data.is_empty()
            {
                body_consumed = true;
                let mut hdr = [0u8; 20];
                let hdr_slice = format_hex_crlf(&mut hdr, data.len());
                write_vectored_triple(&mut conn.stream, hdr_slice, data, b"\r\n")
                    .await
                    .map_err(|e| (e.into(), true))?;
                conn.body_bytes_sent = conn.body_bytes_sent.saturating_add(data.len() as u64);
            }
        }
        conn.stream
            .write_all(b"0\r\n\r\n")
            .await
            .map_err(|e| (e.into(), body_consumed))?;
        return Ok(body_consumed);
    }
    Ok(false)
}

async fn write_vectored_pair(stream: &mut TcpStream, a: &[u8], b: &[u8]) -> Result<(), io::Error> {
    let mut off_a = 0usize;
    let mut off_b = 0usize;
    while off_a < a.len() || off_b < b.len() {
        let n = if off_a < a.len() && off_b < b.len() {
            let bufs = [IoSlice::new(&a[off_a..]), IoSlice::new(&b[off_b..])];
            stream.write_vectored(&bufs).await?
        } else if off_a < a.len() {
            stream.write(&a[off_a..]).await?
        } else {
            stream.write(&b[off_b..]).await?
        };
        if n == 0 {
            return Err(io::Error::new(
                io::ErrorKind::WriteZero,
                "failed to write whole buffer",
            ));
        }
        let take_a = n.min(a.len() - off_a);
        off_a += take_a;
        off_b += n - take_a;
    }
    Ok(())
}

async fn write_vectored_triple(
    stream: &mut TcpStream,
    a: &[u8],
    b: &[u8],
    c: &[u8],
) -> Result<(), io::Error> {
    let mut oa = 0usize;
    let mut ob = 0usize;
    let mut oc = 0usize;
    while oa < a.len() || ob < b.len() || oc < c.len() {
        let bufs = [
            IoSlice::new(&a[oa..]),
            IoSlice::new(&b[ob..]),
            IoSlice::new(&c[oc..]),
        ];
        let n = stream.write_vectored(&bufs).await?;
        if n == 0 {
            return Err(io::Error::new(
                io::ErrorKind::WriteZero,
                "failed to write chunked frame",
            ));
        }
        let ta = n.min(a.len() - oa);
        oa += ta;
        let rem = n - ta;
        let tb = rem.min(b.len() - ob);
        ob += tb;
        oc += rem - tb;
    }
    Ok(())
}

struct ParsedHeadMeta {
    status: StatusCode,
    http_ver: Version,
    hdr_len: usize,
    keep_alive: bool,
    has_te: bool,
    is_chunked: bool,
    content_length: Option<u64>,
    headers: http::HeaderMap,
}

fn try_parse_head(buf: &[u8]) -> Result<Option<ParsedHeadMeta>, UpstreamError> {
    let mut stack_headers = [httparse::EMPTY_HEADER; 128];
    let mut resp = httparse::Response::new(&mut stack_headers);
    match resp.parse(buf) {
        Ok(httparse::Status::Partial) => Ok(None),
        Ok(httparse::Status::Complete(hdr_len)) => build_head_meta(resp, hdr_len).map(Some),
        Err(httparse::Error::TooManyHeaders) => {
            let mut heap_headers = vec![httparse::EMPTY_HEADER; 256];
            let mut resp2 = httparse::Response::new(&mut heap_headers);
            match resp2.parse(buf) {
                Ok(httparse::Status::Partial) => Ok(None),
                Ok(httparse::Status::Complete(hdr_len)) => {
                    build_head_meta(resp2, hdr_len).map(Some)
                }
                Err(e) => Err(UpstreamError::Protocol(format!("malformed response: {e}"))),
            }
        }
        Err(e) => Err(UpstreamError::Protocol(format!("malformed response: {e}"))),
    }
}

fn build_head_meta(
    resp: httparse::Response<'_, '_>,
    hdr_len: usize,
) -> Result<ParsedHeadMeta, UpstreamError> {
    let code = resp
        .code
        .ok_or_else(|| UpstreamError::Protocol("missing HTTP status code".to_owned()))?;
    let status = StatusCode::from_u16(code)
        .map_err(|_| UpstreamError::Protocol(format!("invalid HTTP status code {code}")))?;
    let http_ver = match resp.version {
        Some(0) => Version::HTTP_10,
        _ => Version::HTTP_11,
    };

    let mut headers = http::HeaderMap::with_capacity(resp.headers.len());
    let mut conn_close = false;
    let mut conn_keep_alive = false;
    let mut has_te = false;
    let mut is_chunked = false;
    let mut content_length: Option<u64> = None;

    for h in resp.headers {
        let name = HeaderName::from_bytes(h.name.as_bytes())
            .map_err(|_| UpstreamError::Protocol("invalid response header name".to_owned()))?;
        let val = HeaderValue::from_bytes(h.value)
            .map_err(|_| UpstreamError::Protocol("invalid response header value".to_owned()))?;

        if name == CONNECTION {
            if let Ok(s) = std::str::from_utf8(h.value) {
                for tok in s.split(',') {
                    let t = tok.trim();
                    if t.eq_ignore_ascii_case("close") {
                        conn_close = true;
                    } else if t.eq_ignore_ascii_case("keep-alive") {
                        conn_keep_alive = true;
                    }
                }
            }
        } else if name == TRANSFER_ENCODING {
            has_te = true;
            if let Ok(s) = std::str::from_utf8(h.value) {
                is_chunked = s
                    .split(',')
                    .next_back()
                    .is_some_and(|tok| tok.trim().eq_ignore_ascii_case("chunked"));
            }
        } else if name == CONTENT_LENGTH {
            let s = std::str::from_utf8(h.value)
                .map_err(|_| UpstreamError::Protocol("invalid Content-Length".to_owned()))?;
            let parsed = s
                .trim()
                .parse::<u64>()
                .map_err(|_| UpstreamError::Protocol("invalid Content-Length".to_owned()))?;
            if let Some(prev) = content_length
                && prev != parsed
            {
                return Err(UpstreamError::Protocol(
                    "conflicting duplicate Content-Length headers".to_owned(),
                ));
            }
            content_length = Some(parsed);
        }

        headers.append(name, val);
    }

    let keep_alive = !conn_close
        && status != StatusCode::SWITCHING_PROTOCOLS
        && (http_ver == Version::HTTP_11 || conn_keep_alive);

    Ok(ParsedHeadMeta {
        status,
        http_ver,
        hdr_len,
        keep_alive,
        has_te,
        is_chunked,
        content_length,
        headers,
    })
}

#[allow(clippy::too_many_lines)]
async fn read_response_head(
    mut conn: DirectH1Conn,
    req_is_head: bool,
) -> Result<Response<BoxBody>, ReadHeadError> {
    let mut ever_read = false;
    let meta = loop {
        if !conn.read_buf.is_empty() {
            match try_parse_head(&conn.read_buf) {
                Ok(Some(parsed)) => {
                    let _ = conn.read_buf.split_to(parsed.hdr_len);
                    if parsed.status.is_informational()
                        && parsed.status != StatusCode::SWITCHING_PROTOCOLS
                    {
                        continue;
                    }
                    break parsed;
                }
                Ok(None) => {
                    if conn.read_buf.len() > MAX_HEADER_BYTES {
                        discard_conn(conn);
                        return Err(ReadHeadError::Other(UpstreamError::Protocol(
                            "response headers exceed 64 KiB limit".to_owned(),
                        )));
                    }
                }
                Err(err) => {
                    discard_conn(conn);
                    return Err(ReadHeadError::Other(err));
                }
            }
        }

        if conn.read_buf.capacity() - conn.read_buf.len() < 2048 {
            conn.read_buf.reserve(INITIAL_BUF_CAP);
        }
        let n = match conn.stream.read_buf(&mut conn.read_buf).await {
            Ok(n) => n,
            Err(e) => {
                discard_conn(conn);
                return Err(if ever_read {
                    ReadHeadError::Other(UpstreamError::Connect(e))
                } else {
                    ReadHeadError::StaleEof
                });
            }
        };
        if n == 0 {
            discard_conn(conn);
            if !ever_read {
                return Err(ReadHeadError::StaleEof);
            }
            return Err(ReadHeadError::Other(UpstreamError::Connect(
                io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "upstream closed connection mid-response headers",
                ),
            )));
        }
        ever_read = true;
    };

    let (parts_template, ()) = Response::new(()).into_parts();
    let mut parts = parts_template;
    parts.status = meta.status;
    parts.version = meta.http_ver;
    parts.headers = meta.headers;

    // RFC 9110 zero-body responses
    if req_is_head
        || meta.status.is_informational()
        || meta.status == StatusCode::NO_CONTENT
        || meta.status == StatusCode::NOT_MODIFIED
    {
        if meta.keep_alive && conn.read_buf.is_empty() {
            return_conn_to_pool(conn);
        } else {
            discard_conn(conn);
        }
        return Ok(Response::from_parts(parts, EdgeBody::Empty));
    }

    // Transfer-Encoding: chunked
    if meta.has_te && meta.is_chunked {
        let mut decoder = ChunkDecoder::new();
        let mut ready_chunks: VecDeque<Bytes> = VecDeque::new();
        match decoder.decode(&mut conn.read_buf, &mut ready_chunks) {
            Ok(true) => {
                if meta.keep_alive && conn.read_buf.is_empty() {
                    return_conn_to_pool(conn);
                } else {
                    discard_conn(conn);
                }
                let body = match ready_chunks.len() {
                    0 => EdgeBody::Empty,
                    1 => ready_chunks
                        .pop_front()
                        .map_or(EdgeBody::Empty, |b| EdgeBody::Full(Some(b))),
                    _ => EdgeBody::Frames(ready_chunks),
                };
                return Ok(Response::from_parts(parts, body));
            }
            Ok(false) => {
                let body = EdgeBody::DirectH1(Box::new(DirectH1Body {
                    conn: Some(conn),
                    framing: BodyFraming::Chunked(decoder),
                    pending: ready_chunks,
                    keep_alive: meta.keep_alive,
                }));
                return Ok(Response::from_parts(parts, body));
            }
            Err(err) => {
                discard_conn(conn);
                return Err(ReadHeadError::Other(err));
            }
        }
    }

    // Fixed Content-Length (when no Transfer-Encoding)
    if !meta.has_te
        && let Some(cl) = meta.content_length
    {
        if cl == 0 {
            if meta.keep_alive && conn.read_buf.is_empty() {
                return_conn_to_pool(conn);
            } else {
                discard_conn(conn);
            }
            return Ok(Response::from_parts(parts, EdgeBody::Empty));
        }
        if let Ok(cl_usize) = usize::try_from(cl)
            && conn.read_buf.len() >= cl_usize
        {
            let data = conn.read_buf.split_to(cl_usize).freeze();
            if let Some(ep) = conn.weak_ep.upgrade() {
                ep.record_rx_bytes(data.len() as u64);
            }
            if meta.keep_alive && conn.read_buf.is_empty() {
                return_conn_to_pool(conn);
            } else {
                discard_conn(conn);
            }
            return Ok(Response::from_parts(parts, EdgeBody::Full(Some(data))));
        }
        let body = EdgeBody::DirectH1(Box::new(DirectH1Body {
            conn: Some(conn),
            framing: BodyFraming::Fixed { remaining: cl },
            pending: VecDeque::new(),
            keep_alive: meta.keep_alive,
        }));
        return Ok(Response::from_parts(parts, body));
    }

    // Close-delimited response body
    let body = EdgeBody::DirectH1(Box::new(DirectH1Body {
        conn: Some(conn),
        framing: BodyFraming::CloseDelimited,
        pending: VecDeque::new(),
        keep_alive: false,
    }));
    Ok(Response::from_parts(parts, body))
}

/// Streaming body backed by a [`DirectH1Conn`] that returns its socket to the two-tier
/// global-bounded pool upon clean EOF.
pub struct DirectH1Body {
    conn: Option<DirectH1Conn>,
    framing: BodyFraming,
    pending: VecDeque<Bytes>,
    keep_alive: bool,
}

enum BodyFraming {
    Fixed { remaining: u64 },
    Chunked(ChunkDecoder),
    CloseDelimited,
}

impl DirectH1Body {
    fn finish_conn(&mut self) {
        if let Some(conn) = self.conn.take() {
            if self.keep_alive && conn.read_buf.is_empty() {
                return_conn_to_pool(conn);
            } else {
                discard_conn(conn);
            }
        }
    }

    fn abort_conn(&mut self) {
        if let Some(conn) = self.conn.take() {
            discard_conn(conn);
        }
    }
}

impl Drop for DirectH1Body {
    fn drop(&mut self) {
        self.abort_conn();
    }
}

impl Body for DirectH1Body {
    type Data = Bytes;
    type Error = UpstreamError;

    #[allow(clippy::too_many_lines)]
    fn poll_frame(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Self::Data>, Self::Error>>> {
        if let Some(bytes) = self.pending.pop_front() {
            if let Some(conn) = self.conn.as_ref()
                && let Some(ep) = conn.weak_ep.upgrade()
            {
                ep.record_rx_bytes(bytes.len() as u64);
            }
            return Poll::Ready(Some(Ok(Frame::data(bytes))));
        }

        let this = &mut *self;
        loop {
            let Some(conn) = this.conn.as_mut() else {
                return Poll::Ready(None);
            };

            // First try draining bytes already buffered in `conn.read_buf`.
            match &mut this.framing {
                BodyFraming::Fixed { remaining } => {
                    if *remaining == 0 {
                        this.finish_conn();
                        return Poll::Ready(None);
                    }
                    if !conn.read_buf.is_empty() {
                        let avail = conn.read_buf.len();
                        let take = usize::try_from((*remaining).min(avail as u64)).unwrap_or(avail);
                        let chunk = conn.read_buf.split_to(take).freeze();
                        if let Some(ep) = conn.weak_ep.upgrade() {
                            ep.record_rx_bytes(chunk.len() as u64);
                        }
                        *remaining -= take as u64;
                        if *remaining == 0 {
                            this.finish_conn();
                        }
                        return Poll::Ready(Some(Ok(Frame::data(chunk))));
                    }
                }
                BodyFraming::Chunked(decoder) => {
                    match decoder.decode(&mut conn.read_buf, &mut this.pending) {
                        Ok(done) => {
                            if let Some(bytes) = this.pending.pop_front() {
                                if let Some(ep) = conn.weak_ep.upgrade() {
                                    ep.record_rx_bytes(bytes.len() as u64);
                                }
                                if done {
                                    this.finish_conn();
                                }
                                return Poll::Ready(Some(Ok(Frame::data(bytes))));
                            }
                            if done {
                                this.finish_conn();
                                return Poll::Ready(None);
                            }
                        }
                        Err(err) => {
                            this.abort_conn();
                            return Poll::Ready(Some(Err(err)));
                        }
                    }
                }
                BodyFraming::CloseDelimited => {
                    if !conn.read_buf.is_empty() {
                        let chunk = conn.read_buf.split().freeze();
                        if let Some(ep) = conn.weak_ep.upgrade() {
                            ep.record_rx_bytes(chunk.len() as u64);
                        }
                        return Poll::Ready(Some(Ok(Frame::data(chunk))));
                    }
                }
            }

            // Need more bytes from the socket.
            if conn.read_buf.capacity() - conn.read_buf.len() < 4096 {
                conn.read_buf.reserve(INITIAL_BUF_CAP);
            }
            match conn.stream.poll_read_ready(cx) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Err(err)) => {
                    this.abort_conn();
                    return Poll::Ready(Some(Err(UpstreamError::Connect(err))));
                }
                Poll::Ready(Ok(())) => match conn.stream.try_read_buf(&mut conn.read_buf) {
                    Ok(0) => match this.framing {
                        BodyFraming::CloseDelimited => {
                            this.abort_conn();
                            return Poll::Ready(None);
                        }
                        BodyFraming::Fixed { remaining: 0 } => {
                            this.finish_conn();
                            return Poll::Ready(None);
                        }
                        _ => {
                            this.abort_conn();
                            return Poll::Ready(Some(Err(UpstreamError::Connect(io::Error::new(
                                io::ErrorKind::UnexpectedEof,
                                "upstream closed connection before response body completed",
                            )))));
                        }
                    },
                    Ok(_) => {}
                    Err(ref e) if e.kind() == io::ErrorKind::WouldBlock => {}
                    Err(err) => {
                        this.abort_conn();
                        return Poll::Ready(Some(Err(UpstreamError::Connect(err))));
                    }
                },
            }
        }
    }

    fn is_end_stream(&self) -> bool {
        self.pending.is_empty() && self.conn.is_none()
    }

    fn size_hint(&self) -> SizeHint {
        let pending_len: u64 = self.pending.iter().map(|b| b.len() as u64).sum();
        match &self.framing {
            BodyFraming::Fixed { remaining } => SizeHint::with_exact(pending_len + *remaining),
            BodyFraming::Chunked(_) | BodyFraming::CloseDelimited => SizeHint::default(),
        }
    }
}

enum ChunkState {
    ReadSize,
    ReadData(usize),
    ReadDataCr,
    ReadDataLf,
    ReadTrailers { at_line_start: bool, count: usize },
    Done,
}

struct ChunkDecoder {
    state: ChunkState,
}

impl ChunkDecoder {
    const fn new() -> Self {
        Self {
            state: ChunkState::ReadSize,
        }
    }

    fn decode(
        &mut self,
        buf: &mut BytesMut,
        out: &mut VecDeque<Bytes>,
    ) -> Result<bool, UpstreamError> {
        loop {
            match self.state {
                ChunkState::ReadSize => {
                    let Some(lf_pos) = buf.iter().position(|&b| b == b'\n') else {
                        if buf.len() > MAX_HEADER_BYTES {
                            return Err(UpstreamError::Protocol(
                                "chunk size line too long".to_owned(),
                            ));
                        }
                        return Ok(false);
                    };
                    let line = &buf[..lf_pos];
                    let line = line.strip_suffix(b"\r").unwrap_or(line);
                    let hex_part = line.split(|&b| b == b';').next().unwrap_or(line);
                    let hex_str = std::str::from_utf8(hex_part)
                        .map_err(|_| UpstreamError::Protocol("invalid chunk size".to_owned()))?
                        .trim();
                    let size = usize::from_str_radix(hex_str, 16).map_err(|_| {
                        UpstreamError::Protocol("invalid chunk hex size".to_owned())
                    })?;
                    buf.advance(lf_pos + 1);
                    if size == 0 {
                        self.state = ChunkState::ReadTrailers {
                            at_line_start: true,
                            count: 0,
                        };
                    } else {
                        self.state = ChunkState::ReadData(size);
                    }
                }
                ChunkState::ReadData(rem) => {
                    if buf.is_empty() {
                        return Ok(false);
                    }
                    let take = rem.min(buf.len());
                    out.push_back(buf.split_to(take).freeze());
                    if take == rem {
                        self.state = ChunkState::ReadDataCr;
                    } else {
                        self.state = ChunkState::ReadData(rem - take);
                        return Ok(false);
                    }
                }
                ChunkState::ReadDataCr => {
                    if buf.is_empty() {
                        return Ok(false);
                    }
                    if buf[0] == b'\r' {
                        buf.advance(1);
                        self.state = ChunkState::ReadDataLf;
                    } else if buf[0] == b'\n' {
                        buf.advance(1);
                        self.state = ChunkState::ReadSize;
                    } else {
                        return Err(UpstreamError::Protocol(
                            "expected CRLF after chunk payload".to_owned(),
                        ));
                    }
                }
                ChunkState::ReadDataLf => {
                    if buf.is_empty() {
                        return Ok(false);
                    }
                    if buf[0] != b'\n' {
                        return Err(UpstreamError::Protocol(
                            "expected LF after chunk payload CR".to_owned(),
                        ));
                    }
                    buf.advance(1);
                    self.state = ChunkState::ReadSize;
                }
                ChunkState::ReadTrailers {
                    ref mut at_line_start,
                    ref mut count,
                } => {
                    if buf.is_empty() {
                        return Ok(false);
                    }
                    let b = buf[0];
                    buf.advance(1);
                    *count += 1;
                    if *count > MAX_TRAILER_BYTES {
                        return Err(UpstreamError::Protocol(
                            "chunked trailers exceed 64 KiB limit".to_owned(),
                        ));
                    }
                    if b == b'\n' {
                        if *at_line_start {
                            self.state = ChunkState::Done;
                            return Ok(true);
                        }
                        *at_line_start = true;
                    } else if b != b'\r' {
                        *at_line_start = false;
                    }
                }
                ChunkState::Done => return Ok(true),
            }
        }
    }
}

fn push_decimal_u64(buf: &mut BytesMut, mut v: u64) {
    if v == 0 {
        buf.extend_from_slice(b"0");
        return;
    }
    let mut tmp = [0u8; 20];
    let mut i = tmp.len();
    while v > 0 {
        i -= 1;
        tmp[i] = b'0' + u8::try_from(v % 10).unwrap_or(0);
        v /= 10;
    }
    buf.extend_from_slice(&tmp[i..]);
}

fn format_hex_crlf(buf: &mut [u8; 20], mut v: usize) -> &[u8] {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    buf[18] = b'\r';
    buf[19] = b'\n';
    let mut i = 18;
    if v == 0 {
        i -= 1;
        buf[i] = b'0';
    } else {
        while v > 0 {
            i -= 1;
            buf[i] = HEX[v & 0x0f];
            v >>= 4;
        }
    }
    &buf[i..]
}

/// Internal fuzzing entrypoint exercising response-head parsing and differential one-shot vs
/// incremental streaming self-equivalence on `ChunkDecoder`.
#[doc(hidden)]
pub fn fuzz_direct_h1_response_and_chunks(raw: &[u8], split_step: usize) {
    if let Ok(Some(meta)) = try_parse_head(raw) {
        assert!(meta.hdr_len <= raw.len());
    }

    let step = split_step.max(1);
    let mut oneshot_buf = BytesMut::from(raw);
    let mut oneshot_out = VecDeque::new();
    let mut oneshot_dec = ChunkDecoder::new();
    let oneshot_res = oneshot_dec.decode(&mut oneshot_buf, &mut oneshot_out);

    let mut inc_buf = BytesMut::new();
    let mut inc_out = VecDeque::new();
    let mut inc_dec = ChunkDecoder::new();
    let mut inc_done = false;
    let mut inc_err = false;
    let mut pos = 0usize;
    while pos < raw.len() {
        let end = pos.saturating_add(step).min(raw.len());
        inc_buf.extend_from_slice(&raw[pos..end]);
        pos = end;
        match inc_dec.decode(&mut inc_buf, &mut inc_out) {
            Ok(true) => {
                inc_done = true;
                inc_buf.extend_from_slice(&raw[pos..]);
                break;
            }
            Ok(false) => {}
            Err(_) => {
                inc_err = true;
                break;
            }
        }
    }

    if let Ok(true) = oneshot_res {
        assert!(
            !inc_err,
            "incremental chunk decoder errored where oneshot succeeded"
        );
        assert!(
            inc_done,
            "incremental chunk decoder did not finish where oneshot succeeded"
        );
        let a: Vec<u8> = oneshot_out.into_iter().flat_map(|b| b.to_vec()).collect();
        let b: Vec<u8> = inc_out.into_iter().flat_map(|b| b.to_vec()).collect();
        assert_eq!(a, b, "differential chunk decode payload mismatch");
        assert_eq!(
            oneshot_buf.as_ref(),
            inc_buf.as_ref(),
            "differential chunk decode trailing bytes mismatch"
        );
    }
}
