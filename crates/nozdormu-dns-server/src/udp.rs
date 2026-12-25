//! Cooperative Tokio `recvmmsg` / `sendmmsg` `SO_REUSEPORT` `UDP` worker pipeline with
//! zero-allocation `FastQuery` parsing, `0xC00C` precompiled replies, `O(1)` 4-way `RRL`, and
//! `RFC 9018` `DNS` Cookies.

use std::io::IoSliceMut;
use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::Instant;

use nozdormu_dns_gslb::{
    AuthoritativeEngine, ClusterDnsSnapshot, ClusterResolution, QueryContext, ZoneSnapshot,
    current_unix_secs,
};
use nozdormu_dns_wire::{
    DnsHeader, DnsMessage, DnsQuestion, FastPacketDisposition, MAX_TCP_FRAME_LEN, Opcode, RCode,
    RecordType, decode_message, encode_formerr_into_slice, encode_message_into,
    encode_simple_fast_response, encode_slip_fast_response, inspect_fast_query,
};
use quinn_udp::{BATCH_SIZE, RecvMeta, UdpSocketState};
use smallvec::SmallVec;
use socket2::{Domain, Protocol, SockAddr, Socket, Type};
use tokio::io::Interest;
use tokio::net::UdpSocket;
use tokio::sync::watch;
use tokio::task::JoinHandle;
use tracing::{debug, warn};

use crate::cache::ForwardCacheKey;
use crate::cookie::DnsCookieEngine;
use crate::error::ServerError;
use crate::forward::UpstreamForwarder;
use crate::metrics::{ServerMetrics, qtype_bucket, rcode_bucket};
use crate::rrl::{RrlDecision, RrlTarget, ShardedRrlLimiter, build_slip_response};

/// Per-slot receive buffer capacity (`4 KiB`), covering maximum `EDNS0` `UDP` datagrams while
/// keeping all `BATCH_SIZE` slots contiguous in `L2` cache (`128 KiB`).
const RX_SLOT_BYTES: usize = 4096;

/// Maximum outgoing `UDP` `DNS` packet capacity per slot (`1280` bytes >= `1232` `EDNS0` clamp).
const MAX_UDP_SEND_BUF: usize = 1280;

/// Maximum queued outgoing responses accumulated before an immediate `sendmmsg` flush.
const TX_BATCH_CAP: usize = BATCH_SIZE;

/// Maximum consecutive `recvmmsg` batches processed per `readable()` wakeup before yielding
/// cooperatively to sibling `DoH` / `DoT` / `TCP` / `Admin` tasks on the shared Tokio runtime.
const MAX_BATCHES_PER_YIELD: usize = 4;

pub(crate) struct BoundUdpWorker {
    pub(crate) socket: UdpSocket,
    pub(crate) state: UdpSocketState,
}

pub(crate) struct BoundUdpGroup {
    pub(crate) public_addrs: Vec<SocketAddr>,
    pub(crate) workers: Vec<BoundUdpWorker>,
}

pub(crate) fn bind_udp_workers(
    addrs: &[SocketAddr],
    workers: usize,
    recv_buf_bytes: usize,
    send_buf_bytes: usize,
) -> Result<BoundUdpGroup, ServerError> {
    let mut public_addrs = Vec::with_capacity(addrs.len());
    let mut bound_workers = Vec::with_capacity(addrs.len() * workers);

    for &addr in addrs {
        let first_std = bind_single_reuseport_udp(addr, recv_buf_bytes, send_buf_bytes)?;
        let actual_addr = first_std.local_addr().map_err(|source| ServerError::Io {
            context: "query bound UDP local_addr",
            source,
        })?;
        public_addrs.push(actual_addr);
        bound_workers.push(wrap_tokio_udp(first_std)?);

        for _ in 1..workers {
            let std_sock = bind_single_reuseport_udp(actual_addr, recv_buf_bytes, send_buf_bytes)?;
            bound_workers.push(wrap_tokio_udp(std_sock)?);
        }
    }

    Ok(BoundUdpGroup {
        public_addrs,
        workers: bound_workers,
    })
}

fn wrap_tokio_udp(std_sock: std::net::UdpSocket) -> Result<BoundUdpWorker, ServerError> {
    let socket = UdpSocket::from_std(std_sock).map_err(|source| ServerError::Io {
        context: "convert std UdpSocket to tokio UdpSocket",
        source,
    })?;
    // Initialize `UdpSocketState` against an ephemeral probe socket so `quinn-udp` does not
    // enable QUIC-specific `UDP_GRO`, `IP_PKTINFO`, or `IP_RECVTOS` cmsgs on the authoritative
    // DNS listener socket.
    let probe =
        std::net::UdpSocket::bind(SocketAddr::from(([127, 0, 0, 1], 0))).map_err(|source| {
            ServerError::Io {
                context: "bind ephemeral probe UDP socket",
                source,
            }
        })?;
    let state = UdpSocketState::new((&probe).into()).map_err(|source| ServerError::Io {
        context: "initialize quinn-udp socket state",
        source,
    })?;
    Ok(BoundUdpWorker { socket, state })
}

fn bind_single_reuseport_udp(
    addr: SocketAddr,
    recv_buf_bytes: usize,
    send_buf_bytes: usize,
) -> Result<std::net::UdpSocket, ServerError> {
    let domain = Domain::for_address(addr);
    let socket = Socket::new(domain, Type::DGRAM, Some(Protocol::UDP)).map_err(|source| {
        ServerError::Io {
            context: "create UDP socket",
            source,
        }
    })?;
    socket
        .set_reuse_address(true)
        .map_err(|source| ServerError::Io {
            context: "set SO_REUSEADDR on UDP socket",
            source,
        })?;
    #[cfg(unix)]
    socket
        .set_reuse_port(true)
        .map_err(|source| ServerError::Io {
            context: "set SO_REUSEPORT on UDP socket",
            source,
        })?;
    if addr.is_ipv6() {
        let _ = socket.set_only_v6(true);
    }
    if recv_buf_bytes > 0 {
        let _ = socket.set_recv_buffer_size(recv_buf_bytes);
    }
    if send_buf_bytes > 0 {
        let _ = socket.set_send_buffer_size(send_buf_bytes);
    }
    socket
        .set_nonblocking(true)
        .map_err(|source| ServerError::Io {
            context: "set nonblocking on UDP socket",
            source,
        })?;
    socket
        .bind(&SockAddr::from(addr))
        .map_err(|source| ServerError::Io {
            context: "bind UDP socket",
            source,
        })?;
    Ok(socket.into())
}

struct UdpWorkerScratch {
    rx_bufs: Box<[[u8; RX_SLOT_BYTES]]>,
    rx_meta: [RecvMeta; BATCH_SIZE],
    tx_bufs: Box<[[u8; MAX_UDP_SEND_BUF]]>,
    tx_lens: [usize; TX_BATCH_CAP],
    tx_addrs: [SocketAddr; TX_BATCH_CAP],
    encode_scratch: Vec<u8>,
}

impl UdpWorkerScratch {
    fn new() -> Self {
        let default_addr = SocketAddr::from(([0, 0, 0, 0], 0));
        Self {
            rx_bufs: vec![[0u8; RX_SLOT_BYTES]; BATCH_SIZE].into_boxed_slice(),
            rx_meta: [RecvMeta::default(); BATCH_SIZE],
            tx_bufs: vec![[0u8; MAX_UDP_SEND_BUF]; TX_BATCH_CAP].into_boxed_slice(),
            tx_lens: [0usize; TX_BATCH_CAP],
            tx_addrs: [default_addr; TX_BATCH_CAP],
            encode_scratch: Vec::with_capacity(MAX_UDP_SEND_BUF),
        }
    }
}

#[derive(Default)]
struct BatchCounters {
    udp_queries: u64,
    engine_queries: u64,
    cluster_queries: u64,
    cluster_nxdomain: u64,
    malformed_packets: u64,
    formerr_responses: u64,
    answered: u64,
    qtypes: [u64; 9],
    rcodes: [u64; 7],
}

impl BatchCounters {
    #[inline]
    fn record_outcome(&mut self, qt: RecordType, rc: RCode, empty_answers: bool) {
        self.answered += 1;
        self.qtypes[qtype_bucket(qt)] += 1;
        self.rcodes[rcode_bucket(rc, empty_answers)] += 1;
    }

    fn flush(&mut self, metrics: &ServerMetrics, engine: &AuthoritativeEngine, elapsed_us: u64) {
        if self.udp_queries > 0 {
            metrics
                .udp_queries_total
                .fetch_add(self.udp_queries, Ordering::Relaxed);
            self.udp_queries = 0;
        }
        if self.answered > 0 {
            metrics
                .request_duration
                .observe_batch_us(elapsed_us, self.answered);
            self.answered = 0;
            for (dst, src) in metrics.qtype_queries.iter().zip(&mut self.qtypes) {
                if *src > 0 {
                    dst.fetch_add(*src, Ordering::Relaxed);
                    *src = 0;
                }
            }
            for (dst, src) in metrics.rcode_responses.iter().zip(&mut self.rcodes) {
                if *src > 0 {
                    dst.fetch_add(*src, Ordering::Relaxed);
                    *src = 0;
                }
            }
        }
        if self.cluster_queries > 0 {
            engine
                .metrics()
                .cluster_queries_total
                .fetch_add(self.cluster_queries, Ordering::Relaxed);
            self.cluster_queries = 0;
        }
        if self.cluster_nxdomain > 0 {
            engine
                .metrics()
                .cluster_nxdomain_total
                .fetch_add(self.cluster_nxdomain, Ordering::Relaxed);
            engine
                .metrics()
                .nxdomain_total
                .fetch_add(self.cluster_nxdomain, Ordering::Relaxed);
            self.cluster_nxdomain = 0;
        }
        if self.engine_queries > 0 {
            let total = engine
                .metrics()
                .queries_total
                .fetch_add(self.engine_queries, Ordering::Relaxed)
                .saturating_add(self.engine_queries);
            metrics.observe_query_spike(total);
            self.engine_queries = 0;
        }
        if self.malformed_packets > 0 {
            metrics
                .malformed_packets_total
                .fetch_add(self.malformed_packets, Ordering::Relaxed);
            self.malformed_packets = 0;
        }
        if self.formerr_responses > 0 {
            metrics
                .formerr_responses_total
                .fetch_add(self.formerr_responses, Ordering::Relaxed);
            self.formerr_responses = 0;
        }
    }
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn spawn_udp_worker(
    worker: BoundUdpWorker,
    engine: Arc<AuthoritativeEngine>,
    forwarder: Option<Arc<UpstreamForwarder>>,
    rrl: Arc<ShardedRrlLimiter>,
    cookies: Arc<DnsCookieEngine>,
    metrics: Arc<ServerMetrics>,
    mut shutdown: watch::Receiver<bool>,
) -> JoinHandle<()> {
    tokio::spawn(async move {
        let BoundUdpWorker { socket, state } = worker;
        let socket = Arc::new(socket);
        let mut scratch = Box::new(UdpWorkerScratch::new());

        loop {
            if *shutdown.borrow() {
                break;
            }
            tokio::select! {
                biased;
                changed = shutdown.changed() => {
                    if changed.is_err() || *shutdown.borrow() {
                        break;
                    }
                }
                ready = socket.readable() => {
                    if let Err(err) = ready {
                        if *shutdown.borrow() {
                            break;
                        }
                        warn!(error = %err, "UDP readable poll error");
                        continue;
                    }
                }
            }

            let mut batches_processed = 0usize;
            let mut burst_mode = false;
            while batches_processed < MAX_BATCHES_PER_YIELD {
                let (msg_count, drained_to_would_block) = if burst_mode {
                    let (n, hit_wb) = recv_mmsg_into(&socket, &state, &mut scratch, 0, &shutdown);
                    if n == 0 {
                        break;
                    }
                    (n, hit_wb)
                } else {
                    // Adaptive fast-probe: read slot 0 via direct `recvfrom` (zero `mmsghdr`
                    // setup). If slot 1 immediately hits `WouldBlock`, Tokio's edge-triggered
                    // `READABLE` bit is cleared in place and single-packet queries avoid all
                    // `recvmmsg` / `sendmmsg` batch setup. When slot 1 succeeds, escalate
                    // immediately to `recvmmsg` across the remaining `BATCH_SIZE - 2` slots.
                    let (len0, addr0) = match socket.try_recv_from(&mut scratch.rx_bufs[0]) {
                        Ok(pair) => pair,
                        Err(err) if err.kind() == std::io::ErrorKind::WouldBlock => break,
                        Err(err) => {
                            if !*shutdown.borrow() {
                                warn!(error = %err, "UDP recvfrom error");
                            }
                            break;
                        }
                    };
                    scratch.rx_meta[0] = RecvMeta {
                        addr: addr0,
                        len: len0,
                        stride: len0,
                        ecn: None,
                        dst_ip: None,
                    };

                    match socket.try_recv_from(&mut scratch.rx_bufs[1]) {
                        Ok((len1, addr1)) => {
                            scratch.rx_meta[1] = RecvMeta {
                                addr: addr1,
                                len: len1,
                                stride: len1,
                                ecn: None,
                                dst_ip: None,
                            };
                            burst_mode = true;
                            let (extra, hit_wb) =
                                recv_mmsg_into(&socket, &state, &mut scratch, 2, &shutdown);
                            (2 + extra, hit_wb)
                        }
                        Err(err) if err.kind() == std::io::ErrorKind::WouldBlock => (1, true),
                        Err(_) => (1, false),
                    }
                };

                process_batch(
                    &socket,
                    msg_count,
                    &mut scratch,
                    &engine,
                    forwarder.as_ref(),
                    &rrl,
                    &cookies,
                    &metrics,
                    &shutdown,
                )
                .await;

                batches_processed += 1;
                if *shutdown.borrow() || drained_to_would_block {
                    break;
                }
                if msg_count < BATCH_SIZE {
                    // Tail of a burst: drop back to lightweight `try_recv_from` on the next
                    // iteration so `WouldBlock` clears Tokio's edge-triggered readiness bit
                    // without paying a 32-header `recvmmsg(EAGAIN)` syscall.
                    burst_mode = false;
                }
            }

            if batches_processed == MAX_BATCHES_PER_YIELD && !*shutdown.borrow() {
                tokio::task::yield_now().await;
            }
        }
    })
}

fn recv_mmsg_into(
    socket: &UdpSocket,
    state: &UdpSocketState,
    scratch: &mut UdpWorkerScratch,
    start_slot: usize,
    shutdown: &watch::Receiver<bool>,
) -> (usize, bool) {
    if start_slot >= BATCH_SIZE {
        return (0, false);
    }
    let recv_res = socket.try_io(Interest::READABLE, || {
        let mut iovs = SmallVec::<[IoSliceMut<'_>; BATCH_SIZE]>::new();
        for slot in &mut scratch.rx_bufs[start_slot..] {
            iovs.push(IoSliceMut::new(slot));
        }
        state.recv(socket.into(), &mut iovs, &mut scratch.rx_meta[start_slot..])
    });

    match recv_res {
        Ok(0) => (0, true),
        Ok(n) => (n, false),
        Err(err) if err.kind() == std::io::ErrorKind::WouldBlock => (0, true),
        Err(err) => {
            if !*shutdown.borrow() {
                warn!(error = %err, "UDP recvmmsg error");
            }
            (0, true)
        }
    }
}

#[allow(clippy::too_many_arguments)]
async fn process_batch(
    socket: &Arc<UdpSocket>,
    msg_count: usize,
    scratch: &mut UdpWorkerScratch,
    engine: &AuthoritativeEngine,
    forwarder: Option<&Arc<UpstreamForwarder>>,
    rrl: &ShardedRrlLimiter,
    cookies: &DnsCookieEngine,
    metrics: &Arc<ServerMetrics>,
    shutdown: &watch::Receiver<bool>,
) {
    let now_instant = Instant::now();
    let now_unix = u32::try_from(current_unix_secs()).unwrap_or(u32::MAX);
    let mut counters = BatchCounters::default();
    let mut tx_count = 0usize;

    let bound = msg_count.min(BATCH_SIZE);
    let mut slot_idx = 0usize;
    let mut seg_offset = 0usize;

    while slot_idx < bound {
        {
            let snapshot = engine.load_zone_snapshot();
            let cluster_guard = engine.load_cluster_dns_snapshot();
            let cluster_ref = cluster_guard.as_ref().as_deref();
            while slot_idx < bound && tx_count < TX_BATCH_CAP {
                let meta = scratch.rx_meta[slot_idx];
                if meta.len == 0 {
                    if let Some(reply_len) = handle_datagram_into(
                        &[],
                        meta.addr,
                        now_instant,
                        now_unix,
                        &snapshot,
                        cluster_ref,
                        socket,
                        engine,
                        forwarder,
                        metrics,
                        rrl,
                        cookies,
                        &mut counters,
                        &mut scratch.tx_bufs[tx_count],
                        &mut scratch.encode_scratch,
                    ) {
                        scratch.tx_lens[tx_count] = reply_len;
                        scratch.tx_addrs[tx_count] = meta.addr;
                        tx_count += 1;
                    }
                    slot_idx += 1;
                    seg_offset = 0;
                    continue;
                }

                let total_len = meta.len.min(RX_SLOT_BYTES);
                let stride = if meta.stride == 0 {
                    total_len
                } else {
                    meta.stride
                };

                while seg_offset < total_len && tx_count < TX_BATCH_CAP {
                    let seg_end = (seg_offset + stride).min(total_len);
                    let packet = &scratch.rx_bufs[slot_idx][seg_offset..seg_end];
                    if let Some(reply_len) = handle_datagram_into(
                        packet,
                        meta.addr,
                        now_instant,
                        now_unix,
                        &snapshot,
                        cluster_ref,
                        socket,
                        engine,
                        forwarder,
                        metrics,
                        rrl,
                        cookies,
                        &mut counters,
                        &mut scratch.tx_bufs[tx_count],
                        &mut scratch.encode_scratch,
                    ) {
                        scratch.tx_lens[tx_count] = reply_len;
                        scratch.tx_addrs[tx_count] = meta.addr;
                        tx_count += 1;
                    }
                    seg_offset = seg_end;
                }

                if seg_offset >= total_len {
                    slot_idx += 1;
                    seg_offset = 0;
                }
            }
        }

        if tx_count == TX_BATCH_CAP {
            let elapsed_us = u64::try_from(now_instant.elapsed().as_micros()).unwrap_or(u64::MAX);
            counters.flush(metrics, engine, elapsed_us);
            flush_tx_batch(socket, scratch, tx_count, shutdown).await;
            tx_count = 0;
        }
    }

    let elapsed_us = u64::try_from(now_instant.elapsed().as_micros()).unwrap_or(u64::MAX);
    counters.flush(metrics, engine, elapsed_us);
    if tx_count > 0 {
        flush_tx_batch(socket, scratch, tx_count, shutdown).await;
    }
}

#[allow(clippy::too_many_arguments, clippy::too_many_lines)]
fn handle_datagram_into(
    packet: &[u8],
    peer_addr: SocketAddr,
    now_instant: Instant,
    now_unix: u32,
    snapshot: &ZoneSnapshot,
    cluster_dns: Option<&ClusterDnsSnapshot>,
    socket: &Arc<UdpSocket>,
    engine: &AuthoritativeEngine,
    forwarder: Option<&Arc<UpstreamForwarder>>,
    metrics: &Arc<ServerMetrics>,
    rrl: &ShardedRrlLimiter,
    cookies: &DnsCookieEngine,
    counters: &mut BatchCounters,
    tx_out: &mut [u8; MAX_UDP_SEND_BUF],
    encode_scratch: &mut Vec<u8>,
) -> Option<usize> {
    counters.udp_queries += 1;
    let ra_avail = forwarder.is_some();

    match inspect_fast_query(packet) {
        FastPacketDisposition::InboundResponse => None,
        FastPacketDisposition::MalformedHeader => {
            counters.malformed_packets += 1;
            debug!(%peer_addr, len = packet.len(), "truncated UDP DNS header");
            None
        }
        FastPacketDisposition::MalformedQuery { header, error } => {
            counters.malformed_packets += 1;
            debug!(error = %error, %peer_addr, "malformed UDP DNS packet");
            let len = encode_formerr_into_slice(header, tx_out)?;
            counters.formerr_responses += 1;
            counters.rcodes[rcode_bucket(RCode::FormErr, true)] += 1;
            Some(len)
        }
        FastPacketDisposition::Fast(fast) => {
            let max_bytes = fast.clamped_udp_max_bytes();
            let client_ip = peer_addr.ip();

            // Tier 1: Kubernetes Cluster DNS, NodeHosts, and reverse PTR.
            if let Some(cluster) = cluster_dns {
                if let Some((len, is_nx)) =
                    cluster.try_resolve_fast_udp_into(&fast, ra_avail, max_bytes, tx_out)
                {
                    counters.cluster_queries += 1;
                    counters.engine_queries += 1;
                    if is_nx {
                        counters.cluster_nxdomain += 1;
                        counters.record_outcome(fast.qtype, RCode::NxDomain, true);
                    } else {
                        counters.record_outcome(fast.qtype, RCode::NoError, false);
                    }
                    return Some(len);
                }

                // Fallback to full cluster resolution for SRV, multi-IP RR, pods insecure,
                // ExternalName CNAME chasing, NodeHosts, and reverse PTR.
                let query_msg = fast_query_to_message(&fast);
                match cluster.resolve(&query_msg, ra_avail) {
                    ClusterResolution::Answered(resp) => {
                        counters.cluster_queries += 1;
                        counters.engine_queries += 1;
                        counters.record_outcome(
                            fast.qtype,
                            resp.header.rcode,
                            resp.answers.is_empty(),
                        );
                        if resp.header.rcode == RCode::NxDomain {
                            counters.cluster_nxdomain += 1;
                        }
                        encode_scratch.clear();
                        encode_message_into(&resp, max_bytes, encode_scratch).ok()?;
                        let len = encode_scratch.len();
                        if len > tx_out.len() {
                            return None;
                        }
                        tx_out[..len].copy_from_slice(encode_scratch);
                        return Some(len);
                    }
                    ClusterResolution::ChaseExternalCname {
                        query_id,
                        rd,
                        cd,
                        question,
                        cname_record,
                        target,
                        qtype,
                        client_edns,
                    } => {
                        counters.cluster_queries += 1;
                        counters.engine_queries += 1;
                        if let Some(fwd) = forwarder
                            && rd
                            && let Some(permit) = fwd.try_acquire_inflight()
                        {
                            let fwd = Arc::clone(fwd);
                            let sock = Arc::clone(socket);
                            tokio::spawn(async move {
                                let _permit = permit;
                                let resp = fwd
                                    .chase_external_cname(
                                        query_id,
                                        rd,
                                        cd,
                                        question,
                                        cname_record,
                                        target,
                                        qtype,
                                        client_edns,
                                    )
                                    .await;
                                if let Ok(wire) = encode_message_owned(&resp, max_bytes) {
                                    let _ = sock.send_to(&wire, peer_addr).await;
                                }
                            });
                            return None;
                        }
                    }
                    ClusterResolution::Fallthrough => {}
                }
            }

            let cookie_eval =
                cookies.evaluate(fast.edns.and_then(|e| e.cookie), client_ip, now_unix);

            if cookie_eval.reject_badcookie {
                counters.engine_queries += 1;
                return encode_simple_fast_response(
                    &fast,
                    RCode::BadCookie,
                    false,
                    1232,
                    None,
                    cookie_eval.reply_cookie,
                    max_bytes,
                    tx_out,
                );
            }

            let matched_zone = snapshot.find_zone_canonical_wire(fast.canonical_qname.as_wire());

            // Tier 3: ForwardCache fast hit or async UpstreamForwarder miss (non-authoritative + RD=1).
            if matched_zone.is_none()
                && let Some(fwd) = forwarder
                && fast.header.rd
            {
                let do_bit = fast.do_bit();
                let key =
                    ForwardCacheKey::new(&fast.canonical_qname, fast.qtype, fast.qclass, do_bit);
                let q = DnsQuestion {
                    name: fast.canonical_qname.clone(),
                    qtype: fast.qtype,
                    qclass: fast.qclass,
                };
                if let Some(len) = fwd.cache().try_encode_udp_into(
                    &key,
                    fast.header.id,
                    fast.header.rd,
                    fast.header.cd,
                    q,
                    fast.edns.is_some(),
                    max_bytes,
                    now_instant,
                    tx_out,
                    encode_scratch,
                ) {
                    counters.engine_queries += 1;
                    counters.record_outcome(fast.qtype, RCode::NoError, false);
                    fwd.record_udp_cache_hit();
                    return Some(len);
                }

                // Cache miss -> spawn async singleflight forward without blocking UDP batch loop.
                counters.engine_queries += 1;
                if let Some(permit) = fwd.try_acquire_inflight() {
                    let query_msg = fast_query_to_message(&fast);
                    let fwd = Arc::clone(fwd);
                    let sock = Arc::clone(socket);
                    let mref = Arc::clone(metrics);
                    let qt = fast.qtype;
                    let t0 = Instant::now();
                    tokio::spawn(async move {
                        let _permit = permit;
                        let resp = fwd.forward_query_miss(&query_msg).await;
                        let us = u64::try_from(t0.elapsed().as_micros()).unwrap_or(u64::MAX);
                        mref.record_query_outcome(
                            qt,
                            resp.header.rcode,
                            resp.answers.is_empty(),
                            us,
                        );
                        if let Ok(wire) = encode_message_owned(&resp, max_bytes) {
                            let _ = sock.send_to(&wire, peer_addr).await;
                        }
                    });
                }
                return None;
            }

            if rrl.is_enabled() && !(cookie_eval.verified && cookies.bypass_rrl_on_valid_cookie()) {
                let target = match matched_zone {
                    None => RrlTarget::Refused,
                    Some(zone)
                        if !engine.may_have_acme_challenges()
                            && zone.is_guaranteed_nxdomain(&fast.canonical_qname) =>
                    {
                        RrlTarget::ZoneNxDomain {
                            canonical_zone_origin_wire: zone.origin.as_wire(),
                        }
                    }
                    Some(_) => RrlTarget::PositiveOrNoData {
                        canonical_qname_wire: fast.canonical_qname.as_wire(),
                        qtype: fast.qtype,
                    },
                };

                match rrl.check_target_at(client_ip, target, now_instant) {
                    RrlDecision::Allow => {}
                    RrlDecision::Drop => return None,
                    RrlDecision::Slip => {
                        return encode_slip_fast_response(
                            &fast,
                            matched_zone.is_some(),
                            cookie_eval.reply_cookie,
                            1232,
                            max_bytes,
                            tx_out,
                        );
                    }
                }
            }

            let ctx = QueryContext::with_time(client_ip, now_unix);
            let res = engine.resolve_fast_udp_into(
                snapshot,
                matched_zone,
                &fast,
                ctx,
                cookie_eval.reply_cookie,
                max_bytes,
                tx_out,
                encode_scratch,
                Some(&mut counters.engine_queries),
            );
            if let Some(len) = res {
                if ra_avail && fast.header.rd && len >= 4 {
                    tx_out[3] |= 0x80;
                }
                let rc = if len >= 4 {
                    RCode::from_u16(u16::from(tx_out[3] & 0x0F))
                } else {
                    RCode::NoError
                };
                let empty_ans = len >= 8 && tx_out[6] == 0 && tx_out[7] == 0;
                counters.record_outcome(fast.qtype, rc, empty_ans);
                return Some(len);
            }
            None
        }
        FastPacketDisposition::FallbackDecode => handle_fallback_datagram_into(
            packet,
            peer_addr,
            now_instant,
            now_unix,
            snapshot,
            cluster_dns,
            socket,
            engine,
            forwarder,
            rrl,
            counters,
            tx_out,
            encode_scratch,
        ),
    }
}

#[allow(clippy::too_many_arguments)]
fn handle_fallback_datagram_into(
    packet: &[u8],
    peer_addr: SocketAddr,
    now_instant: Instant,
    now_unix: u32,
    snapshot: &ZoneSnapshot,
    cluster_dns: Option<&ClusterDnsSnapshot>,
    socket: &Arc<UdpSocket>,
    engine: &AuthoritativeEngine,
    forwarder: Option<&Arc<UpstreamForwarder>>,
    rrl: &ShardedRrlLimiter,
    counters: &mut BatchCounters,
    tx_out: &mut [u8; MAX_UDP_SEND_BUF],
    encode_scratch: &mut Vec<u8>,
) -> Option<usize> {
    let query = match decode_message(packet) {
        Ok(msg) => msg,
        Err(err) => {
            counters.malformed_packets += 1;
            debug!(error = %err, %peer_addr, "malformed fallback UDP DNS packet");
            if let Ok(hdr) = DnsHeader::decode(packet)
                && !hdr.qr
                && let Some(len) = encode_formerr_into_slice(hdr, tx_out)
            {
                counters.formerr_responses += 1;
                return Some(len);
            }
            return None;
        }
    };

    if query.header.qr {
        return None;
    }

    let max_bytes = query.edns.as_ref().map_or(512, |opt| {
        usize::from(opt.udp_payload_size.clamp(512, 1232))
    });
    let ra_avail = forwarder.is_some();

    if let Some(cluster) = cluster_dns
        && let ClusterResolution::Answered(resp) = cluster.resolve(&query, ra_avail)
    {
        counters.cluster_queries += 1;
        counters.engine_queries += 1;
        if resp.header.rcode == RCode::NxDomain {
            counters.cluster_nxdomain += 1;
        }
        encode_scratch.clear();
        encode_message_into(&resp, max_bytes, encode_scratch).ok()?;
        let len = encode_scratch.len();
        if len > tx_out.len() {
            return None;
        }
        tx_out[..len].copy_from_slice(encode_scratch);
        return Some(len);
    }

    if let Some(q) = query.questions.first()
        && snapshot.find_zone(&q.name).is_none()
        && let Some(fwd) = forwarder
        && query.header.rd
    {
        counters.engine_queries += 1;
        if let Some(permit) = fwd.try_acquire_inflight() {
            let fwd = Arc::clone(fwd);
            let sock = Arc::clone(socket);
            tokio::spawn(async move {
                let _permit = permit;
                let resp = fwd.forward_query(&query).await;
                if let Ok(wire) = encode_message_owned(&resp, max_bytes) {
                    let _ = sock.send_to(&wire, peer_addr).await;
                }
            });
        }
        return None;
    }

    if rrl.is_enabled()
        && let Some(question) = query.questions.first()
    {
        match rrl.check_at(peer_addr.ip(), &question.name, question.qtype, now_instant) {
            RrlDecision::Allow => {}
            RrlDecision::Drop => return None,
            RrlDecision::Slip => {
                let aa = snapshot.find_zone(&question.name).is_some();
                let slip = build_slip_response(&query, aa);
                encode_message_into(&slip, max_bytes, encode_scratch).ok()?;
                let len = encode_scratch.len();
                if len > tx_out.len() {
                    return None;
                }
                tx_out[..len].copy_from_slice(encode_scratch);
                return Some(len);
            }
        }
    }

    let mut response = engine.resolve(&query, QueryContext::with_time(peer_addr.ip(), now_unix));
    if ra_avail && query.header.rd {
        response.header.ra = true;
    }
    match encode_message_into(&response, max_bytes, encode_scratch) {
        Ok(()) => {
            let len = encode_scratch.len();
            if len > tx_out.len() {
                return None;
            }
            tx_out[..len].copy_from_slice(encode_scratch);
            Some(len)
        }
        Err(err) => {
            debug!(error = %err, %peer_addr, max_bytes, "failed to encode UDP DNS response");
            None
        }
    }
}

fn fast_query_to_message(fast: &nozdormu_dns_wire::FastQuery<'_>) -> DnsMessage {
    let edns = fast.edns.map(|e| nozdormu_dns_wire::Edns0Opt {
        udp_payload_size: e.udp_payload_size,
        extended_rcode: e.extended_rcode,
        version: e.version,
        do_bit: e.do_bit,
        options: Vec::new(),
    });
    DnsMessage {
        header: DnsHeader {
            id: fast.header.id,
            qr: false,
            opcode: Opcode::Query,
            aa: false,
            tc: false,
            rd: fast.header.rd,
            ra: false,
            z: false,
            ad: fast.header.ad,
            cd: fast.header.cd,
            rcode: RCode::NoError,
            qd_count: 1,
            an_count: 0,
            ns_count: 0,
            ar_count: u16::from(edns.is_some()),
        },
        questions: vec![DnsQuestion {
            name: fast.canonical_qname.clone(),
            qtype: fast.qtype,
            qclass: fast.qclass,
        }],
        answers: Vec::new(),
        authorities: Vec::new(),
        additionals: Vec::new(),
        edns,
    }
}

fn encode_message_owned(
    msg: &DnsMessage,
    max_bytes: usize,
) -> Result<Vec<u8>, nozdormu_dns_wire::WireError> {
    let mut out = Vec::with_capacity(max_bytes.min(512));
    encode_message_into(msg, max_bytes.min(MAX_TCP_FRAME_LEN), &mut out)?;
    Ok(out)
}

#[cfg(target_os = "linux")]
async fn flush_tx_batch(
    socket: &UdpSocket,
    scratch: &UdpWorkerScratch,
    tx_count: usize,
    shutdown: &watch::Receiver<bool>,
) {
    use rustix::io::IoSlice;
    use rustix::net::addr::SocketAddrArg;
    use rustix::net::{MMsgHdr, SendAncillaryBuffer, SendFlags, SocketAddrAny};

    if tx_count == 1 {
        let payload = &scratch.tx_bufs[0][..scratch.tx_lens[0]];
        let addr = scratch.tx_addrs[0];
        match socket.try_send_to(payload, addr) {
            Ok(_) => return,
            Err(err) if err.kind() == std::io::ErrorKind::WouldBlock => {
                if !*shutdown.borrow() {
                    let _ = socket.send_to(payload, addr).await;
                }
                return;
            }
            Err(err) => {
                debug!(error = %err, peer_addr = %addr, "UDP try_send_to failed");
                return;
            }
        }
    }

    let mut sent_offset = 0usize;
    while sent_offset < tx_count {
        let count = tx_count - sent_offset;
        let send_res = socket.try_io(Interest::WRITABLE, || {
            let mut sock_addrs = SmallVec::<[SocketAddrAny; TX_BATCH_CAP]>::new();
            let mut iovs = SmallVec::<[[IoSlice<'_>; 1]; TX_BATCH_CAP]>::new();
            let mut cmsgs = SmallVec::<[SendAncillaryBuffer<'_, '_, '_>; TX_BATCH_CAP]>::new();
            for i in 0..count {
                let idx = sent_offset + i;
                sock_addrs.push(SocketAddrArg::as_any(&scratch.tx_addrs[idx]));
                iovs.push([IoSlice::new(&scratch.tx_bufs[idx][..scratch.tx_lens[idx]])]);
                cmsgs.push(SendAncillaryBuffer::default());
            }

            let mut hdrs = SmallVec::<[MMsgHdr<'_>; TX_BATCH_CAP]>::new();
            for ((addr_any, iov), ctrl) in sock_addrs.iter().zip(iovs.iter()).zip(cmsgs.iter_mut())
            {
                hdrs.push(MMsgHdr::new_with_addr(addr_any, iov, ctrl));
            }

            rustix::net::sendmmsg(socket, &mut hdrs, SendFlags::DONTWAIT)
                .map_err(std::io::Error::from)
        });

        match send_res {
            Ok(0) => break,
            Ok(n) => {
                sent_offset += n;
            }
            Err(err) if err.kind() == std::io::ErrorKind::WouldBlock => {
                if *shutdown.borrow() || socket.writable().await.is_err() {
                    break;
                }
            }
            Err(err) => {
                debug!(error = %err, "UDP sendmmsg batch failed");
                break;
            }
        }
    }
}

#[cfg(not(target_os = "linux"))]
async fn flush_tx_batch(
    socket: &UdpSocket,
    scratch: &UdpWorkerScratch,
    tx_count: usize,
    _shutdown: &watch::Receiver<bool>,
) {
    for idx in 0..tx_count {
        if let Err(err) = socket
            .send_to(
                &scratch.tx_bufs[idx][..scratch.tx_lens[idx]],
                scratch.tx_addrs[idx],
            )
            .await
        {
            debug!(error = %err, peer_addr = %scratch.tx_addrs[idx], "UDP send_to failed");
        }
    }
}

pub(crate) fn build_formerr_from_header(hdr: DnsHeader) -> DnsMessage {
    DnsMessage {
        header: DnsHeader {
            id: hdr.id,
            qr: true,
            opcode: hdr.opcode,
            aa: false,
            tc: false,
            rd: hdr.rd,
            ra: false,
            z: false,
            ad: false,
            cd: hdr.cd,
            rcode: RCode::FormErr,
            qd_count: 0,
            an_count: 0,
            ns_count: 0,
            ar_count: 0,
        },
        questions: Vec::new(),
        answers: Vec::new(),
        authorities: Vec::new(),
        additionals: Vec::new(),
        edns: None,
    }
}
