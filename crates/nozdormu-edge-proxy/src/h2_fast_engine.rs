//! Direct zero-`HeaderMap`, zero-allocation RFC 9113 HTTP/2 ingress engine for pure local
//! `Static` and `Module` deployments (bypassing `h2` crate slab/flow-control/`HeaderMap`
//! overhead on steady-state responses while preserving full RFC 9113 + HPACK compliance).

use std::cell::RefCell;
use std::collections::VecDeque;
use std::io::{self, IoSlice, Write as _};
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll, Waker};
use std::time::{Duration, Instant};

use bytes::{Buf as _, Bytes, BytesMut};
use nozdormu_edge_static::{StaticFileServer, StaticResponse};
use nozdormu_edge_upstream::IngressTransportTuning;
use rustc_hash::FxHashMap;
use smallvec::SmallVec;
use tokio::io::{AsyncBufRead as _, AsyncBufReadExt as _, AsyncReadExt as _, AsyncWriteExt as _};
use tokio::net::TcpStream;
use tokio::sync::watch;

use crate::h2_hpack::{
    DecodedH2Headers, H2HeaderError, HPACK_MAX_HEADER_LIST_SIZE, HpackDecoder, HpackEncoder,
};
use crate::module::{EdgeModule, ModuleCapabilities, ModuleRequest, ModuleResponse};
use crate::pipeline::{IngressProtocol, ProxyPipeline};

const H2_PREFACE: &[u8; 24] = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n";
const H2_FRAME_HEADER_LEN: usize = 9;
const H2_MAX_FRAME_SIZE_DEFAULT: usize = 16_384;
const H2_MAX_CONCURRENT_STREAMS: u32 = 256;
const H2_INITIAL_WINDOW_SIZE_DEFAULT: i64 = 65_535;
const H2_SERVER_STREAM_WINDOW: u32 = 1_048_576;
const H2_SERVER_CONN_WINDOW: u32 = 16 * 1024 * 1024;
const H2_MAX_WINDOW_SIZE: i64 = 0x7fff_ffff;
const H2_READ_BUF_CAP: usize = 2 * 1024;
const H2_WRITE_BUF_CAP: usize = 32 * 1024;
const H2_FLUSH_AT: usize = 96 * 1024;
const H2_LARGE_DATA_REF_MIN_BYTES: usize = H2_MAX_FRAME_SIZE_DEFAULT;
const H2_TLS_MAX_PLAINTEXT: usize = 16 * 1024;

thread_local! {
    static TL_H2_TLS_STAGE: RefCell<Vec<u8>> = const { RefCell::new(Vec::new()) };
}

#[inline]
fn advance_h2_slices(slices: &[&[u8]], idx: &mut usize, off: &mut usize, mut n: usize) {
    while *idx < slices.len() && n > 0 {
        let rem = slices[*idx].len() - *off;
        if n >= rem {
            n -= rem;
            *idx += 1;
            *off = 0;
        } else {
            *off += n;
            n = 0;
        }
    }
}
const H2_MAX_DRAIN_RECORDS: usize = 8;
const H2_RECENT_CLOSED_CAP: usize = 64;
const H2_INDEXED_MEMO_MAX_BYTES: usize = 64;
const H2_INDEXED_MEMO_SLOTS: usize = 64;
const H2_INDEXED_MEMO_WAYS: usize = 4;
const H2_INDEXED_MEMO_SETS: usize = H2_INDEXED_MEMO_SLOTS / H2_INDEXED_MEMO_WAYS;

#[inline]
fn memo_set_base(block: &[u8]) -> usize {
    use std::hash::Hasher as _;
    let mut hasher = rustc_hash::FxHasher::default();
    hasher.write(block);
    let h = hasher.finish();
    (usize::try_from((h ^ (h >> 17)) & ((H2_INDEXED_MEMO_SETS - 1) as u64)).unwrap_or(0))
        * H2_INDEXED_MEMO_WAYS
}

const FRAME_DATA: u8 = 0x0;
const FRAME_HEADERS: u8 = 0x1;
const FRAME_PRIORITY: u8 = 0x2;
const FRAME_RST_STREAM: u8 = 0x3;
const FRAME_SETTINGS: u8 = 0x4;
const FRAME_PUSH_PROMISE: u8 = 0x5;
const FRAME_PING: u8 = 0x6;
const FRAME_GOAWAY: u8 = 0x7;
const FRAME_WINDOW_UPDATE: u8 = 0x8;
const FRAME_CONTINUATION: u8 = 0x9;

const FLAG_END_STREAM: u8 = 0x1;
const FLAG_ACK: u8 = 0x1;
const FLAG_END_HEADERS: u8 = 0x4;
const FLAG_PADDED: u8 = 0x8;
const FLAG_PRIORITY: u8 = 0x20;

const ERR_NO_ERROR: u32 = 0x0;
const ERR_PROTOCOL_ERROR: u32 = 0x1;
const ERR_FLOW_CONTROL_ERROR: u32 = 0x3;
const ERR_STREAM_CLOSED: u32 = 0x5;
const ERR_FRAME_SIZE_ERROR: u32 = 0x6;
const ERR_COMPRESSION_ERROR: u32 = 0x9;

#[derive(Clone)]
enum CachedH2Target {
    Static(Arc<StaticFileServer>),
    Module {
        module: Arc<dyn EdgeModule>,
        caps: ModuleCapabilities,
    },
}

enum ResolvedH2Target {
    CachedSlot(usize),
    Uncached(CachedH2Target),
}

#[derive(Clone)]
enum CachedH2Path {
    Exact(SmallVec<[u8; 32]>),
    Prefix(SmallVec<[u8; 32]>),
}

impl CachedH2Path {
    #[inline]
    fn matches(&self, path: &[u8]) -> bool {
        match self {
            Self::Exact(p) => path == p.as_slice(),
            Self::Prefix(pfx) => {
                let p = pfx.as_slice();
                path == p
                    || (path.len() > p.len()
                        && path.starts_with(p)
                        && (p.ends_with(b"/") || path[p.len()] == b'/'))
            }
        }
    }
}

struct CachedH2Route {
    epoch: u64,
    host: SmallVec<[u8; 32]>,
    path: CachedH2Path,
    target: CachedH2Target,
}

struct PendingCont {
    stream_id: u32,
    end_stream: bool,
    is_trailers: bool,
    buf: Vec<u8>,
}

struct RecvBodyState {
    target: CachedH2Target,
    method: SmallVec<[u8; 8]>,
    path: SmallVec<[u8; 64]>,
    query: SmallVec<[u8; 64]>,
    headers: SmallVec<[(Vec<u8>, Vec<u8>); 8]>,
    accept_encoding: Option<String>,
    range: Option<String>,
    expected_cl: Option<u64>,
    max_body_bytes: usize,
    is_head: bool,
    body: Vec<u8>,
}

struct PendingSendState {
    data: Bytes,
    offset: usize,
    window: i64,
}

struct ActiveH2Stream {
    recv: Option<RecvBodyState>,
    send: Option<PendingSendState>,
    send_window: i64,
    recv_window: i64,
    peer_closed: bool,
}

#[derive(Clone)]
struct MemoStaticHit {
    resp: StaticResponse,
    hpack_bytes: [u8; 5],
    hpack_len: u8,
    enc_epoch: u64,
    cached_at: Instant,
    epoch: u64,
}

#[derive(Clone)]
struct IndexedH2Memo {
    raw_block: [u8; H2_INDEXED_MEMO_MAX_BYTES],
    raw_len: u8,
    table_epoch: u64,
    router_epoch: u64,
    route_slot: u8,
    is_head: bool,
    method: SmallVec<[u8; 8]>,
    path: SmallVec<[u8; 48]>,
    query: SmallVec<[u8; 32]>,
    accept_encoding: Option<SmallVec<[u8; 32]>>,
    static_hit: Option<MemoStaticHit>,
}

struct H2FastConn {
    pipeline: Arc<ProxyPipeline>,
    local_port: u16,
    tls_sni: Option<String>,
    hpack_dec: HpackDecoder,
    hpack_enc: HpackEncoder,
    decoded: DecodedH2Headers,
    hpack_scratch: Vec<u8>,
    mod_resp: ModuleResponse,
    route_cache: [Option<CachedH2Route>; 4],
    cache_cursor: usize,
    indexed_memo: Option<Box<[Option<IndexedH2Memo>; H2_INDEXED_MEMO_SLOTS]>>,
    memo_way_cursor: [u8; H2_INDEXED_MEMO_SETS],
    approx_now: Instant,
    write_buf: BytesMut,
    large_data_refs: SmallVec<[(usize, Bytes); 16]>,
    large_data_total: usize,
    expecting_cont: Option<PendingCont>,
    last_client_stream_id: u32,
    all_odd_contiguous: bool,
    recent_closed: [u32; H2_RECENT_CLOSED_CAP],
    recent_closed_idx: usize,
    active_streams: FxHashMap<u32, ActiveH2Stream>,
    blocked_send_queue: VecDeque<u32>,
    peer_initial_window_size: i64,
    peer_max_frame_size: usize,
    conn_send_window: i64,
    conn_recv_window: i64,
    goaway_sent: bool,
    should_close: bool,
}

impl H2FastConn {
    fn new(pipeline: Arc<ProxyPipeline>, local_port: u16, tls_sni: Option<String>) -> Self {
        let mut hpack_dec = HpackDecoder::default();
        hpack_dec.set_hard_max(4096);
        let mut write_buf = BytesMut::with_capacity(H2_WRITE_BUF_CAP);
        write_server_preface(&mut write_buf);
        Self {
            pipeline,
            local_port,
            tls_sni,
            hpack_dec,
            hpack_enc: HpackEncoder::new(),
            decoded: DecodedH2Headers::new(),
            hpack_scratch: Vec::with_capacity(128),
            mod_resp: ModuleResponse::new(),
            route_cache: [None, None, None, None],
            cache_cursor: 0,
            indexed_memo: None,
            memo_way_cursor: [0; H2_INDEXED_MEMO_SETS],
            approx_now: Instant::now(),
            write_buf,
            large_data_refs: SmallVec::new(),
            large_data_total: 0,
            expecting_cont: None,
            last_client_stream_id: 0,
            all_odd_contiguous: true,
            recent_closed: [0; H2_RECENT_CLOSED_CAP],
            recent_closed_idx: 0,
            active_streams: FxHashMap::default(),
            blocked_send_queue: VecDeque::new(),
            peer_initial_window_size: H2_INITIAL_WINDOW_SIZE_DEFAULT,
            peer_max_frame_size: H2_MAX_FRAME_SIZE_DEFAULT,
            conn_send_window: H2_INITIAL_WINDOW_SIZE_DEFAULT,
            conn_recv_window: i64::from(H2_SERVER_CONN_WINDOW),
            goaway_sent: false,
            should_close: false,
        }
    }

    #[inline]
    fn mark_closed(&mut self, sid: u32) {
        self.recent_closed[self.recent_closed_idx] = sid;
        self.recent_closed_idx = (self.recent_closed_idx + 1) & (H2_RECENT_CLOSED_CAP - 1);
    }

    #[inline]
    fn was_opened_and_closed(&self, sid: u32) -> bool {
        if sid == 0 || sid & 1 == 0 || sid > self.last_client_stream_id {
            return false;
        }
        if self.all_odd_contiguous {
            return true;
        }
        self.recent_closed.contains(&sid)
    }

    #[inline]
    fn send_goaway(&mut self, error_code: u32) {
        if !self.goaway_sent {
            self.goaway_sent = true;
            write_frame_header(&mut self.write_buf, 8, FRAME_GOAWAY, 0, 0);
            self.write_buf
                .extend_from_slice(&self.last_client_stream_id.to_be_bytes());
            self.write_buf.extend_from_slice(&error_code.to_be_bytes());
        }
        self.should_close = true;
    }

    #[inline]
    fn send_rst_stream(&mut self, sid: u32, error_code: u32) {
        write_frame_header(&mut self.write_buf, 4, FRAME_RST_STREAM, 0, sid);
        self.write_buf.extend_from_slice(&error_code.to_be_bytes());
        self.active_streams.remove(&sid);
        self.mark_closed(sid);
    }

    #[inline]
    fn send_window_update(&mut self, sid: u32, inc: u32) {
        write_frame_header(&mut self.write_buf, 4, FRAME_WINDOW_UPDATE, 0, sid);
        self.write_buf
            .extend_from_slice(&(inc & 0x7fff_ffff).to_be_bytes());
    }

    #[inline]
    fn queued_wire_bytes(&self) -> usize {
        self.write_buf.len() + self.large_data_total
    }

    #[inline]
    fn has_queued_writes(&self) -> bool {
        !self.write_buf.is_empty() || !self.large_data_refs.is_empty()
    }

    #[inline]
    fn probe_route_cache(&self, raw_host: &[u8], path_bytes: &[u8]) -> Option<usize> {
        let epoch = self.pipeline.router_epoch();
        for (idx, slot) in self.route_cache.iter().enumerate() {
            if let Some(slot) = slot.as_ref()
                && slot.epoch == epoch
                && slot.host.as_slice() == raw_host
                && slot.path.matches(path_bytes)
            {
                return Some(idx);
            }
        }
        None
    }

    #[inline]
    fn refresh_clock(&mut self) {
        self.approx_now = Instant::now();
    }

    #[inline]
    #[allow(clippy::too_many_arguments)]
    fn record_indexed_memo(
        &mut self,
        block: &[u8],
        slot: usize,
        method_span: crate::h2_hpack::Span,
        path_span: (usize, usize),
        query_span: (usize, usize),
        is_head: bool,
        static_resp: Option<&StaticResponse>,
    ) {
        if self.decoded.content_length.is_some_and(|c| c != 0) || self.decoded.range().is_some() {
            return;
        }
        let Some(entry) = self.route_cache[slot].as_ref() else {
            return;
        };
        let can_store = match &entry.target {
            CachedH2Target::Static(_) => true,
            CachedH2Target::Module { caps, .. } => !caps.needs_headers,
        };
        if !can_store {
            return;
        }
        let method = method_span.slice(&self.decoded.arena);
        let path = &self.decoded.arena[path_span.0..path_span.1];
        let query = &self.decoded.arena[query_span.0..query_span.1];
        let ae = self.decoded.accept_encoding();
        if method.len() > 8
            || path.len() > 48
            || query.len() > 32
            || ae.is_some_and(|s| s.len() > 32)
        {
            return;
        }
        let Ok(raw_len) = u8::try_from(block.len()) else {
            return;
        };
        let Ok(route_slot) = u8::try_from(slot) else {
            return;
        };
        let static_hit = match (&entry.target, static_resp) {
            (CachedH2Target::Static(srv), Some(sr))
                if !srv.revalidate_ttl().is_zero()
                    && sr.status == http::StatusCode::OK
                    && sr.content_range.is_none() =>
            {
                let (hpack_bytes, hpack_len) = self
                    .try_encode_static_h2_indexed(sr)
                    .unwrap_or(([0u8; 5], 0));
                Some(MemoStaticHit {
                    resp: sr.clone(),
                    hpack_bytes,
                    hpack_len,
                    enc_epoch: self.hpack_enc.table_epoch(),
                    cached_at: self.approx_now,
                    epoch: srv.fast_epoch(),
                })
            }
            _ => None,
        };
        let memo_tbl = self
            .indexed_memo
            .get_or_insert_with(|| Box::new(std::array::from_fn(|_| None)));
        let mut raw_block = [0u8; H2_INDEXED_MEMO_MAX_BYTES];
        raw_block[..block.len()].copy_from_slice(block);
        let base = memo_set_base(block);
        let set_idx = base / H2_INDEXED_MEMO_WAYS;
        let mut idx = base + usize::from(self.memo_way_cursor[set_idx]);
        let mut found_empty = false;
        for offset in 0..H2_INDEXED_MEMO_WAYS {
            if memo_tbl[base + offset].is_none() {
                idx = base + offset;
                found_empty = true;
                break;
            }
        }
        if !found_empty {
            self.memo_way_cursor[set_idx] = (self.memo_way_cursor[set_idx] + 1) & 3;
        }
        memo_tbl[idx] = Some(IndexedH2Memo {
            raw_block,
            raw_len,
            table_epoch: self.hpack_dec.table_epoch(),
            router_epoch: entry.epoch,
            route_slot,
            is_head,
            method: SmallVec::from_slice(method),
            path: SmallVec::from_slice(path),
            query: SmallVec::from_slice(query),
            accept_encoding: ae.map(|s| SmallVec::from_slice(s.as_bytes())),
            static_hit,
        });
    }

    #[inline]
    #[allow(clippy::too_many_arguments)]
    fn dispatch_end_stream_cached(
        &mut self,
        sid: u32,
        slot: usize,
        method_span: crate::h2_hpack::Span,
        path_span: (usize, usize),
        query_span: (usize, usize),
        is_head: bool,
        memo_raw: Option<&[u8]>,
    ) {
        let Some(entry) = self.route_cache[slot].as_ref() else {
            self.send_simple_text(sid, 404, b"no matching route");
            return;
        };
        let path_cmp = &self.decoded.arena[path_span.0..path_span.1];
        let static_resp: Option<StaticResponse> = match &entry.target {
            CachedH2Target::Static(srv) => {
                let Ok(path_str) = std::str::from_utf8(path_cmp) else {
                    self.send_simple_text(sid, 400, b"Bad Request");
                    return;
                };
                let method = method_span.slice(&self.decoded.arena);
                let accept_enc = self.decoded.accept_encoding();
                let range_hdr = self.decoded.range();
                Some(srv.serve_raw(method, path_str, accept_enc, range_hdr))
            }
            CachedH2Target::Module { module, caps } => {
                let method = method_span.slice(&self.decoded.arena);
                let query_bytes = &self.decoded.arena[query_span.0..query_span.1];
                let mut hdr_pairs: SmallVec<[(&[u8], &[u8]); 16]> = SmallVec::new();
                if caps.needs_headers {
                    hdr_pairs.reserve(self.decoded.headers.len());
                    for (n, v) in &self.decoded.headers {
                        hdr_pairs
                            .push((n.slice(&self.decoded.arena), v.slice(&self.decoded.arena)));
                    }
                }
                let mreq = ModuleRequest {
                    method,
                    path: path_cmp,
                    query: query_bytes,
                    headers: &hdr_pairs,
                    body: &[],
                    protocol: IngressProtocol::Http2,
                    is_tls: true,
                };
                self.mod_resp.clear();
                module.handle(&mreq, &mut self.mod_resp);
                None
            }
        };
        if let Some(raw_block) = memo_raw {
            self.record_indexed_memo(
                raw_block,
                slot,
                method_span,
                path_span,
                query_span,
                is_head,
                static_resp.as_ref(),
            );
        }
        if let Some(sresp) = static_resp {
            self.send_static_response(sid, &sresp);
        } else {
            self.send_module_response(sid, is_head);
        }
    }

    fn resolve_target(&mut self, raw_host: &[u8], path_bytes: &[u8]) -> Option<ResolvedH2Target> {
        let epoch = self.pipeline.router_epoch();
        if let Some(idx) = self.probe_route_cache(raw_host, path_bytes) {
            return Some(ResolvedH2Target::CachedSlot(idx));
        }
        let path_str = std::str::from_utf8(path_bytes).ok()?;
        let host_str = std::str::from_utf8(raw_host).ok()?;
        let mut norm_buf = [0u8; 256];
        let norm_host = normalize_host_inline(host_str, &mut norm_buf)?;
        let (target, cache_path) = self.pipeline.with_router(|router| {
            if self.tls_sni.is_some()
                && router.is_misdirected_https(
                    Some(self.local_port),
                    self.tls_sni.as_deref(),
                    norm_host,
                )
            {
                return None;
            }
            let m = router.resolve_fast(Some(self.local_port), norm_host, path_str)?;
            let target = if m.route.spec.static_dir.is_some() {
                let srv = self.pipeline.static_server_for_route(&m.route.spec.id)?;
                CachedH2Target::Static(srv)
            } else {
                let mod_name = m.route.spec.module.as_ref()?;
                let module = Arc::clone(self.pipeline.modules().get(mod_name)?);
                let caps = module.capabilities();
                CachedH2Target::Module { module, caps }
            };
            let cache_path = if m.is_leaf_prefix {
                let pfx = &path_bytes[..m.matched_prefix_len.min(path_bytes.len())];
                (pfx.len() <= 64).then(|| CachedH2Path::Prefix(SmallVec::from_slice(pfx)))
            } else {
                (path_bytes.len() <= 64)
                    .then(|| CachedH2Path::Exact(SmallVec::from_slice(path_bytes)))
            };
            Some((target, cache_path))
        })?;
        if let Some(cp) = cache_path
            && raw_host.len() <= 64
        {
            let slot = self.cache_cursor;
            self.route_cache[slot] = Some(CachedH2Route {
                epoch,
                host: SmallVec::from_slice(raw_host),
                path: cp,
                target,
            });
            self.cache_cursor = (slot + 1) & 3;
            return Some(ResolvedH2Target::CachedSlot(slot));
        }
        Some(ResolvedH2Target::Uncached(target))
    }

    fn process_frame(&mut self, frame_type: u8, flags: u8, sid: u32, payload: &[u8]) {
        if let Some(ref cont) = self.expecting_cont
            && (frame_type != FRAME_CONTINUATION || sid != cont.stream_id)
        {
            self.send_goaway(ERR_PROTOCOL_ERROR);
            return;
        }
        match frame_type {
            FRAME_HEADERS => self.handle_headers(flags, sid, payload),
            FRAME_DATA => self.handle_data(flags, sid, payload),
            FRAME_CONTINUATION => self.handle_continuation(flags, sid, payload),
            FRAME_SETTINGS => self.handle_settings(flags, sid, payload),
            FRAME_PING => self.handle_ping(flags, sid, payload),
            FRAME_WINDOW_UPDATE => self.handle_window_update(sid, payload),
            FRAME_RST_STREAM => self.handle_rst_stream(sid, payload),
            FRAME_PRIORITY => self.handle_priority(sid, payload),
            FRAME_GOAWAY => self.handle_goaway(sid, payload),
            FRAME_PUSH_PROMISE => self.send_goaway(ERR_PROTOCOL_ERROR),
            _ => {}
        }
    }

    fn handle_headers(&mut self, flags: u8, sid: u32, mut payload: &[u8]) {
        if sid == 0 || sid & 1 == 0 {
            self.send_goaway(ERR_PROTOCOL_ERROR);
            return;
        }
        if flags & FLAG_PADDED != 0 {
            let Some(&pad_len) = payload.first() else {
                self.send_goaway(ERR_PROTOCOL_ERROR);
                return;
            };
            payload = &payload[1..];
            if usize::from(pad_len) >= payload.len() {
                self.send_goaway(ERR_PROTOCOL_ERROR);
                return;
            }
            payload = &payload[..payload.len() - usize::from(pad_len)];
        }
        if flags & FLAG_PRIORITY != 0 {
            if payload.len() < 5 {
                self.send_goaway(ERR_FRAME_SIZE_ERROR);
                return;
            }
            let dep =
                u32::from_be_bytes([payload[0], payload[1], payload[2], payload[3]]) & 0x7fff_ffff;
            if dep == sid {
                self.send_rst_stream(sid, ERR_PROTOCOL_ERROR);
                return;
            }
            payload = &payload[5..];
        }
        let end_stream = flags & FLAG_END_STREAM != 0;
        let end_headers = flags & FLAG_END_HEADERS != 0;
        let is_trailers = if sid <= self.last_client_stream_id {
            if self
                .active_streams
                .get(&sid)
                .is_some_and(|s| s.recv.is_some() && !s.peer_closed)
            {
                if !end_stream {
                    self.send_rst_stream(sid, ERR_PROTOCOL_ERROR);
                    return;
                }
                true
            } else {
                self.send_goaway(if self.was_opened_and_closed(sid) {
                    ERR_STREAM_CLOSED
                } else {
                    ERR_PROTOCOL_ERROR
                });
                return;
            }
        } else {
            false
        };

        if !end_headers {
            if payload.len() > HPACK_MAX_HEADER_LIST_SIZE {
                self.send_goaway(ERR_COMPRESSION_ERROR);
                return;
            }
            let mut buf = Vec::with_capacity(payload.len().max(1024));
            buf.extend_from_slice(payload);
            self.expecting_cont = Some(PendingCont {
                stream_id: sid,
                end_stream,
                is_trailers,
                buf,
            });
            return;
        }
        self.finish_headers(sid, end_stream, is_trailers, payload);
    }

    fn handle_continuation(&mut self, flags: u8, sid: u32, payload: &[u8]) {
        let Some(mut cont) = self.expecting_cont.take() else {
            self.send_goaway(ERR_PROTOCOL_ERROR);
            return;
        };
        if cont.stream_id != sid {
            self.send_goaway(ERR_PROTOCOL_ERROR);
            return;
        }
        if cont.buf.len().saturating_add(payload.len()) > HPACK_MAX_HEADER_LIST_SIZE {
            self.send_goaway(ERR_COMPRESSION_ERROR);
            return;
        }
        cont.buf.extend_from_slice(payload);
        if flags & FLAG_END_HEADERS == 0 {
            self.expecting_cont = Some(cont);
            return;
        }
        let end_stream = cont.end_stream;
        let is_trailers = cont.is_trailers;
        let block = cont.buf;
        self.finish_headers(sid, end_stream, is_trailers, &block);
    }

    #[allow(clippy::too_many_lines)]
    fn try_dispatch_indexed_memo(&mut self, sid: u32, block: &[u8]) -> bool {
        let Some(ref mut memo_tbl) = self.indexed_memo else {
            return false;
        };
        let tbl_ep = self.hpack_dec.table_epoch();
        let rtr_ep = self.pipeline.router_epoch();
        let enc_ep = self.hpack_enc.table_epoch();
        let now = self.approx_now;
        let base = memo_set_base(block);
        let mut inline_dispatched = false;
        let mut hpack_hit: Option<([u8; 5], u8, Bytes)> = None;
        let mut hit: Option<(bool, Option<StaticResponse>)> = None;
        let mut refresh_hpack_slot: Option<(usize, StaticResponse)> = None;
        let max_fs = self.peer_max_frame_size.max(H2_MAX_FRAME_SIZE_DEFAULT);
        let avail = self.conn_send_window.min(self.peer_initial_window_size);
        for slot_idx in base..base + H2_INDEXED_MEMO_WAYS {
            if let Some(m) = memo_tbl[slot_idx].as_mut()
                && usize::from(m.raw_len) == block.len()
                && m.table_epoch == tbl_ep
                && m.router_epoch == rtr_ep
                && &m.raw_block[..block.len()] == block
                && let Some(entry) = self.route_cache[usize::from(m.route_slot)].as_ref()
                && entry.epoch == rtr_ep
            {
                match &entry.target {
                    CachedH2Target::Static(srv) => {
                        let ttl = srv.revalidate_ttl();
                        let cur_ep = srv.fast_epoch();
                        if !ttl.is_zero()
                            && let Some(ref sh) = m.static_hit
                            && sh.epoch == cur_ep
                            && now.saturating_duration_since(sh.cached_at) < ttl
                        {
                            if !m.is_head && sh.hpack_len > 0 && sh.enc_epoch == enc_ep {
                                let body_bytes = sh.resp.body.as_ref();
                                let hlen = usize::from(sh.hpack_len);
                                if body_bytes.len() < H2_LARGE_DATA_REF_MIN_BYTES
                                    && avail >= to_i64(body_bytes.len())
                                {
                                    write_frame_header(
                                        &mut self.write_buf,
                                        hlen,
                                        FRAME_HEADERS,
                                        FLAG_END_HEADERS,
                                        sid,
                                    );
                                    self.write_buf.extend_from_slice(&sh.hpack_bytes[..hlen]);
                                    write_data_slice_contiguous(
                                        &mut self.write_buf,
                                        sid,
                                        body_bytes,
                                        max_fs,
                                    );
                                    self.conn_send_window -= to_i64(body_bytes.len());
                                    inline_dispatched = true;
                                } else {
                                    hpack_hit =
                                        Some((sh.hpack_bytes, sh.hpack_len, sh.resp.body.clone()));
                                }
                            } else {
                                hit = Some((m.is_head, Some(sh.resp.clone())));
                            }
                        } else if let Ok(path_str) = std::str::from_utf8(m.path.as_slice()) {
                            let ae = m
                                .accept_encoding
                                .as_ref()
                                .and_then(|v| std::str::from_utf8(v.as_slice()).ok());
                            let fresh = srv.serve_raw(m.method.as_slice(), path_str, ae, None);
                            if !ttl.is_zero()
                                && fresh.status == http::StatusCode::OK
                                && fresh.content_range.is_none()
                            {
                                refresh_hpack_slot = Some((slot_idx, fresh.clone()));
                                m.static_hit = Some(MemoStaticHit {
                                    resp: fresh.clone(),
                                    hpack_bytes: [0u8; 5],
                                    hpack_len: 0,
                                    enc_epoch: enc_ep,
                                    cached_at: now,
                                    epoch: srv.fast_epoch(),
                                });
                            } else {
                                m.static_hit = None;
                            }
                            hit = Some((m.is_head, Some(fresh)));
                        }
                    }
                    CachedH2Target::Module { module, caps } => {
                        if !caps.needs_headers {
                            let mreq = ModuleRequest {
                                method: m.method.as_slice(),
                                path: m.path.as_slice(),
                                query: m.query.as_slice(),
                                headers: &[],
                                body: &[],
                                protocol: IngressProtocol::Http2,
                                is_tls: true,
                            };
                            self.mod_resp.clear();
                            module.handle(&mreq, &mut self.mod_resp);
                            hit = Some((m.is_head, None));
                        }
                    }
                }
                break;
            }
        }
        if inline_dispatched {
            self.mark_closed(sid);
            return true;
        }
        if let Some((hbytes, hlen, body)) = hpack_hit {
            write_frame_header(
                &mut self.write_buf,
                usize::from(hlen),
                FRAME_HEADERS,
                FLAG_END_HEADERS,
                sid,
            );
            self.write_buf
                .extend_from_slice(&hbytes[..usize::from(hlen)]);
            self.write_data_or_queue(sid, body);
            return true;
        }
        if let Some((slot_idx, ref sr)) = refresh_hpack_slot
            && let Some((hbytes, hlen)) = self.try_encode_static_h2_indexed(sr)
            && let Some(ref mut memo_tbl) = self.indexed_memo
            && let Some(Some(m)) = memo_tbl.get_mut(slot_idx)
            && let Some(ref mut sh) = m.static_hit
        {
            sh.hpack_bytes = hbytes;
            sh.hpack_len = hlen;
            sh.enc_epoch = self.hpack_enc.table_epoch();
        }
        if let Some((is_head, static_opt)) = hit {
            if let Some(sresp) = static_opt {
                self.send_static_response(sid, &sresp);
            } else {
                self.send_module_response(sid, is_head);
            }
            return true;
        }
        false
    }

    fn finish_headers(&mut self, sid: u32, end_stream: bool, is_trailers: bool, block: &[u8]) {
        if !is_trailers {
            if sid <= self.last_client_stream_id {
                self.send_goaway(ERR_STREAM_CLOSED);
                return;
            }
            let expected_next = if self.last_client_stream_id == 0 {
                1
            } else {
                self.last_client_stream_id.saturating_add(2)
            };
            if expected_next != sid {
                self.all_odd_contiguous = false;
            }
            self.last_client_stream_id = sid;
        }
        let can_try_memo = !is_trailers
            && end_stream
            && !block.is_empty()
            && block.len() <= H2_INDEXED_MEMO_MAX_BYTES;
        if can_try_memo {
            if self.active_streams.len() >= H2_MAX_CONCURRENT_STREAMS as usize {
                self.send_rst_stream(sid, ERR_PROTOCOL_ERROR);
                return;
            }
            if self.try_dispatch_indexed_memo(sid, block) {
                return;
            }
        }
        let epoch_before = self.hpack_dec.table_epoch();
        if let Err(err) = self.hpack_dec.decode(block, &mut self.decoded, is_trailers) {
            match err {
                H2HeaderError::Compression => self.send_goaway(ERR_COMPRESSION_ERROR),
                H2HeaderError::ProtocolStream | H2HeaderError::ListTooLarge => {
                    self.send_rst_stream(sid, ERR_PROTOCOL_ERROR);
                }
            }
            return;
        }
        if is_trailers {
            self.complete_receiving_stream(sid);
            return;
        }
        if self.active_streams.len() >= H2_MAX_CONCURRENT_STREAMS as usize {
            self.send_rst_stream(sid, ERR_PROTOCOL_ERROR);
            return;
        }
        if end_stream && self.decoded.content_length.is_some_and(|cl| cl != 0) {
            self.send_rst_stream(sid, ERR_PROTOCOL_ERROR);
            return;
        }
        let memo_raw =
            (can_try_memo && self.hpack_dec.table_epoch() == epoch_before).then_some(block);
        self.dispatch_decoded_request(sid, end_stream, memo_raw);
    }

    #[allow(clippy::too_many_lines)]
    fn dispatch_decoded_request(&mut self, sid: u32, end_stream: bool, memo_raw: Option<&[u8]>) {
        let (path_span, query_span) = {
            let raw_pq = self.decoded.path();
            let q_pos = raw_pq.iter().position(|&b| b == b'?');
            let base = self.decoded.path.start as usize;
            match q_pos {
                Some(i) => (
                    (base, base + i),
                    (base + i + 1, self.decoded.path.end as usize),
                ),
                None => ((base, self.decoded.path.end as usize), (0, 0)),
            }
        };
        let path_len = path_span.1 - path_span.0;
        if end_stream {
            let auth_raw = self.decoded.authority();
            let path_raw = &self.decoded.arena[path_span.0..path_span.1];
            if let Some(slot) = self.probe_route_cache(auth_raw, path_raw) {
                let method_span = self.decoded.method;
                let is_head = method_span.slice(&self.decoded.arena) == b"HEAD";
                self.dispatch_end_stream_cached(
                    sid,
                    slot,
                    method_span,
                    path_span,
                    query_span,
                    is_head,
                    memo_raw,
                );
                return;
            }
        }

        let mut host_stack = [0u8; 128];
        let auth_raw = self.decoded.authority();
        let host_len = auth_raw.len().min(host_stack.len());
        host_stack[..host_len].copy_from_slice(&auth_raw[..host_len]);

        let mut path_stack = [0u8; 256];
        if path_len > path_stack.len() {
            self.send_simple_text(sid, 404, b"Not Found");
            return;
        }
        path_stack[..path_len].copy_from_slice(&self.decoded.arena[path_span.0..path_span.1]);
        let path_cmp: &[u8] = &path_stack[..path_len];

        let Some(resolved) = self.resolve_target(&host_stack[..host_len], path_cmp) else {
            let status = self.check_misdirected(&host_stack[..host_len]);
            if status == 421 {
                self.send_simple_text(sid, 421, b"misdirected request");
            } else {
                self.send_simple_text(sid, 404, b"no matching route");
            }
            return;
        };

        let method_span = self.decoded.method;
        let expected_cl = self.decoded.content_length;
        let is_head = method_span.slice(&self.decoded.arena) == b"HEAD";

        if !end_stream {
            let target = match resolved {
                ResolvedH2Target::CachedSlot(slot) => {
                    let Some(entry) = self.route_cache[slot].as_ref() else {
                        self.send_simple_text(sid, 404, b"no matching route");
                        return;
                    };
                    entry.target.clone()
                }
                ResolvedH2Target::Uncached(t) => t,
            };
            let method = method_span.slice(&self.decoded.arena);
            let query_bytes = &self.decoded.arena[query_span.0..query_span.1];
            let max_body = match &target {
                CachedH2Target::Static(_) => 0,
                CachedH2Target::Module { caps, .. } => {
                    if caps.accepts_body {
                        caps.max_body_bytes
                    } else {
                        0
                    }
                }
            };
            if let Some(cl) = expected_cl
                && max_body > 0
                && cl > max_body as u64
            {
                self.send_simple_text(sid, 413, b"Payload Too Large");
                return;
            }
            let headers_copy = match &target {
                CachedH2Target::Module { caps, .. } if caps.needs_headers => self
                    .decoded
                    .headers
                    .iter()
                    .map(|(n, v)| {
                        (
                            n.slice(&self.decoded.arena).to_vec(),
                            v.slice(&self.decoded.arena).to_vec(),
                        )
                    })
                    .collect(),
                _ => SmallVec::new(),
            };
            self.active_streams.insert(
                sid,
                ActiveH2Stream {
                    recv: Some(RecvBodyState {
                        target,
                        method: SmallVec::from_slice(method),
                        path: SmallVec::from_slice(path_cmp),
                        query: SmallVec::from_slice(query_bytes),
                        headers: headers_copy,
                        accept_encoding: self.decoded.accept_encoding().map(str::to_owned),
                        range: self.decoded.range().map(str::to_owned),
                        expected_cl,
                        max_body_bytes: max_body,
                        is_head,
                        body: Vec::new(),
                    }),
                    send: None,
                    send_window: self.peer_initial_window_size,
                    recv_window: i64::from(H2_SERVER_STREAM_WINDOW),
                    peer_closed: false,
                },
            );
            return;
        }

        let target_ref: &CachedH2Target = match &resolved {
            ResolvedH2Target::CachedSlot(slot) => {
                let Some(entry) = self.route_cache[*slot].as_ref() else {
                    self.send_simple_text(sid, 404, b"no matching route");
                    return;
                };
                &entry.target
            }
            ResolvedH2Target::Uncached(t) => t,
        };

        let static_resp: Option<Option<StaticResponse>> = match target_ref {
            CachedH2Target::Static(srv) => {
                let Ok(path_str) = std::str::from_utf8(path_cmp) else {
                    self.send_simple_text(sid, 400, b"Bad Request");
                    return;
                };
                let method = method_span.slice(&self.decoded.arena);
                let accept_enc = self.decoded.accept_encoding();
                let range_hdr = self.decoded.range();
                Some(Some(srv.serve_raw(method, path_str, accept_enc, range_hdr)))
            }
            CachedH2Target::Module { module, caps } => {
                let method = method_span.slice(&self.decoded.arena);
                let query_bytes = &self.decoded.arena[query_span.0..query_span.1];
                let mut hdr_pairs: SmallVec<[(&[u8], &[u8]); 16]> = SmallVec::new();
                if caps.needs_headers {
                    hdr_pairs.reserve(self.decoded.headers.len());
                    for (n, v) in &self.decoded.headers {
                        hdr_pairs
                            .push((n.slice(&self.decoded.arena), v.slice(&self.decoded.arena)));
                    }
                }
                let mreq = ModuleRequest {
                    method,
                    path: path_cmp,
                    query: query_bytes,
                    headers: &hdr_pairs,
                    body: &[],
                    protocol: IngressProtocol::Http2,
                    is_tls: true,
                };
                self.mod_resp.clear();
                module.handle(&mreq, &mut self.mod_resp);
                None
            }
        };
        if let Some(raw_block) = memo_raw
            && let ResolvedH2Target::CachedSlot(slot) = resolved
        {
            let sr = static_resp.as_ref().and_then(Option::as_ref);
            self.record_indexed_memo(
                raw_block,
                slot,
                method_span,
                path_span,
                query_span,
                is_head,
                sr,
            );
        }
        if let Some(opt_sresp) = static_resp {
            if let Some(sresp) = opt_sresp {
                self.send_static_response(sid, &sresp);
            } else {
                self.send_simple_text(sid, 404, b"Not Found");
            }
        } else {
            self.send_module_response(sid, is_head);
        }
    }

    fn check_misdirected(&self, raw_host: &[u8]) -> u16 {
        if self.tls_sni.is_none() {
            return 404;
        }
        let Ok(host_str) = std::str::from_utf8(raw_host) else {
            return 404;
        };
        let mut buf = [0u8; 256];
        let Some(norm_host) = normalize_host_inline(host_str, &mut buf) else {
            return 404;
        };
        let misdir = self.pipeline.with_router(|router| {
            router.is_misdirected_https(Some(self.local_port), self.tls_sni.as_deref(), norm_host)
        });
        if misdir { 421 } else { 404 }
    }

    fn handle_data(&mut self, flags: u8, sid: u32, mut payload: &[u8]) {
        if sid == 0 {
            self.send_goaway(ERR_PROTOCOL_ERROR);
            return;
        }
        if sid > self.last_client_stream_id {
            self.send_goaway(ERR_PROTOCOL_ERROR);
            return;
        }
        let flow_len = payload.len();
        if flags & FLAG_PADDED != 0 {
            let Some(&pad_len) = payload.first() else {
                self.send_goaway(ERR_PROTOCOL_ERROR);
                return;
            };
            payload = &payload[1..];
            if usize::from(pad_len) >= payload.len() {
                self.send_goaway(ERR_PROTOCOL_ERROR);
                return;
            }
            payload = &payload[..payload.len() - usize::from(pad_len)];
        }
        self.conn_recv_window -= to_i64(flow_len);
        if self.conn_recv_window < 0 {
            self.send_goaway(ERR_FLOW_CONTROL_ERROR);
            return;
        }
        if self.conn_recv_window < i64::from(H2_SERVER_CONN_WINDOW) / 2 {
            let inc = H2_SERVER_CONN_WINDOW - u32::try_from(self.conn_recv_window).unwrap_or(0);
            if inc > 0 {
                self.send_window_update(0, inc);
                self.conn_recv_window += i64::from(inc);
            }
        }
        let Some(stream) = self.active_streams.get_mut(&sid) else {
            self.send_goaway(if self.was_opened_and_closed(sid) {
                ERR_STREAM_CLOSED
            } else {
                ERR_PROTOCOL_ERROR
            });
            return;
        };
        if stream.peer_closed {
            self.send_rst_stream(sid, ERR_STREAM_CLOSED);
            return;
        }
        stream.recv_window -= to_i64(flow_len);
        if stream.recv_window < 0 {
            self.send_rst_stream(sid, ERR_FLOW_CONTROL_ERROR);
            return;
        }
        let stream_inc = if stream.recv_window < i64::from(H2_SERVER_STREAM_WINDOW) / 2 {
            let inc = H2_SERVER_STREAM_WINDOW - u32::try_from(stream.recv_window).unwrap_or(0);
            stream.recv_window += i64::from(inc);
            inc
        } else {
            0
        };
        let mut overflow = false;
        if let Some(ref mut recv) = stream.recv
            && recv.max_body_bytes > 0
        {
            if recv.body.len().saturating_add(payload.len()) > recv.max_body_bytes {
                overflow = true;
            } else {
                recv.body.extend_from_slice(payload);
            }
        }
        if stream_inc > 0 && !overflow {
            self.send_window_update(sid, stream_inc);
        }
        if overflow {
            self.send_simple_text(sid, 413, b"Payload Too Large");
            self.active_streams.remove(&sid);
            self.mark_closed(sid);
            return;
        }
        if flags & FLAG_END_STREAM != 0 {
            self.complete_receiving_stream(sid);
        }
    }

    fn complete_receiving_stream(&mut self, sid: u32) {
        let Some(mut stream) = self.active_streams.remove(&sid) else {
            return;
        };
        stream.peer_closed = true;
        let Some(recv) = stream.recv.take() else {
            self.mark_closed(sid);
            return;
        };
        if let Some(cl) = recv.expected_cl
            && recv.max_body_bytes > 0
            && recv.body.len() as u64 != cl
        {
            self.send_rst_stream(sid, ERR_PROTOCOL_ERROR);
            return;
        }
        match recv.target {
            CachedH2Target::Static(srv) => {
                let Ok(path_str) = std::str::from_utf8(&recv.path) else {
                    self.send_simple_text(sid, 400, b"Bad Request");
                    return;
                };
                let sresp = srv.serve_raw(
                    &recv.method,
                    path_str,
                    recv.accept_encoding.as_deref(),
                    recv.range.as_deref(),
                );
                self.send_static_response(sid, &sresp);
            }
            CachedH2Target::Module { module, .. } => {
                let hdr_pairs: SmallVec<[(&[u8], &[u8]); 16]> = recv
                    .headers
                    .iter()
                    .map(|(n, v)| (n.as_slice(), v.as_slice()))
                    .collect();
                let mreq = ModuleRequest {
                    method: &recv.method,
                    path: &recv.path,
                    query: &recv.query,
                    headers: &hdr_pairs,
                    body: &recv.body,
                    protocol: IngressProtocol::Http2,
                    is_tls: true,
                };
                self.mod_resp.clear();
                module.handle(&mreq, &mut self.mod_resp);
                self.send_module_response(sid, recv.is_head);
            }
        }
    }

    fn handle_settings(&mut self, flags: u8, sid: u32, payload: &[u8]) {
        if sid != 0 {
            self.send_goaway(ERR_PROTOCOL_ERROR);
            return;
        }
        if flags & FLAG_ACK != 0 {
            if !payload.is_empty() {
                self.send_goaway(ERR_FRAME_SIZE_ERROR);
            }
            return;
        }
        if !payload.len().is_multiple_of(6) {
            self.send_goaway(ERR_FRAME_SIZE_ERROR);
            return;
        }
        for chunk in payload.as_chunks::<6>().0 {
            let id = u16::from_be_bytes([chunk[0], chunk[1]]);
            let val = u32::from_be_bytes([chunk[2], chunk[3], chunk[4], chunk[5]]);
            match id {
                0x1 => self.hpack_enc.set_peer_table_size(val as usize),
                0x2 => {
                    if val > 1 {
                        self.send_goaway(ERR_PROTOCOL_ERROR);
                        return;
                    }
                }
                0x4 => {
                    if val > 0x7fff_ffff {
                        self.send_goaway(ERR_FLOW_CONTROL_ERROR);
                        return;
                    }
                    let delta = i64::from(val) - self.peer_initial_window_size;
                    self.peer_initial_window_size = i64::from(val);
                    for s in self.active_streams.values_mut() {
                        let next_w = s.send_window + delta;
                        if next_w > H2_MAX_WINDOW_SIZE {
                            self.send_goaway(ERR_FLOW_CONTROL_ERROR);
                            return;
                        }
                        s.send_window = next_w;
                        if let Some(ref mut ps) = s.send {
                            ps.window = next_w;
                        }
                    }
                }
                0x5 => {
                    if !(16_384..=16_777_215).contains(&val) {
                        self.send_goaway(ERR_PROTOCOL_ERROR);
                        return;
                    }
                    self.peer_max_frame_size = val as usize;
                }
                _ => {}
            }
        }
        write_frame_header(&mut self.write_buf, 0, FRAME_SETTINGS, FLAG_ACK, 0);
        self.drain_blocked_sends();
    }

    fn handle_ping(&mut self, flags: u8, sid: u32, payload: &[u8]) {
        if sid != 0 {
            self.send_goaway(ERR_PROTOCOL_ERROR);
            return;
        }
        if payload.len() != 8 {
            self.send_goaway(ERR_FRAME_SIZE_ERROR);
            return;
        }
        if flags & FLAG_ACK == 0 {
            write_frame_header(&mut self.write_buf, 8, FRAME_PING, FLAG_ACK, 0);
            self.write_buf.extend_from_slice(payload);
        }
    }

    fn handle_window_update(&mut self, sid: u32, payload: &[u8]) {
        if payload.len() != 4 {
            self.send_goaway(ERR_FRAME_SIZE_ERROR);
            return;
        }
        let inc =
            u32::from_be_bytes([payload[0], payload[1], payload[2], payload[3]]) & 0x7fff_ffff;
        if sid == 0 {
            if inc == 0 {
                self.send_goaway(ERR_PROTOCOL_ERROR);
                return;
            }
            let next = self.conn_send_window + i64::from(inc);
            if next > H2_MAX_WINDOW_SIZE {
                self.send_goaway(ERR_FLOW_CONTROL_ERROR);
                return;
            }
            self.conn_send_window = next;
            self.drain_blocked_sends();
            return;
        }
        if sid > self.last_client_stream_id {
            self.send_goaway(ERR_PROTOCOL_ERROR);
            return;
        }
        if inc == 0 {
            self.send_rst_stream(sid, ERR_PROTOCOL_ERROR);
            return;
        }
        let mut overflow = false;
        let mut wake = false;
        if let Some(s) = self.active_streams.get_mut(&sid) {
            let next = s.send_window + i64::from(inc);
            if next > H2_MAX_WINDOW_SIZE {
                overflow = true;
            } else {
                s.send_window = next;
                if let Some(ref mut ps) = s.send {
                    ps.window = next;
                    wake = true;
                }
            }
        }
        if overflow {
            self.send_rst_stream(sid, ERR_FLOW_CONTROL_ERROR);
            return;
        }
        if wake {
            self.drain_blocked_sends();
        }
    }

    fn handle_rst_stream(&mut self, sid: u32, payload: &[u8]) {
        if payload.len() != 4 {
            self.send_goaway(ERR_FRAME_SIZE_ERROR);
            return;
        }
        if sid == 0 || sid > self.last_client_stream_id {
            self.send_goaway(ERR_PROTOCOL_ERROR);
            return;
        }
        self.active_streams.remove(&sid);
        self.mark_closed(sid);
    }

    fn handle_priority(&mut self, sid: u32, payload: &[u8]) {
        if payload.len() != 5 {
            self.send_goaway(ERR_FRAME_SIZE_ERROR);
            return;
        }
        if sid == 0 {
            self.send_goaway(ERR_PROTOCOL_ERROR);
            return;
        }
        let dep =
            u32::from_be_bytes([payload[0], payload[1], payload[2], payload[3]]) & 0x7fff_ffff;
        if dep == sid {
            self.send_rst_stream(sid, ERR_PROTOCOL_ERROR);
        }
    }

    fn handle_goaway(&mut self, sid: u32, payload: &[u8]) {
        if sid != 0 {
            self.send_goaway(ERR_PROTOCOL_ERROR);
            return;
        }
        if payload.len() < 8 {
            self.send_goaway(ERR_FRAME_SIZE_ERROR);
            return;
        }
        self.should_close = true;
    }

    fn send_simple_text(&mut self, sid: u32, status: u16, body: &[u8]) {
        let mut h = std::mem::take(&mut self.hpack_scratch);
        h.clear();
        self.hpack_enc.emit_pending_reset(&mut h);
        HpackEncoder::encode_status(&mut h, status);
        self.hpack_enc
            .encode_content_type_static(&mut h, b"text/plain; charset=utf-8");
        self.write_headers_frame(sid, &h, body.is_empty());
        self.hpack_scratch = h;
        if body.is_empty() {
            self.mark_closed(sid);
        } else {
            self.write_data_or_queue(sid, Bytes::copy_from_slice(body));
        }
    }

    #[allow(clippy::too_many_lines)]
    fn send_module_response(&mut self, sid: u32, is_head: bool) {
        let body_len = self.mod_resp.body_len();
        if !is_head
            && self.mod_resp.status.as_u16() == 200
            && self.mod_resp.headers.is_empty()
            && !self.hpack_enc.has_pending_reset()
            && let Some(ref ct) = self.mod_resp.content_type
            && let Some(ct_idx_byte) = self.hpack_enc.try_lookup_indexed_byte(31, ct.as_bytes())
            && body_len <= self.peer_max_frame_size
            && self.conn_send_window >= to_i64(body_len)
            && self.peer_initial_window_size >= to_i64(body_len)
        {
            if body_len == 0 {
                let sb = (sid & 0x7fff_ffff).to_be_bytes();
                let pkt = [
                    0,
                    0,
                    2,
                    FRAME_HEADERS,
                    FLAG_END_STREAM | FLAG_END_HEADERS,
                    sb[0],
                    sb[1],
                    sb[2],
                    sb[3],
                    0x88,
                    ct_idx_byte,
                ];
                self.write_buf.extend_from_slice(&pkt);
            } else if body_len <= 16 {
                let sb = (sid & 0x7fff_ffff).to_be_bytes();
                let mut pkt = [0u8; 36];
                pkt[..11].copy_from_slice(&[
                    0,
                    0,
                    2,
                    FRAME_HEADERS,
                    FLAG_END_HEADERS,
                    sb[0],
                    sb[1],
                    sb[2],
                    sb[3],
                    0x88,
                    ct_idx_byte,
                ]);
                pkt[11..20].copy_from_slice(&[
                    0,
                    0,
                    u8::try_from(body_len).unwrap_or(0),
                    FRAME_DATA,
                    FLAG_END_STREAM,
                    sb[0],
                    sb[1],
                    sb[2],
                    sb[3],
                ]);
                pkt[20..20 + body_len].copy_from_slice(self.mod_resp.body_bytes());
                self.write_buf.extend_from_slice(&pkt[..20 + body_len]);
                self.conn_send_window -= to_i64(body_len);
            } else {
                write_frame_header(&mut self.write_buf, 2, FRAME_HEADERS, FLAG_END_HEADERS, sid);
                self.write_buf.extend_from_slice(&[0x88, ct_idx_byte]);
                write_frame_header(
                    &mut self.write_buf,
                    body_len,
                    FRAME_DATA,
                    FLAG_END_STREAM,
                    sid,
                );
                self.write_buf.extend_from_slice(self.mod_resp.body_bytes());
                self.conn_send_window -= to_i64(body_len);
            }
            self.mod_resp.clear_active_body();
            self.mark_closed(sid);
            return;
        }
        let mut h = std::mem::take(&mut self.hpack_scratch);
        h.clear();
        self.hpack_enc.emit_pending_reset(&mut h);
        HpackEncoder::encode_status(&mut h, self.mod_resp.status.as_u16());
        if let Some(ref ct) = self.mod_resp.content_type {
            let ctb = ct.as_bytes();
            if ctb == b"text/plain" {
                self.hpack_enc
                    .encode_content_type_static(&mut h, b"text/plain");
            } else if ctb == b"application/json" {
                self.hpack_enc
                    .encode_content_type_static(&mut h, b"application/json");
            } else {
                self.hpack_enc.encode_content_type_bytes(&mut h, ctb);
            }
        }
        if is_head {
            let mut num = [0u8; 20];
            let s = fmt_u64_stack(body_len as u64, &mut num);
            HpackEncoder::encode_static_name_header(&mut h, 28, s);
        }
        for (name, val) in &self.mod_resp.headers {
            let nb = name.as_str().as_bytes();
            if nb == b"allow" {
                HpackEncoder::encode_static_name_header(&mut h, 22, val.as_bytes());
            } else {
                HpackEncoder::encode_literal_header(&mut h, nb, val.as_bytes());
            }
        }
        let send_empty = is_head || body_len == 0;
        self.write_headers_frame(sid, &h, send_empty);
        self.hpack_scratch = h;

        if send_empty {
            self.mod_resp.clear_active_body();
            self.mark_closed(sid);
        } else if body_len <= self.peer_max_frame_size
            && self.conn_send_window >= to_i64(body_len)
            && self.peer_initial_window_size >= to_i64(body_len)
        {
            write_frame_header(
                &mut self.write_buf,
                body_len,
                FRAME_DATA,
                FLAG_END_STREAM,
                sid,
            );
            self.write_buf.extend_from_slice(self.mod_resp.body_bytes());
            self.conn_send_window -= to_i64(body_len);
            self.mod_resp.clear_active_body();
            self.mark_closed(sid);
        } else {
            let payload = if self.mod_resp.vec_body_is_empty() {
                self.mod_resp.body.split().freeze()
            } else {
                let b = Bytes::copy_from_slice(self.mod_resp.body_bytes());
                self.mod_resp.clear_active_body();
                b
            };
            self.write_data_or_queue(sid, payload);
        }
    }

    #[inline]
    fn try_encode_static_h2_indexed(&self, sresp: &StaticResponse) -> Option<([u8; 5], u8)> {
        if sresp.status.as_u16() != 200
            || sresp.body.is_empty()
            || sresp.content_range.is_some()
            || sresp.allow.is_some()
            || self.hpack_enc.has_pending_reset()
        {
            return None;
        }
        let ct_idx = self
            .hpack_enc
            .try_lookup_indexed_byte(31, sresp.content_type.as_bytes())?;
        let ar_idx = self.hpack_enc.try_lookup_indexed_byte(18, b"bytes")?;
        let mut idx_bytes = [0u8; 5];
        let mut n = 0usize;
        idx_bytes[n] = 0x88;
        n += 1;
        idx_bytes[n] = ct_idx;
        n += 1;
        idx_bytes[n] = ar_idx;
        n += 1;
        if let Some(enc) = sresp.content_encoding {
            let enc_idx = self.hpack_enc.try_lookup_indexed_byte(26, enc.as_bytes())?;
            idx_bytes[n] = enc_idx;
            n += 1;
        }
        if sresp.vary_accept_encoding {
            let vary_idx = self
                .hpack_enc
                .try_lookup_indexed_byte(59, b"Accept-Encoding")?;
            idx_bytes[n] = vary_idx;
            n += 1;
        }
        u8::try_from(n).ok().map(|len| (idx_bytes, len))
    }

    fn send_static_response(&mut self, sid: u32, sresp: &StaticResponse) {
        if let Some((idx_bytes, n)) = self.try_encode_static_h2_indexed(sresp) {
            write_frame_header(
                &mut self.write_buf,
                usize::from(n),
                FRAME_HEADERS,
                FLAG_END_HEADERS,
                sid,
            );
            self.write_buf
                .extend_from_slice(&idx_bytes[..usize::from(n)]);
            let body_bytes = sresp.body.as_ref();
            let max_fs = self.peer_max_frame_size.max(H2_MAX_FRAME_SIZE_DEFAULT);
            let avail = self.conn_send_window.min(self.peer_initial_window_size);
            if body_bytes.len() < H2_LARGE_DATA_REF_MIN_BYTES && avail >= to_i64(body_bytes.len()) {
                write_data_slice_contiguous(&mut self.write_buf, sid, body_bytes, max_fs);
                self.conn_send_window -= to_i64(body_bytes.len());
                self.mark_closed(sid);
            } else {
                self.write_data_or_queue(sid, sresp.body.clone());
            }
            return;
        }
        let mut h = std::mem::take(&mut self.hpack_scratch);
        h.clear();
        self.hpack_enc.emit_pending_reset(&mut h);
        HpackEncoder::encode_status(&mut h, sresp.status.as_u16());
        self.hpack_enc
            .encode_content_type_static(&mut h, sresp.content_type.as_bytes());
        if sresp.status.as_u16() != 200 || sresp.body.is_empty() {
            let mut num = [0u8; 20];
            let cl_bytes = fmt_u64_stack(sresp.content_length as u64, &mut num);
            HpackEncoder::encode_static_name_header(&mut h, 28, cl_bytes);
        }
        if matches!(sresp.status.as_u16(), 200 | 206) {
            self.hpack_enc
                .encode_indexed_static_header(&mut h, 18, b"bytes");
        }
        if let Some(enc) = sresp.content_encoding {
            self.hpack_enc
                .encode_indexed_static_header(&mut h, 26, enc.as_bytes());
        }
        if sresp.vary_accept_encoding {
            self.hpack_enc
                .encode_indexed_static_header(&mut h, 59, b"Accept-Encoding");
        }
        if let Some(ref cr) = sresp.content_range {
            HpackEncoder::encode_static_name_header(&mut h, 30, cr.as_bytes());
        }
        if let Some(allow) = sresp.allow {
            HpackEncoder::encode_static_name_header(&mut h, 22, allow.as_bytes());
        }
        let send_empty = sresp.body.is_empty();
        self.write_headers_frame(sid, &h, send_empty);
        self.hpack_scratch = h;
        if send_empty {
            self.mark_closed(sid);
        } else {
            let body_bytes = sresp.body.as_ref();
            let max_fs = self.peer_max_frame_size.max(H2_MAX_FRAME_SIZE_DEFAULT);
            let avail = self.conn_send_window.min(self.peer_initial_window_size);
            if body_bytes.len() < H2_LARGE_DATA_REF_MIN_BYTES && avail >= to_i64(body_bytes.len()) {
                write_data_slice_contiguous(&mut self.write_buf, sid, body_bytes, max_fs);
                self.conn_send_window -= to_i64(body_bytes.len());
                self.mark_closed(sid);
            } else {
                self.write_data_or_queue(sid, sresp.body.clone());
            }
        }
    }

    #[inline]
    fn write_headers_frame(&mut self, sid: u32, block: &[u8], end_stream: bool) {
        let mut offset = 0usize;
        let max_fs = self.peer_max_frame_size.max(H2_MAX_FRAME_SIZE_DEFAULT);
        let mut first = true;
        loop {
            let rem = block.len() - offset;
            let chunk = rem.min(max_fs);
            let is_last = offset + chunk >= block.len();
            let ftype = if first {
                FRAME_HEADERS
            } else {
                FRAME_CONTINUATION
            };
            let mut flags = 0u8;
            if first && end_stream {
                flags |= FLAG_END_STREAM;
            }
            if is_last {
                flags |= FLAG_END_HEADERS;
            }
            write_frame_header(&mut self.write_buf, chunk, ftype, flags, sid);
            self.write_buf
                .extend_from_slice(&block[offset..offset + chunk]);
            offset += chunk;
            first = false;
            if is_last {
                break;
            }
        }
    }

    fn write_data_or_queue(&mut self, sid: u32, data: Bytes) {
        let mut off = 0usize;
        let mut stream_win = self.peer_initial_window_size;
        let max_fs = self.peer_max_frame_size.max(H2_MAX_FRAME_SIZE_DEFAULT);
        while off < data.len() {
            let avail = self.conn_send_window.min(stream_win);
            if avail <= 0 {
                break;
            }
            let chunk = (data.len() - off)
                .min(max_fs)
                .min(usize::try_from(avail).unwrap_or(max_fs));
            let is_last = off + chunk >= data.len();
            let flags = if is_last { FLAG_END_STREAM } else { 0 };
            write_frame_header(&mut self.write_buf, chunk, FRAME_DATA, flags, sid);
            if chunk >= H2_LARGE_DATA_REF_MIN_BYTES {
                let hdr_end = self.write_buf.len();
                let piece = if off == 0 && is_last {
                    self.conn_send_window -= to_i64(chunk);
                    self.large_data_refs.push((hdr_end, data));
                    self.large_data_total += chunk;
                    self.mark_closed(sid);
                    return;
                } else if off == 0 && chunk == data.len() {
                    data.clone()
                } else {
                    data.slice(off..off + chunk)
                };
                self.large_data_refs.push((hdr_end, piece));
                self.large_data_total += chunk;
            } else {
                self.write_buf.extend_from_slice(&data[off..off + chunk]);
            }
            off += chunk;
            self.conn_send_window -= to_i64(chunk);
            stream_win -= to_i64(chunk);
            if is_last {
                self.mark_closed(sid);
                return;
            }
        }
        self.active_streams.insert(
            sid,
            ActiveH2Stream {
                recv: None,
                send: Some(PendingSendState {
                    data,
                    offset: off,
                    window: stream_win,
                }),
                send_window: stream_win,
                recv_window: 0,
                peer_closed: true,
            },
        );
        self.blocked_send_queue.push_back(sid);
    }

    fn drain_blocked_sends(&mut self) {
        let max_fs = self.peer_max_frame_size.max(H2_MAX_FRAME_SIZE_DEFAULT);
        let count = self.blocked_send_queue.len();
        for _ in 0..count {
            if self.conn_send_window <= 0 {
                break;
            }
            let Some(sid) = self.blocked_send_queue.pop_front() else {
                break;
            };
            let Some(stream) = self.active_streams.get_mut(&sid) else {
                continue;
            };
            let Some(ref mut ps) = stream.send else {
                continue;
            };
            let mut finished = false;
            while ps.offset < ps.data.len() {
                let avail = self.conn_send_window.min(ps.window);
                if avail <= 0 {
                    break;
                }
                let chunk = (ps.data.len() - ps.offset)
                    .min(max_fs)
                    .min(usize::try_from(avail).unwrap_or(max_fs));
                let is_last = ps.offset + chunk >= ps.data.len();
                let flags = if is_last { FLAG_END_STREAM } else { 0 };
                write_frame_header(&mut self.write_buf, chunk, FRAME_DATA, flags, sid);
                if chunk >= H2_LARGE_DATA_REF_MIN_BYTES {
                    let hdr_end = self.write_buf.len();
                    let piece = if ps.offset == 0 && chunk == ps.data.len() {
                        ps.data.clone()
                    } else {
                        ps.data.slice(ps.offset..ps.offset + chunk)
                    };
                    self.large_data_refs.push((hdr_end, piece));
                    self.large_data_total += chunk;
                } else {
                    self.write_buf
                        .extend_from_slice(&ps.data[ps.offset..ps.offset + chunk]);
                }
                ps.offset += chunk;
                self.conn_send_window -= to_i64(chunk);
                ps.window -= to_i64(chunk);
                stream.send_window = ps.window;
                if is_last {
                    finished = true;
                    break;
                }
            }
            if finished {
                self.active_streams.remove(&sid);
                self.mark_closed(sid);
            } else {
                self.blocked_send_queue.push_back(sid);
            }
        }
    }
}

#[inline]
fn to_i64(n: usize) -> i64 {
    i64::try_from(n).unwrap_or(i64::MAX)
}

#[inline]
fn write_data_slice_contiguous(dst: &mut BytesMut, sid: u32, data: &[u8], max_fs: usize) {
    let mut off = 0usize;
    let frames = data.len().div_ceil(max_fs);
    dst.reserve(data.len() + frames * H2_FRAME_HEADER_LEN);
    while off < data.len() {
        let chunk = (data.len() - off).min(max_fs);
        let is_last = off + chunk >= data.len();
        let flags = if is_last { FLAG_END_STREAM } else { 0 };
        write_frame_header(dst, chunk, FRAME_DATA, flags, sid);
        dst.extend_from_slice(&data[off..off + chunk]);
        off += chunk;
    }
}

#[inline]
fn write_frame_header(dst: &mut BytesMut, len: usize, ftype: u8, flags: u8, sid: u32) {
    let lb = u32::try_from(len).unwrap_or(0).to_be_bytes();
    let sb = (sid & 0x7fff_ffff).to_be_bytes();
    dst.extend_from_slice(&[
        lb[1], lb[2], lb[3], ftype, flags, sb[0], sb[1], sb[2], sb[3],
    ]);
}

fn write_server_preface(dst: &mut BytesMut) {
    // SETTINGS: MAX_CONCURRENT_STREAMS=256, INITIAL_WINDOW_SIZE=1MiB, MAX_FRAME_SIZE=16384, MAX_HEADER_LIST_SIZE=65536
    write_frame_header(dst, 24, FRAME_SETTINGS, 0, 0);
    for (id, val) in [
        (0x3u16, H2_MAX_CONCURRENT_STREAMS),
        (0x4u16, H2_SERVER_STREAM_WINDOW),
        (
            0x5u16,
            u32::try_from(H2_MAX_FRAME_SIZE_DEFAULT).unwrap_or(16_384),
        ),
        (
            0x6u16,
            u32::try_from(HPACK_MAX_HEADER_LIST_SIZE).unwrap_or(65_536),
        ),
    ] {
        dst.extend_from_slice(&id.to_be_bytes());
        dst.extend_from_slice(&val.to_be_bytes());
    }
    let conn_inc = H2_SERVER_CONN_WINDOW - 65_535;
    write_frame_header(dst, 4, FRAME_WINDOW_UPDATE, 0, 0);
    dst.extend_from_slice(&conn_inc.to_be_bytes());
}

#[inline]
fn normalize_host_inline<'a>(raw: &str, buf: &'a mut [u8; 256]) -> Option<&'a str> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }
    let no_port = if let Some(rest) = trimmed.strip_prefix('[') {
        let end = rest.find(']')?;
        &rest[..end]
    } else if let Some((h, p)) = trimmed.rsplit_once(':')
        && p.bytes().all(|b| b.is_ascii_digit())
    {
        h
    } else {
        trimmed
    };
    let clean = no_port.strip_suffix('.').unwrap_or(no_port);
    if clean.is_empty() || clean.len() > buf.len() {
        return None;
    }
    for (dst, src) in buf[..clean.len()].iter_mut().zip(clean.bytes()) {
        *dst = src.to_ascii_lowercase();
    }
    std::str::from_utf8(&buf[..clean.len()]).ok()
}

#[inline]
fn fmt_u64_stack(mut val: u64, buf: &mut [u8; 20]) -> &[u8] {
    if val == 0 {
        buf[19] = b'0';
        return &buf[19..];
    }
    let mut pos = buf.len();
    while val > 0 {
        pos -= 1;
        buf[pos] = b'0' + u8::try_from(val % 10).unwrap_or(0);
        val /= 10;
    }
    &buf[pos..]
}

#[inline]
fn is_shutdown_pending(rx: &mut watch::Receiver<bool>) -> bool {
    match rx.has_changed() {
        Ok(false) => false,
        Ok(true) => *rx.borrow_and_update(),
        Err(_) => true,
    }
}

async fn wait_for_shutdown(mut rx: watch::Receiver<bool>) {
    loop {
        if rx.changed().await.is_err() || *rx.borrow_and_update() {
            break;
        }
    }
}

struct TryTcpIo<'a>(&'a TcpStream);

impl io::Read for TryTcpIo<'_> {
    #[inline]
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        self.0.try_read(buf)
    }
}

impl io::Write for TryTcpIo<'_> {
    #[inline]
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.0.try_write(buf)
    }

    #[inline]
    fn write_vectored(&mut self, bufs: &[IoSlice<'_>]) -> io::Result<usize> {
        self.0.try_write_vectored(bufs)
    }

    #[inline]
    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

async fn flush_write_buf(
    tls: &mut nozdormu_edge_tls::TlsStream<TcpStream>,
    buf: &mut BytesMut,
) -> io::Result<()> {
    let mut off = 0usize;
    let mut hit_err: Option<io::Error> = None;
    {
        let (io, session) = tls.get_mut();
        while off < buf.len() {
            match session.writer().write(&buf[off..]) {
                Ok(0) => {
                    while session.wants_write() {
                        match session.write_tls(&mut TryTcpIo(io)) {
                            Ok(0) => {
                                hit_err =
                                    Some(io::Error::new(io::ErrorKind::WriteZero, "h2 write zero"));
                                break;
                            }
                            Ok(_) => {}
                            Err(ref e) if e.kind() == io::ErrorKind::WouldBlock => break,
                            Err(e) => {
                                hit_err = Some(e);
                                break;
                            }
                        }
                    }
                    break;
                }
                Ok(n) => {
                    off += n;
                    if off >= buf.len() {
                        break;
                    }
                    while session.wants_write() {
                        match session.write_tls(&mut TryTcpIo(io)) {
                            Ok(0) => {
                                hit_err =
                                    Some(io::Error::new(io::ErrorKind::WriteZero, "h2 write zero"));
                                break;
                            }
                            Ok(_) => {}
                            Err(ref e) if e.kind() == io::ErrorKind::WouldBlock => break,
                            Err(e) => {
                                hit_err = Some(e);
                                break;
                            }
                        }
                    }
                    if hit_err.is_some() {
                        break;
                    }
                }
                Err(e) => {
                    hit_err = Some(e);
                    break;
                }
            }
        }
        if hit_err.is_none() {
            while session.wants_write() {
                match session.write_tls(&mut TryTcpIo(io)) {
                    Ok(0) => {
                        hit_err = Some(io::Error::new(io::ErrorKind::WriteZero, "h2 write zero"));
                        break;
                    }
                    Ok(_) => {}
                    Err(ref e) if e.kind() == io::ErrorKind::WouldBlock => break,
                    Err(e) => {
                        hit_err = Some(e);
                        break;
                    }
                }
            }
        }
    }
    if let Some(e) = hit_err {
        buf.clear();
        return Err(e);
    }
    if off >= buf.len() {
        buf.clear();
        if !tls.get_ref().1.wants_write() {
            return Ok(());
        }
    } else if off > 0 {
        buf.advance(off);
    }
    if !buf.is_empty() {
        tls.write_all(buf).await?;
        buf.clear();
    }
    if tls.get_ref().1.wants_write() {
        tls.flush().await?;
    }
    Ok(())
}

async fn flush_conn_writes(
    tls: &mut nozdormu_edge_tls::TlsStream<TcpStream>,
    conn: &mut H2FastConn,
) -> io::Result<()> {
    if conn.large_data_refs.is_empty() {
        return flush_write_buf(tls, &mut conn.write_buf).await;
    }
    let res = flush_vectored_slices(tls, &conn.write_buf, &conn.large_data_refs).await;
    conn.write_buf.clear();
    conn.large_data_refs.clear();
    conn.large_data_total = 0;
    res
}

#[allow(clippy::too_many_lines)]
async fn flush_vectored_slices(
    tls: &mut nozdormu_edge_tls::TlsStream<TcpStream>,
    write_buf: &[u8],
    refs: &[(usize, Bytes)],
) -> io::Result<()> {
    let mut slices: SmallVec<[&[u8]; 34]> = SmallVec::with_capacity(refs.len() * 2 + 1);
    let mut prev = 0usize;
    for (hdr_end, bytes) in refs {
        if *hdr_end > prev {
            slices.push(&write_buf[prev..*hdr_end]);
        }
        if !bytes.is_empty() {
            slices.push(bytes.as_ref());
        }
        prev = *hdr_end;
    }
    if prev < write_buf.len() {
        slices.push(&write_buf[prev..]);
    }
    let mut idx = 0usize;
    let mut off = 0usize;
    {
        let (io, session) = tls.get_mut();
        let sync_res: io::Result<()> = TL_H2_TLS_STAGE.with(|cell| {
            let mut stage = cell.borrow_mut();
            let cap = stage.capacity();
            if cap < H2_TLS_MAX_PLAINTEXT {
                stage.reserve(H2_TLS_MAX_PLAINTEXT - cap);
            }
            while idx < slices.len() {
                let rem_cur = &slices[idx][off..];
                if rem_cur.is_empty() {
                    idx += 1;
                    off = 0;
                    continue;
                }
                // Zero-copy fast path for full 16 KiB TLS-record-aligned multiples; trailing
                // bytes (< 16 KiB) fall through to `stage` so they coalesce with the next H2
                // frame header instead of emitting a tiny TLS record.
                let full = rem_cur.len() & !(H2_TLS_MAX_PLAINTEXT - 1);
                if full >= H2_TLS_MAX_PLAINTEXT {
                    match session.writer().write(&rem_cur[..full]) {
                        Ok(0) => {
                            while session.wants_write() {
                                match session.write_tls(&mut TryTcpIo(io)) {
                                    Ok(0) => {
                                        return Err(io::Error::new(
                                            io::ErrorKind::WriteZero,
                                            "h2 write zero",
                                        ));
                                    }
                                    Ok(_) => {}
                                    Err(ref e) if e.kind() == io::ErrorKind::WouldBlock => break,
                                    Err(e) => return Err(e),
                                }
                            }
                            break;
                        }
                        Ok(n) => {
                            off += n;
                            if off >= slices[idx].len() {
                                idx += 1;
                                off = 0;
                            }
                            if n < full {
                                while session.wants_write() {
                                    match session.write_tls(&mut TryTcpIo(io)) {
                                        Ok(0) => {
                                            return Err(io::Error::new(
                                                io::ErrorKind::WriteZero,
                                                "h2 write zero",
                                            ));
                                        }
                                        Ok(_) => {}
                                        Err(ref e) if e.kind() == io::ErrorKind::WouldBlock => {
                                            break;
                                        }
                                        Err(e) => return Err(e),
                                    }
                                }
                            }
                            continue;
                        }
                        Err(e) => return Err(e),
                    }
                }
                // Pack adjacent H2 frame headers and partial body slices into a single full
                // 16 KiB TLS plaintext record (zero Vec<&[u8]> alloc, zero 9-byte TLS records).
                stage.clear();
                let mut pidx = idx;
                let mut poff = off;
                while pidx < slices.len() && stage.len() < H2_TLS_MAX_PLAINTEXT {
                    let s = &slices[pidx][poff..];
                    if s.is_empty() {
                        pidx += 1;
                        poff = 0;
                        continue;
                    }
                    let take = s.len().min(H2_TLS_MAX_PLAINTEXT - stage.len());
                    stage.extend_from_slice(&s[..take]);
                    poff += take;
                    if poff >= slices[pidx].len() {
                        pidx += 1;
                        poff = 0;
                    }
                }
                match session.writer().write(&stage) {
                    Ok(0) => {
                        while session.wants_write() {
                            match session.write_tls(&mut TryTcpIo(io)) {
                                Ok(0) => {
                                    return Err(io::Error::new(
                                        io::ErrorKind::WriteZero,
                                        "h2 write zero",
                                    ));
                                }
                                Ok(_) => {}
                                Err(ref e) if e.kind() == io::ErrorKind::WouldBlock => break,
                                Err(e) => return Err(e),
                            }
                        }
                        break;
                    }
                    Ok(n) => {
                        if n == stage.len() {
                            idx = pidx;
                            off = poff;
                        } else {
                            advance_h2_slices(&slices, &mut idx, &mut off, n);
                            while session.wants_write() {
                                match session.write_tls(&mut TryTcpIo(io)) {
                                    Ok(0) => {
                                        return Err(io::Error::new(
                                            io::ErrorKind::WriteZero,
                                            "h2 write zero",
                                        ));
                                    }
                                    Ok(_) => {}
                                    Err(ref e) if e.kind() == io::ErrorKind::WouldBlock => break,
                                    Err(e) => return Err(e),
                                }
                            }
                        }
                    }
                    Err(e) => return Err(e),
                }
            }
            stage.clear();
            Ok(())
        });
        sync_res?;
        while session.wants_write() {
            match session.write_tls(&mut TryTcpIo(io)) {
                Ok(0) => {
                    return Err(io::Error::new(io::ErrorKind::WriteZero, "h2 write zero"));
                }
                Ok(_) => {}
                Err(ref e) if e.kind() == io::ErrorKind::WouldBlock => break,
                Err(e) => return Err(e),
            }
        }
    }
    while idx < slices.len() {
        let mut ios: SmallVec<[IoSlice<'_>; 34]> = SmallVec::with_capacity(slices.len() - idx);
        ios.push(IoSlice::new(&slices[idx][off..]));
        for s in &slices[idx + 1..] {
            ios.push(IoSlice::new(s));
        }
        let mut n = tls.write_vectored(&ios).await?;
        if n == 0 {
            return Err(io::Error::new(io::ErrorKind::WriteZero, "h2 write zero"));
        }
        while idx < slices.len() && n > 0 {
            let rem = slices[idx].len() - off;
            if n >= rem {
                n -= rem;
                idx += 1;
                off = 0;
            } else {
                off += n;
                n = 0;
            }
        }
    }
    if tls.get_ref().1.wants_write() {
        let mut pending = false;
        {
            let (io, session) = tls.get_mut();
            while session.wants_write() {
                match session.write_tls(&mut TryTcpIo(io)) {
                    Ok(0) => {
                        return Err(io::Error::new(io::ErrorKind::WriteZero, "h2 write zero"));
                    }
                    Ok(_) => {}
                    Err(ref e) if e.kind() == io::ErrorKind::WouldBlock => {
                        pending = true;
                        break;
                    }
                    Err(e) => return Err(e),
                }
            }
        }
        if pending {
            tls.flush().await?;
        }
    }
    Ok(())
}

/// Serves an already-accepted TLS HTTP/2 connection directly over RFC 9113 frames with zero
/// `HeaderMap` allocations on local `Static` and `Module` routes.
#[allow(clippy::too_many_lines, clippy::too_many_arguments)]
pub(crate) async fn serve_zero_alloc_h2_tls_connection(
    mut tls_stream: nozdormu_edge_tls::TlsStream<TcpStream>,
    client_addr: SocketAddr,
    local_addr: SocketAddr,
    tls_sni: Option<String>,
    mut shutdown: watch::Receiver<bool>,
    _tuning: &IngressTransportTuning,
    conn_guard: crate::server::ConnGuard,
) {
    let pipeline = Arc::clone(conn_guard.pipeline());
    let _guard = conn_guard;
    tls_stream.get_mut().1.set_buffer_limit(Some(128 * 1024));
    let mut conn = H2FastConn::new(pipeline, local_addr.port(), tls_sni);
    let mut read_buf = BytesMut::with_capacity(H2_READ_BUF_CAP);

    if flush_conn_writes(&mut tls_stream, &mut conn).await.is_err() {
        return;
    }

    // 1. Verify 24-byte HTTP/2 connection preface + initial non-ACK SETTINGS frame.
    let preface_ok = tokio::time::timeout(Duration::from_secs(5), async {
        while read_buf.len() < H2_PREFACE.len() {
            match tls_stream.read_buf(&mut read_buf).await {
                Ok(0) | Err(_) => return false,
                Ok(_) => {}
            }
        }
        if &read_buf[..H2_PREFACE.len()] != H2_PREFACE {
            return false;
        }
        read_buf.advance(H2_PREFACE.len());
        while read_buf.len() < H2_FRAME_HEADER_LEN {
            match tls_stream.read_buf(&mut read_buf).await {
                Ok(0) | Err(_) => return false,
                Ok(_) => {}
            }
        }
        let flen =
            ((read_buf[0] as usize) << 16) | ((read_buf[1] as usize) << 8) | (read_buf[2] as usize);
        let ftype = read_buf[3];
        let flags = read_buf[4];
        let sid =
            u32::from_be_bytes([read_buf[5], read_buf[6], read_buf[7], read_buf[8]]) & 0x7fff_ffff;
        ftype == FRAME_SETTINGS
            && flags & FLAG_ACK == 0
            && sid == 0
            && flen <= H2_MAX_FRAME_SIZE_DEFAULT
    })
    .await
    .unwrap_or(false);

    if !preface_ok {
        tracing::debug!(%client_addr, "direct zero-alloc HTTP/2 preface failed");
        conn.send_goaway(ERR_PROTOCOL_ERROR);
        let _ = tokio::time::timeout(
            Duration::from_secs(1),
            flush_conn_writes(&mut tls_stream, &mut conn),
        )
        .await;
        let _ = tokio::time::timeout(Duration::from_secs(2), tls_stream.shutdown()).await;
        return;
    }

    if *shutdown.borrow_and_update() {
        conn.send_goaway(ERR_NO_ERROR);
        let _ = flush_conn_writes(&mut tls_stream, &mut conn).await;
        let _ = tokio::time::timeout(Duration::from_secs(2), tls_stream.shutdown()).await;
        return;
    }
    let mut shutdown_probe = shutdown.clone();
    let shutdown_fut = wait_for_shutdown(shutdown);
    tokio::pin!(shutdown_fut);

    let mut conn_closed = false;
    'outer: loop {
        // Drain any leftover post-preface or straddling bytes in `read_buf`.
        if !read_buf.is_empty() {
            let mut cursor = 0usize;
            while read_buf.len() - cursor >= H2_FRAME_HEADER_LEN {
                let hdr = &read_buf[cursor..cursor + H2_FRAME_HEADER_LEN];
                let flen = ((hdr[0] as usize) << 16) | ((hdr[1] as usize) << 8) | (hdr[2] as usize);
                let ftype = hdr[3];
                let flags = hdr[4];
                let sid = u32::from_be_bytes([hdr[5], hdr[6], hdr[7], hdr[8]]) & 0x7fff_ffff;
                if flen > H2_MAX_FRAME_SIZE_DEFAULT {
                    conn.send_goaway(ERR_FRAME_SIZE_ERROR);
                    break;
                }
                if read_buf.len() - cursor < H2_FRAME_HEADER_LEN + flen {
                    break;
                }
                let payload =
                    &read_buf[cursor + H2_FRAME_HEADER_LEN..cursor + H2_FRAME_HEADER_LEN + flen];
                cursor += H2_FRAME_HEADER_LEN + flen;
                conn.process_frame(ftype, flags, sid, payload);
                if conn.should_close {
                    break;
                }
                if conn.queued_wire_bytes() >= H2_FLUSH_AT
                    && flush_conn_writes(&mut tls_stream, &mut conn).await.is_err()
                {
                    conn.should_close = true;
                    break;
                }
            }
            if cursor > 0 {
                read_buf.advance(cursor);
                if read_buf.is_empty() {
                    read_buf.clear();
                }
            }
            if conn.should_close {
                if conn.has_queued_writes() {
                    let _ = flush_conn_writes(&mut tls_stream, &mut conn).await;
                }
                break 'outer;
            }
        }

        // Non-blocking multi-record zero-copy drain strictly when rustls has decrypted plaintext
        // buffered (`!wants_read()`), avoiding wasted `TcpStream::read() -> EAGAIN` syscalls.
        for _ in 0..H2_MAX_DRAIN_RECORDS {
            if tls_stream.get_ref().1.wants_read() {
                break;
            }
            let mut need_flush = false;
            let mut consumed = 0usize;
            let mut copy_tail: Option<(usize, usize)> = None;
            let poll_res = {
                let mut cx = Context::from_waker(Waker::noop());
                match Pin::new(&mut tls_stream).poll_fill_buf(&mut cx) {
                    Poll::Ready(Ok([]) | Err(_)) => {
                        conn_closed = true;
                        break;
                    }
                    Poll::Ready(Ok(data)) => {
                        if read_buf.is_empty() {
                            let mut cursor = 0usize;
                            while data.len() - cursor >= H2_FRAME_HEADER_LEN {
                                let hdr = &data[cursor..cursor + H2_FRAME_HEADER_LEN];
                                let flen = ((hdr[0] as usize) << 16)
                                    | ((hdr[1] as usize) << 8)
                                    | (hdr[2] as usize);
                                let ftype = hdr[3];
                                let flags = hdr[4];
                                let sid = u32::from_be_bytes([hdr[5], hdr[6], hdr[7], hdr[8]])
                                    & 0x7fff_ffff;
                                if flen > H2_MAX_FRAME_SIZE_DEFAULT {
                                    conn.send_goaway(ERR_FRAME_SIZE_ERROR);
                                    break;
                                }
                                if data.len() - cursor < H2_FRAME_HEADER_LEN + flen {
                                    break;
                                }
                                let payload = &data[cursor + H2_FRAME_HEADER_LEN
                                    ..cursor + H2_FRAME_HEADER_LEN + flen];
                                cursor += H2_FRAME_HEADER_LEN + flen;
                                conn.process_frame(ftype, flags, sid, payload);
                                if conn.should_close {
                                    break;
                                }
                                if conn.queued_wire_bytes() >= H2_FLUSH_AT {
                                    need_flush = true;
                                    break;
                                }
                            }
                            consumed = if need_flush || conn.should_close {
                                cursor
                            } else {
                                if cursor < data.len() {
                                    copy_tail = Some((cursor, data.len()));
                                }
                                data.len()
                            };
                            if let Some((s, e)) = copy_tail {
                                read_buf.extend_from_slice(&data[s..e]);
                            }
                        } else {
                            read_buf.extend_from_slice(data);
                            consumed = data.len();
                        }
                        true
                    }
                    Poll::Pending => false,
                }
            };
            if !poll_res {
                break;
            }
            Pin::new(&mut tls_stream).consume(consumed);
            if !read_buf.is_empty() {
                let mut cursor = 0usize;
                while read_buf.len() - cursor >= H2_FRAME_HEADER_LEN {
                    let hdr = &read_buf[cursor..cursor + H2_FRAME_HEADER_LEN];
                    let flen =
                        ((hdr[0] as usize) << 16) | ((hdr[1] as usize) << 8) | (hdr[2] as usize);
                    let ftype = hdr[3];
                    let flags = hdr[4];
                    let sid = u32::from_be_bytes([hdr[5], hdr[6], hdr[7], hdr[8]]) & 0x7fff_ffff;
                    if flen > H2_MAX_FRAME_SIZE_DEFAULT {
                        conn.send_goaway(ERR_FRAME_SIZE_ERROR);
                        break;
                    }
                    if read_buf.len() - cursor < H2_FRAME_HEADER_LEN + flen {
                        break;
                    }
                    let payload = &read_buf
                        [cursor + H2_FRAME_HEADER_LEN..cursor + H2_FRAME_HEADER_LEN + flen];
                    cursor += H2_FRAME_HEADER_LEN + flen;
                    conn.process_frame(ftype, flags, sid, payload);
                    if conn.should_close {
                        break;
                    }
                    if conn.queued_wire_bytes() >= H2_FLUSH_AT {
                        need_flush = true;
                        break;
                    }
                }
                if cursor > 0 {
                    read_buf.advance(cursor);
                    if read_buf.is_empty() {
                        read_buf.clear();
                    }
                }
            }
            if need_flush || conn.should_close {
                if conn.has_queued_writes()
                    && flush_conn_writes(&mut tls_stream, &mut conn).await.is_err()
                {
                    conn.should_close = true;
                }
                if conn.should_close {
                    break 'outer;
                }
            }
        }

        if conn.has_queued_writes() && flush_conn_writes(&mut tls_stream, &mut conn).await.is_err()
        {
            break 'outer;
        }
        if conn_closed || conn.should_close {
            break 'outer;
        }
        if !conn.goaway_sent && is_shutdown_pending(&mut shutdown_probe) {
            conn.send_goaway(ERR_NO_ERROR);
            let _ = flush_conn_writes(&mut tls_stream, &mut conn).await;
            break 'outer;
        }
        tokio::select! {
            biased;
            res = tls_stream.fill_buf() => match res {
                Ok([]) | Err(_) => break 'outer,
                Ok(data) => {
                    conn.refresh_clock();
                    let mut need_flush = false;
                    let consumed = if read_buf.is_empty() {
                        let mut cursor = 0usize;
                        while data.len() - cursor >= H2_FRAME_HEADER_LEN {
                            let hdr = &data[cursor..cursor + H2_FRAME_HEADER_LEN];
                            let flen = ((hdr[0] as usize) << 16)
                                | ((hdr[1] as usize) << 8)
                                | (hdr[2] as usize);
                            let ftype = hdr[3];
                            let flags = hdr[4];
                            let sid =
                                u32::from_be_bytes([hdr[5], hdr[6], hdr[7], hdr[8]]) & 0x7fff_ffff;
                            if flen > H2_MAX_FRAME_SIZE_DEFAULT {
                                conn.send_goaway(ERR_FRAME_SIZE_ERROR);
                                break;
                            }
                            if data.len() - cursor < H2_FRAME_HEADER_LEN + flen {
                                break;
                            }
                            let payload = &data
                                [cursor + H2_FRAME_HEADER_LEN..cursor + H2_FRAME_HEADER_LEN + flen];
                            cursor += H2_FRAME_HEADER_LEN + flen;
                            conn.process_frame(ftype, flags, sid, payload);
                            if conn.should_close {
                                break;
                            }
                            if conn.queued_wire_bytes() >= H2_FLUSH_AT {
                                need_flush = true;
                                break;
                            }
                        }
                        if need_flush || conn.should_close {
                            cursor
                        } else {
                            if cursor < data.len() {
                                read_buf.extend_from_slice(&data[cursor..]);
                            }
                            data.len()
                        }
                    } else {
                        read_buf.extend_from_slice(data);
                        data.len()
                    };
                    Pin::new(&mut tls_stream).consume(consumed);
                    if need_flush
                        && flush_conn_writes(&mut tls_stream, &mut conn).await.is_err()
                    {
                        break 'outer;
                    }
                    if conn.should_close {
                        if conn.has_queued_writes() {
                            let _ = flush_conn_writes(&mut tls_stream, &mut conn).await;
                        }
                        break 'outer;
                    }
                }
            },
            () = &mut shutdown_fut, if !conn.goaway_sent => {
                conn.send_goaway(ERR_NO_ERROR);
                let _ = flush_conn_writes(&mut tls_stream, &mut conn).await;
                break 'outer;
            }
        }
    }

    let _ = tokio::time::timeout(Duration::from_secs(2), tls_stream.shutdown()).await;
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::module::ModuleRegistry;
    use nozdormu_edge_upstream::UpstreamPoolManager;
    use nozdormu_gateway_ir::{L7RouteSpec, PathMatch, RouteId, RouteMatch};
    use zilliax::listener::Challenges;

    struct DummyMod;
    impl EdgeModule for DummyMod {
        fn handle(&self, _req: &ModuleRequest<'_>, resp: &mut ModuleResponse) {
            resp.set_status(200);
            resp.set_content_type("text/plain");
            resp.set_body(b"ok");
        }
    }

    #[test]
    fn enforces_max_concurrent_streams_including_half_closed_remote() {
        let mut reg = ModuleRegistry::new();
        reg.register("dummy", DummyMod);
        let pipeline = Arc::new(
            ProxyPipeline::new(Arc::new(UpstreamPoolManager::new()), Challenges::default())
                .with_modules(Arc::new(reg)),
        );
        let route = L7RouteSpec {
            id: RouteId::new("r1"),
            site_id: nozdormu_proto::SiteId::new("s1"),
            module: Some("dummy".to_owned()),
            matches: vec![RouteMatch {
                path: Some(PathMatch::Exact("/ok".to_owned())),
                ..RouteMatch::default()
            }],
            ..L7RouteSpec::default()
        };
        pipeline.reload_gateway_routes(&[route]).unwrap();

        let mut conn = H2FastConn::new(pipeline, 8443, None);
        conn.write_buf.clear();

        // Client sets SETTINGS_INITIAL_WINDOW_SIZE (0x4) = 0 so outbound DATA stays queued
        // in half-closed (remote) state.
        let mut settings_payload = [0u8; 6];
        settings_payload[0..2].copy_from_slice(&0x4u16.to_be_bytes());
        settings_payload[2..6].copy_from_slice(&0u32.to_be_bytes());
        conn.process_frame(FRAME_SETTINGS, 0, 0, &settings_payload);
        conn.write_buf.clear();

        // Minimal HPACK GET https://localhost /ok (literal :path "/ok")
        let hdr_block = [0x82, 0x87, 0x04, 0x03, b'/', b'o', b'k'];
        for i in 0..H2_MAX_CONCURRENT_STREAMS {
            let sid = i * 2 + 1;
            conn.process_frame(
                FRAME_HEADERS,
                FLAG_END_STREAM | FLAG_END_HEADERS,
                sid,
                &hdr_block,
            );
        }
        assert_eq!(
            conn.active_streams.len(),
            H2_MAX_CONCURRENT_STREAMS as usize
        );
        conn.write_buf.clear();

        // Stream 513 exceeds advertised MAX_CONCURRENT_STREAMS=256 and MUST get RST_STREAM(PROTOCOL_ERROR).
        let over_sid = H2_MAX_CONCURRENT_STREAMS * 2 + 1;
        conn.process_frame(
            FRAME_HEADERS,
            FLAG_END_STREAM | FLAG_END_HEADERS,
            over_sid,
            &hdr_block,
        );
        assert!(conn.write_buf.len() >= H2_FRAME_HEADER_LEN + 4);
        assert_eq!(conn.write_buf[3], FRAME_RST_STREAM);
        let rst_sid = u32::from_be_bytes([
            conn.write_buf[5],
            conn.write_buf[6],
            conn.write_buf[7],
            conn.write_buf[8],
        ]) & 0x7fff_ffff;
        let err_code = u32::from_be_bytes([
            conn.write_buf[9],
            conn.write_buf[10],
            conn.write_buf[11],
            conn.write_buf[12],
        ]);
        assert_eq!(rst_sid, over_sid);
        assert_eq!(err_code, ERR_PROTOCOL_ERROR);
    }
}
