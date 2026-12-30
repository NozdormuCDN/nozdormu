//! Direct `#![forbid(unsafe_code)]` `quinn-proto` + `quinn-udp` + zero-`HeaderMap` RFC 9114/9204
//! HTTP/3 fast reactor unlocking full kernel UDP GSO (`max_gso_segments()`, typically 64 vs
//! `quinn`'s hardcoded 10) and eliminating per-connection/per-stream mutexes and task spawns.

use std::collections::VecDeque;
use std::io::{self, IoSliceMut};
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::{Duration, Instant};

use bytes::{Bytes, BytesMut};
use nozdormu_edge_proxy::{
    IngressProtocol, ModuleCapabilities, ModuleRequest, ModuleResponse, ProxyPipeline,
    ServerDrainConfig,
};
use nozdormu_edge_static::{StaticFileServer, StaticResponse};
use nozdormu_edge_tls::SniCertRouter;
use quinn_proto::{
    Connection, ConnectionHandle, DatagramEvent, Dir, EcnCodepoint as ProtoEcn, Endpoint,
    EndpointConfig, Event, ReadError, StreamEvent, StreamId, Transmit as ProtoTransmit, VarInt,
    WriteError,
};
use quinn_udp::{
    BATCH_SIZE, EcnCodepoint as UdpEcn, RecvMeta, Transmit as UdpTransmit, UdpSocketState,
};
use rustc_hash::FxHashMap;
use smallvec::SmallVec;
use tokio::io::Interest;
use tokio::net::UdpSocket;
use tokio::sync::watch;

use crate::congestion::H3TransportOptions;
use crate::error::H3Error;
use crate::qpack_fast::{
    DecodedH3Headers, H3_MAX_FIELD_SECTION_SIZE, H3HeaderError, decode_qpack_field_section,
    encode_qpack_content_length, encode_qpack_content_type, encode_qpack_literal_header,
    encode_qpack_prefix, encode_qpack_static_name_literal, encode_qpack_status, read_quic_varint,
    write_quic_varint,
};
use crate::server::serve_h3_endpoint;
use crate::tls::build_quic_server_config_pair_with_router;

// RFC 9114 HTTP/3 error codes
const H3_NO_ERROR: u32 = 0x0100;
const H3_STREAM_CREATION_ERROR: u32 = 0x0103;
const H3_CLOSED_CRITICAL_STREAM: u32 = 0x0104;
const H3_FRAME_UNEXPECTED: u32 = 0x0105;
const H3_FRAME_ERROR: u32 = 0x0106;
const H3_EXCESSIVE_LOAD: u32 = 0x0107;
const H3_ID_ERROR: u32 = 0x0108;
const H3_SETTINGS_ERROR: u32 = 0x0109;
const H3_MISSING_SETTINGS: u32 = 0x010a;
const H3_MESSAGE_ERROR: u32 = 0x010e;
const QPACK_DECOMPRESSION_FAILED: u32 = 0x0200;
const QPACK_ENCODER_STREAM_ERROR: u32 = 0x0201;
const QPACK_DECODER_STREAM_ERROR: u32 = 0x0202;

// RFC 9114 HTTP/3 stream types
const UNI_STREAM_CONTROL: u64 = 0x00;
const UNI_STREAM_PUSH: u64 = 0x01;
const UNI_STREAM_QPACK_ENCODER: u64 = 0x02;
const UNI_STREAM_QPACK_DECODER: u64 = 0x03;

// RFC 9114 HTTP/3 frame types
const FRAME_DATA: u64 = 0x00;
const FRAME_HEADERS: u64 = 0x01;
const FRAME_CANCEL_PUSH: u64 = 0x03;
const FRAME_SETTINGS: u64 = 0x04;
const FRAME_PUSH_PROMISE: u64 = 0x05;
const FRAME_GOAWAY: u64 = 0x07;
const FRAME_MAX_PUSH_ID: u64 = 0x0d;

// RFC 9114 / RFC 9204 settings identifiers
const SETTING_QPACK_MAX_TABLE_CAPACITY: u64 = 0x01;
const SETTING_MAX_FIELD_SECTION_SIZE: u64 = 0x06;
const SETTING_QPACK_BLOCKED_STREAMS: u64 = 0x07;

const MAX_RECV_BATCHES_PER_TURN: usize = 64;
const MAX_GSO_TRANSMITS_PER_CONN: usize = 32;
const MAX_SAFE_GSO_PAYLOAD_BYTES: usize = 62 * 1024;
const MAX_TX_BUF_CAP: usize = 96 * 1024;
const MAX_QPACK_MEMO_HDR_BYTES: usize = 96;
const QPACK_MEMO_SLOTS: usize = 64;
const QPACK_MEMO_WAYS: usize = 4;
const QPACK_MEMO_SETS: usize = QPACK_MEMO_SLOTS / QPACK_MEMO_WAYS;
const RECV_BATCH_SLOTS: usize = 16;

const _: () = assert!(RECV_BATCH_SLOTS <= BATCH_SIZE);

#[inline]
fn qpack_memo_set_base(hdr: &[u8]) -> usize {
    use std::hash::Hasher as _;
    let mut hasher = rustc_hash::FxHasher::default();
    hasher.write(hdr);
    let h = hasher.finish();
    (usize::try_from((h ^ (h >> 17)) & ((QPACK_MEMO_SETS - 1) as u64)).unwrap_or(0))
        * QPACK_MEMO_WAYS
}
const LARGE_BODY_ZERO_COPY_MIN: usize = 4096;
const DEFAULT_MAX_REQ_BODY_BYTES: usize = 16 * 1024 * 1024;
const MAX_CTRL_BUF_BYTES: usize = 64 * 1024;

/// Bound fast-reactor HTTP/3 endpoint using `quinn-proto` + `quinn-udp` directly.
pub struct BoundH3FastEndpoint {
    io: UdpSocket,
    udp_state: UdpSocketState,
    endpoint: Endpoint,
    loopback_v4_server_config: Arc<quinn_proto::ServerConfig>,
    loopback_v6_server_config: Arc<quinn_proto::ServerConfig>,
    local_addr: SocketAddr,
    max_gso_segments: usize,
    gro_segments: usize,
}

impl std::fmt::Debug for BoundH3FastEndpoint {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("BoundH3FastEndpoint")
            .field("local_addr", &self.local_addr)
            .field("max_gso_segments", &self.max_gso_segments)
            .field("gro_segments", &self.gro_segments)
            .finish_non_exhaustive()
    }
}

/// Either the direct zero-alloc `quinn-proto` + `quinn-udp` fast reactor or the standard
/// `quinn` + `h3` endpoint (used for upstream proxying, hooks, or `experimental-generation`).
pub enum H3OptimalEndpoint {
    /// Direct zero-`HeaderMap`, full-GSO fast reactor for pure local `Static`/`Module` routes.
    Fast(Box<BoundH3FastEndpoint>),
    /// Full-featured `quinn` + `h3` endpoint.
    Standard(quinn::Endpoint),
}

impl std::fmt::Debug for H3OptimalEndpoint {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Fast(ep) => f.debug_tuple("Fast").field(ep).finish(),
            Self::Standard(_) => f.debug_tuple("Standard").finish_non_exhaustive(),
        }
    }
}

/// Binds either the direct `quinn-proto` + `quinn-udp` fast reactor (when `fast_eligible` is
/// `true` and `experimental-generation` is disabled) or the standard `quinn` + `h3` endpoint.
///
/// # Errors
///
/// Returns [`H3Error`] if socket inspection, QUIC TLS configuration, or endpoint creation fails.
pub fn bind_h3_optimal_with_router(
    socket: std::net::UdpSocket,
    router: Arc<SniCertRouter>,
    pqc_strict: bool,
    options: H3TransportOptions,
    alpn_protocols: &[String],
    fast_eligible: bool,
) -> Result<H3OptimalEndpoint, H3Error> {
    if cfg!(not(feature = "experimental-generation")) && fast_eligible {
        let local_addr = socket.local_addr()?;
        let (server_config, loopback_v4_server_config, loopback_v6_server_config) =
            build_quic_server_config_pair_with_router(
                router,
                Some(local_addr.ip()),
                pqc_strict,
                options,
                alpn_protocols,
            )?;
        let udp_state = UdpSocketState::new((&socket).into())?;
        let allow_mtud = !udp_state.may_fragment();
        let max_gso_segments = udp_state.max_gso_segments().max(1);
        let gro_segments = udp_state.gro_segments().max(1);
        let io = UdpSocket::from_std(socket)?;
        let mut ep_cfg = EndpointConfig::default();
        let _ = ep_cfg.max_udp_payload_size(64_512);
        let endpoint = Endpoint::new(
            Arc::new(ep_cfg),
            Some(Arc::new(server_config)),
            allow_mtud,
            None,
        );
        return Ok(H3OptimalEndpoint::Fast(Box::new(BoundH3FastEndpoint {
            io,
            udp_state,
            endpoint,
            loopback_v4_server_config,
            loopback_v6_server_config,
            local_addr,
            max_gso_segments,
            gro_segments,
        })));
    }
    let endpoint = crate::server::bind_h3_endpoint_with_router(
        socket,
        router,
        pqc_strict,
        options,
        alpn_protocols,
    )?;
    Ok(H3OptimalEndpoint::Standard(endpoint))
}

/// Serves an [`H3OptimalEndpoint`] into `pipeline` until `shutdown` becomes `true`.
pub async fn serve_h3_optimal_endpoint(
    endpoint: H3OptimalEndpoint,
    pipeline: Arc<ProxyPipeline>,
    shutdown: watch::Receiver<bool>,
    drain: ServerDrainConfig,
) {
    serve_h3_optimal_endpoint_balanced(endpoint, pipeline, shutdown, drain, None, 0).await;
}

/// Serves an [`H3OptimalEndpoint`] with optional cross-shard connected-UDP load balancing.
pub async fn serve_h3_optimal_endpoint_balanced(
    endpoint: H3OptimalEndpoint,
    pipeline: Arc<ProxyPipeline>,
    shutdown: watch::Receiver<bool>,
    drain: ServerDrainConfig,
    balancer: Option<(
        usize,
        Arc<H3FastShardBalancer>,
        tokio::sync::mpsc::UnboundedReceiver<HandedOffH3Initial>,
    )>,
    max_window_bytes: u64,
) {
    match endpoint {
        H3OptimalEndpoint::Fast(fast) => {
            serve_h3_fast_endpoint(*fast, pipeline, shutdown, drain, balancer, max_window_bytes)
                .await;
        }
        H3OptimalEndpoint::Standard(std_ep) => {
            drop(balancer);
            serve_h3_endpoint(std_ep, pipeline, shutdown, drain).await;
        }
    }
}

const MAX_CONNECTED_H3_SOCKETS_PER_SHARD: usize = 16;

#[repr(align(128))]
struct PaddedH3Load(std::sync::atomic::AtomicUsize);

/// RAII guard tracking an active HTTP/3 connection on a dedicated IO shard.
struct H3ShardLoadGuard {
    balancer: Arc<H3FastShardBalancer>,
    shard_idx: usize,
}

impl std::fmt::Debug for H3ShardLoadGuard {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("H3ShardLoadGuard")
            .field("shard_idx", &self.shard_idx)
            .finish_non_exhaustive()
    }
}

impl Drop for H3ShardLoadGuard {
    fn drop(&mut self) {
        self.balancer.loads[self.shard_idx]
            .0
            .fetch_sub(1, std::sync::atomic::Ordering::Relaxed);
    }
}

/// Initial (or racing follow-up) QUIC datagram handed off from a busier H3 shard.
pub struct HandedOffH3Initial {
    peer_addr: SocketAddr,
    dst_ip: Option<std::net::IpAddr>,
    ecn: Option<ProtoEcn>,
    data: BytesMut,
    load_guard: Option<H3ShardLoadGuard>,
}

impl std::fmt::Debug for HandedOffH3Initial {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("HandedOffH3Initial")
            .field("peer_addr", &self.peer_addr)
            .field("bytes", &self.data.len())
            .field("has_guard", &self.load_guard.is_some())
            .finish_non_exhaustive()
    }
}

/// Least-loaded cross-shard HTTP/3 connection balancer using connected UDP sockets for
/// overflow connections (`0` handoffs on single-connection probes, exact balance on 64c).
pub struct H3FastShardBalancer {
    loads: Vec<PaddedH3Load>,
    handoff_txs: Vec<tokio::sync::mpsc::UnboundedSender<HandedOffH3Initial>>,
}

impl std::fmt::Debug for H3FastShardBalancer {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("H3FastShardBalancer")
            .field("shards", &self.loads.len())
            .finish_non_exhaustive()
    }
}

impl H3FastShardBalancer {
    /// Creates a shared H3 shard balancer and returns per-shard handoff receivers.
    #[must_use]
    pub fn new_pool(
        shards: usize,
    ) -> (
        Arc<Self>,
        Vec<tokio::sync::mpsc::UnboundedReceiver<HandedOffH3Initial>>,
    ) {
        let mut loads = Vec::with_capacity(shards);
        let mut handoff_txs = Vec::with_capacity(shards);
        let mut receivers = Vec::with_capacity(shards);
        for _ in 0..shards {
            loads.push(PaddedH3Load(std::sync::atomic::AtomicUsize::new(0)));
            let (tx, rx) = tokio::sync::mpsc::unbounded_channel();
            handoff_txs.push(tx);
            receivers.push(rx);
        }
        (Arc::new(Self { loads, handoff_txs }), receivers)
    }

    #[inline]
    fn acquire_on(self: &Arc<Self>, shard_idx: usize) -> H3ShardLoadGuard {
        self.loads[shard_idx]
            .0
            .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        H3ShardLoadGuard {
            balancer: Arc::clone(self),
            shard_idx,
        }
    }
}

#[cfg(unix)]
fn bind_connected_h3_udp(
    local_addr: SocketAddr,
    peer_addr: SocketAddr,
    dst_ip: Option<std::net::IpAddr>,
    max_window_bytes: u64,
) -> io::Result<(UdpSocket, UdpSocketState)> {
    use std::net::{Ipv4Addr, Ipv6Addr, SocketAddrV4, SocketAddrV6};

    use socket2::{Domain, Protocol, SockAddr, Socket, Type};

    let sock = if local_addr.is_ipv6() {
        let s = Socket::new(Domain::IPV6, Type::DGRAM, Some(Protocol::UDP))?;
        let _ = s.set_only_v6(false);
        s.set_reuse_address(true)?;
        s.set_reuse_port(true)?;
        if max_window_bytes > 0 {
            nozdormu_edge_upstream::tune_udp_socket_buffers(&s, max_window_bytes);
        }
        s.set_nonblocking(true)?;
        let peer_v6 = match peer_addr {
            SocketAddr::V6(v6) => v6,
            SocketAddr::V4(v4) => SocketAddrV6::new(v4.ip().to_ipv6_mapped(), v4.port(), 0, 0),
        };
        let bind_ip_v6 = if !local_addr.ip().is_unspecified() {
            match local_addr.ip() {
                std::net::IpAddr::V6(v6) => v6,
                std::net::IpAddr::V4(v4) => v4.to_ipv6_mapped(),
            }
        } else if let Some(dip) = dst_ip {
            match dip {
                std::net::IpAddr::V6(v6) => v6,
                std::net::IpAddr::V4(v4) => v4.to_ipv6_mapped(),
            }
        } else if peer_addr.ip().to_canonical().is_ipv4() {
            Ipv4Addr::LOCALHOST.to_ipv6_mapped()
        } else {
            Ipv6Addr::LOCALHOST
        };
        s.bind(&SockAddr::from(SocketAddrV6::new(
            bind_ip_v6,
            local_addr.port(),
            0,
            0,
        )))?;
        s.connect(&SockAddr::from(peer_v6))?;
        s
    } else {
        let SocketAddr::V4(peer_v4) = peer_addr else {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "cannot connect IPv4 H3 socket to IPv6 peer",
            ));
        };
        let s = Socket::new(Domain::IPV4, Type::DGRAM, Some(Protocol::UDP))?;
        s.set_reuse_address(true)?;
        s.set_reuse_port(true)?;
        if max_window_bytes > 0 {
            nozdormu_edge_upstream::tune_udp_socket_buffers(&s, max_window_bytes);
        }
        s.set_nonblocking(true)?;
        let bind_ip_v4 = if !local_addr.ip().is_unspecified() {
            match local_addr.ip() {
                std::net::IpAddr::V4(v4) => v4,
                std::net::IpAddr::V6(_) => Ipv4Addr::LOCALHOST,
            }
        } else if let Some(std::net::IpAddr::V4(v4)) = dst_ip {
            v4
        } else {
            Ipv4Addr::LOCALHOST
        };
        s.bind(&SockAddr::from(SocketAddrV4::new(
            bind_ip_v4,
            local_addr.port(),
        )))?;
        s.connect(&SockAddr::from(peer_v4))?;
        s
    };
    let std_sock: std::net::UdpSocket = sock.into();
    let state = UdpSocketState::new((&std_sock).into())?;
    let io = UdpSocket::from_std(std_sock)?;
    Ok((io, state))
}

#[cfg(not(unix))]
fn bind_connected_h3_udp(
    _local_addr: SocketAddr,
    _peer_addr: SocketAddr,
    _dst_ip: Option<std::net::IpAddr>,
    _max_window_bytes: u64,
) -> io::Result<(UdpSocket, UdpSocketState)> {
    Err(io::Error::new(
        io::ErrorKind::Unsupported,
        "connected UDP SO_REUSEPORT requires unix",
    ))
}

#[derive(Clone)]
enum CachedH3Target {
    Static(Arc<StaticFileServer>),
    Module {
        module: Arc<dyn nozdormu_edge_proxy::EdgeModule>,
        caps: ModuleCapabilities,
    },
}

#[derive(Clone)]
enum CachedH3Path {
    Exact(SmallVec<[u8; 32]>),
    Prefix(SmallVec<[u8; 32]>),
}

impl CachedH3Path {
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

struct CachedH3Route {
    epoch: u64,
    host: SmallVec<[u8; 32]>,
    path: CachedH3Path,
    target: CachedH3Target,
}

enum UniStreamKind {
    Unknown,
    Control,
    QpackEncoder,
    QpackDecoder,
    Ignored,
}

struct UniStreamState {
    kind: UniStreamKind,
    buf: Vec<u8>,
}

struct BidiStreamState {
    buf: Vec<u8>,
    saw_headers: bool,
    saw_data: bool,
    target: Option<CachedH3Target>,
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

struct PendingH3Send {
    chunks: SmallVec<[Bytes; 2]>,
    idx: usize,
    finish_when_done: bool,
}

struct FastConnGuard {
    pipeline: Arc<ProxyPipeline>,
}

impl FastConnGuard {
    fn new(pipeline: Arc<ProxyPipeline>) -> Self {
        pipeline.connection_opened();
        Self { pipeline }
    }
}

impl Drop for FastConnGuard {
    fn drop(&mut self) {
        self.pipeline.connection_closed();
    }
}

#[derive(Clone)]
enum MemoStaticHit {
    Wire {
        frame: Bytes,
        cached_at: Instant,
        epoch: u64,
    },
    Resp {
        resp: StaticResponse,
        cached_at: Instant,
        epoch: u64,
    },
}

impl MemoStaticHit {
    #[inline]
    fn from_response(resp: StaticResponse, is_head: bool, cached_at: Instant, epoch: u64) -> Self {
        if let Some(frame) = build_static_h3_wire_frame(&resp, is_head) {
            Self::Wire {
                frame,
                cached_at,
                epoch,
            }
        } else {
            Self::Resp {
                resp,
                cached_at,
                epoch,
            }
        }
    }

    #[inline]
    const fn cached_at(&self) -> Instant {
        match self {
            Self::Wire { cached_at, .. } | Self::Resp { cached_at, .. } => *cached_at,
        }
    }

    #[inline]
    const fn epoch(&self) -> u64 {
        match self {
            Self::Wire { epoch, .. } | Self::Resp { epoch, .. } => *epoch,
        }
    }
}

fn build_static_h3_wire_frame(sresp: &StaticResponse, is_head: bool) -> Option<Bytes> {
    if is_head
        || sresp.status != http::StatusCode::OK
        || sresp.content_range.is_some()
        || sresp.allow.is_some()
        || sresp.body.is_empty()
        || sresp.body.len() > 128 * 1024
    {
        return None;
    }
    let mut qpack = Vec::with_capacity(64);
    encode_qpack_prefix(&mut qpack);
    encode_qpack_status(&mut qpack, 200);
    encode_qpack_content_type(&mut qpack, sresp.content_type.as_bytes());
    qpack.push(0xc0 | 32); // accept-ranges: bytes
    if let Some(enc) = sresp.content_encoding {
        match enc {
            "br" => qpack.push(0xc0 | 0x2a),
            "gzip" => qpack.push(0xc0 | 0x2b),
            other => encode_qpack_static_name_literal(&mut qpack, 42, other.as_bytes()),
        }
    }
    if sresp.vary_accept_encoding {
        qpack.push(0xc0 | 0x3b); // vary: accept-encoding
    }
    let mut out = BytesMut::with_capacity(64 + sresp.body.len());
    out.extend_from_slice(&[0x01]);
    let mut tmp = Vec::with_capacity(16);
    write_quic_varint(&mut tmp, qpack.len() as u64);
    out.extend_from_slice(&tmp);
    out.extend_from_slice(&qpack);
    out.extend_from_slice(&[0x00]);
    tmp.clear();
    write_quic_varint(&mut tmp, sresp.body.len() as u64);
    out.extend_from_slice(&tmp);
    out.extend_from_slice(&sresp.body);
    Some(out.freeze())
}

#[derive(Clone)]
struct QpackReqMemo {
    raw_hdr: [u8; MAX_QPACK_MEMO_HDR_BYTES],
    raw_len: u8,
    router_epoch: u64,
    route_slot: u8,
    is_head: bool,
    method: SmallVec<[u8; 8]>,
    path: SmallVec<[u8; 48]>,
    query: SmallVec<[u8; 32]>,
    accept_encoding: Option<SmallVec<[u8; 32]>>,
    static_hit: Option<MemoStaticHit>,
}

#[allow(clippy::struct_excessive_bools)]
struct FastH3Conn {
    conn: Connection,
    peer_addr: SocketAddr,
    _guard: FastConnGuard,
    _h3_load_guard: Option<H3ShardLoadGuard>,
    tls_sni: Option<String>,
    server_ctrl_id: Option<StreamId>,
    server_ctrl_sent: bool,
    goaway_sent: bool,
    max_bidi_next_id: u64,
    ctrl_uni: Option<StreamId>,
    qpack_enc_uni: Option<StreamId>,
    qpack_dec_uni: Option<StreamId>,
    client_settings_seen: bool,
    client_goaway_id: Option<u64>,
    skip_ctrl_bytes: u64,
    max_push_id: Option<u64>,
    uni_states: FxHashMap<StreamId, UniStreamState>,
    bidi_states: FxHashMap<StreamId, BidiStreamState>,
    pending_sends: FxHashMap<StreamId, PendingH3Send>,
    decoded: DecodedH3Headers,
    mod_resp: ModuleResponse,
    out_scratch: Vec<u8>,
    qpack_scratch: Vec<u8>,
    prefix_arena: BytesMut,
    qpack_memo: Box<[Option<QpackReqMemo>; QPACK_MEMO_SLOTS]>,
    qpack_memo_way_cursor: [u8; QPACK_MEMO_SETS],
    route_cache: [Option<CachedH3Route>; 4],
    cache_cursor: usize,
    close_reason: Option<u32>,
    local_port: u16,
    pipeline: Arc<ProxyPipeline>,
    dirty: bool,
    drained: bool,
}

impl FastH3Conn {
    fn new(
        conn: Connection,
        peer_addr: SocketAddr,
        local_port: u16,
        pipeline: Arc<ProxyPipeline>,
        h3_load_guard: Option<H3ShardLoadGuard>,
    ) -> Self {
        let guard = FastConnGuard::new(Arc::clone(&pipeline));
        Self {
            conn,
            peer_addr,
            _guard: guard,
            _h3_load_guard: h3_load_guard,
            tls_sni: None,
            server_ctrl_id: None,
            server_ctrl_sent: false,
            goaway_sent: false,
            max_bidi_next_id: 0,
            ctrl_uni: None,
            qpack_enc_uni: None,
            qpack_dec_uni: None,
            client_settings_seen: false,
            client_goaway_id: None,
            skip_ctrl_bytes: 0,
            max_push_id: None,
            uni_states: FxHashMap::default(),
            bidi_states: FxHashMap::default(),
            pending_sends: FxHashMap::default(),
            decoded: DecodedH3Headers::new(),
            mod_resp: ModuleResponse::new(),
            out_scratch: Vec::with_capacity(4096),
            qpack_scratch: Vec::with_capacity(64),
            prefix_arena: BytesMut::with_capacity(16 * 1024),
            qpack_memo: Box::new(std::array::from_fn(|_| None)),
            qpack_memo_way_cursor: [0; QPACK_MEMO_SETS],
            route_cache: [None, None, None, None],
            cache_cursor: 0,
            close_reason: None,
            local_port,
            pipeline,
            dirty: false,
            drained: false,
        }
    }

    #[inline]
    fn active_requests(&self) -> usize {
        self.bidi_states.len() + self.pending_sends.len()
    }

    fn close_with_error(&mut self, now: Instant, code: u32, reason: &'static [u8]) {
        if self.close_reason.is_none() {
            tracing::debug!(
                code,
                reason = %String::from_utf8_lossy(reason),
                "fast H3 closing connection"
            );
            self.close_reason = Some(code);
            self.conn
                .close(now, VarInt::from_u32(code), Bytes::from_static(reason));
        }
    }

    fn ensure_server_control_stream(&mut self) {
        if self.server_ctrl_sent || self.close_reason.is_some() {
            return;
        }
        let Some(sid) = self.conn.streams().open(Dir::Uni) else {
            return;
        };
        // Control stream type 0x00 + SETTINGS frame (0x04) with:
        // QPACK_MAX_TABLE_CAPACITY = 0, MAX_FIELD_SECTION_SIZE = 65536, QPACK_BLOCKED_STREAMS = 0
        self.out_scratch.clear();
        self.out_scratch.push(0x00); // control stream type
        self.out_scratch.push(0x04); // SETTINGS frame type
        let mut payload = Vec::with_capacity(16);
        write_quic_varint(&mut payload, SETTING_QPACK_MAX_TABLE_CAPACITY);
        write_quic_varint(&mut payload, 0);
        write_quic_varint(&mut payload, SETTING_MAX_FIELD_SECTION_SIZE);
        write_quic_varint(&mut payload, H3_MAX_FIELD_SECTION_SIZE as u64);
        write_quic_varint(&mut payload, SETTING_QPACK_BLOCKED_STREAMS);
        write_quic_varint(&mut payload, 0);
        write_quic_varint(&mut self.out_scratch, payload.len() as u64);
        self.out_scratch.extend_from_slice(&payload);
        let _ = self.conn.send_stream(sid).write(&self.out_scratch);
        self.server_ctrl_id = Some(sid);
        self.server_ctrl_sent = true;
    }

    fn send_goaway(&mut self, now: Instant) {
        if self.goaway_sent || self.close_reason.is_some() {
            return;
        }
        self.ensure_server_control_stream();
        let Some(sid) = self.server_ctrl_id else {
            self.close_with_error(now, H3_NO_ERROR, b"graceful shutdown");
            return;
        };
        self.out_scratch.clear();
        write_quic_varint(&mut self.out_scratch, FRAME_GOAWAY);
        let mut id_buf = Vec::with_capacity(8);
        write_quic_varint(&mut id_buf, self.max_bidi_next_id);
        write_quic_varint(&mut self.out_scratch, id_buf.len() as u64);
        self.out_scratch.extend_from_slice(&id_buf);
        let _ = self.conn.send_stream(sid).write(&self.out_scratch);
        self.goaway_sent = true;
    }

    fn process_events(&mut self, now: Instant) {
        self.ensure_server_control_stream();
        while let Some(ev) = self.conn.poll() {
            match ev {
                Event::HandshakeDataReady => {
                    self.tls_sni = self
                        .conn
                        .crypto_session()
                        .handshake_data()
                        .and_then(|any| {
                            any.downcast::<quinn_proto::crypto::rustls::HandshakeData>()
                                .ok()
                        })
                        .and_then(|hs| hs.server_name);
                }
                Event::Connected => {
                    self.ensure_server_control_stream();
                }
                Event::ConnectionLost { .. } => {
                    self.close_reason.get_or_insert(H3_NO_ERROR);
                }
                Event::Stream(StreamEvent::Opened { dir }) => {
                    while let Some(sid) = self.conn.streams().accept(dir) {
                        if dir == Dir::Uni {
                            self.on_uni_readable(sid, now);
                        } else {
                            let next = u64::from(sid).saturating_add(4);
                            if next > self.max_bidi_next_id {
                                self.max_bidi_next_id = next;
                            }
                            self.on_bidi_readable(sid, now);
                        }
                    }
                }
                Event::Stream(StreamEvent::Readable { id }) => {
                    if id.dir() == Dir::Uni {
                        self.on_uni_readable(id, now);
                    } else {
                        self.on_bidi_readable(id, now);
                    }
                }
                Event::Stream(StreamEvent::Writable { id }) => {
                    self.flush_pending_send(id);
                }
                Event::Stream(StreamEvent::Stopped { id, .. }) => {
                    if self.server_ctrl_id == Some(id) {
                        self.close_with_error(now, H3_CLOSED_CRITICAL_STREAM, b"control stopped");
                    } else {
                        self.pending_sends.remove(&id);
                    }
                }
                Event::Stream(StreamEvent::Finished { .. } | StreamEvent::Available { .. })
                | Event::DatagramReceived
                | Event::DatagramsUnblocked => {}
            }
            if self.close_reason.is_some() {
                break;
            }
        }
    }

    #[allow(clippy::too_many_lines)]
    fn on_uni_readable(&mut self, sid: StreamId, now: Instant) {
        if self.close_reason.is_some() {
            return;
        }
        let mut received = SmallVec::<[Bytes; 2]>::new();
        let mut fin = false;
        let mut reset = false;
        {
            let mut rs = self.conn.recv_stream(sid);
            let Ok(mut chunks) = rs.read(true) else {
                return;
            };
            loop {
                match chunks.next(usize::MAX) {
                    Ok(Some(chunk)) => {
                        if !chunk.bytes.is_empty() {
                            received.push(chunk.bytes);
                        }
                    }
                    Ok(None) => {
                        fin = true;
                        break;
                    }
                    Err(ReadError::Blocked) => break,
                    Err(ReadError::Reset(_)) => {
                        reset = true;
                        break;
                    }
                }
            }
            let _ = chunks.finalize();
        }
        if reset {
            if self.ctrl_uni == Some(sid)
                || self.qpack_enc_uni == Some(sid)
                || self.qpack_dec_uni == Some(sid)
            {
                self.close_with_error(now, H3_CLOSED_CRITICAL_STREAM, b"critical uni reset");
            }
            self.uni_states.remove(&sid);
            return;
        }
        let mut state = self.uni_states.remove(&sid).unwrap_or(UniStreamState {
            kind: UniStreamKind::Unknown,
            buf: Vec::new(),
        });
        for chunk in received {
            if matches!(state.kind, UniStreamKind::Ignored) {
                continue;
            }
            let mut slice = chunk.as_ref();
            if matches!(state.kind, UniStreamKind::Control) && self.skip_ctrl_bytes > 0 {
                let skip = usize::try_from(self.skip_ctrl_bytes.min(slice.len() as u64))
                    .unwrap_or(slice.len());
                self.skip_ctrl_bytes -= skip as u64;
                slice = &slice[skip..];
                if slice.is_empty() {
                    continue;
                }
            }
            if state.buf.len().saturating_add(slice.len()) > MAX_CTRL_BUF_BYTES {
                self.close_with_error(now, H3_EXCESSIVE_LOAD, b"uni buffer overflow");
                return;
            }
            state.buf.extend_from_slice(slice);
        }

        if matches!(state.kind, UniStreamKind::Unknown) {
            let Some((stream_type, consumed)) = read_quic_varint(&state.buf) else {
                if fin {
                    self.uni_states.remove(&sid);
                } else {
                    self.uni_states.insert(sid, state);
                }
                return;
            };
            state.buf.drain(..consumed);
            match stream_type {
                UNI_STREAM_CONTROL => {
                    if self.ctrl_uni.is_some() {
                        self.close_with_error(
                            now,
                            H3_STREAM_CREATION_ERROR,
                            b"duplicate control stream",
                        );
                        return;
                    }
                    self.ctrl_uni = Some(sid);
                    state.kind = UniStreamKind::Control;
                }
                UNI_STREAM_PUSH => {
                    self.close_with_error(now, H3_STREAM_CREATION_ERROR, b"client push stream");
                    return;
                }
                UNI_STREAM_QPACK_ENCODER => {
                    if self.qpack_enc_uni.is_some() {
                        self.close_with_error(
                            now,
                            H3_STREAM_CREATION_ERROR,
                            b"duplicate qpack encoder",
                        );
                        return;
                    }
                    self.qpack_enc_uni = Some(sid);
                    state.kind = UniStreamKind::QpackEncoder;
                }
                UNI_STREAM_QPACK_DECODER => {
                    if self.qpack_dec_uni.is_some() {
                        self.close_with_error(
                            now,
                            H3_STREAM_CREATION_ERROR,
                            b"duplicate qpack decoder",
                        );
                        return;
                    }
                    self.qpack_dec_uni = Some(sid);
                    state.kind = UniStreamKind::QpackDecoder;
                }
                _ => {
                    state.kind = UniStreamKind::Ignored;
                    state.buf.clear();
                    let _ = self
                        .conn
                        .recv_stream(sid)
                        .stop(VarInt::from_u32(H3_STREAM_CREATION_ERROR));
                    return;
                }
            }
        }

        match state.kind {
            UniStreamKind::Control => {
                if !self.process_control_stream(&mut state.buf, fin, now) {
                    return;
                }
                if fin {
                    self.close_with_error(now, H3_CLOSED_CRITICAL_STREAM, b"control closed");
                    return;
                }
            }
            UniStreamKind::QpackEncoder => {
                if let Ok(consumed) = consume_qpack_encoder_stream_zero_cap(&state.buf) {
                    if consumed > 0 {
                        state.buf.drain(..consumed);
                    }
                } else {
                    self.close_with_error(
                        now,
                        QPACK_ENCODER_STREAM_ERROR,
                        b"dynamic table unsupported",
                    );
                    return;
                }
                if fin {
                    self.close_with_error(now, H3_CLOSED_CRITICAL_STREAM, b"qpack enc closed");
                    return;
                }
            }
            UniStreamKind::QpackDecoder => {
                // RFC 9204 §4.4.2: Stream Cancellation (01xxxxxx) is valid even when
                // SETTINGS_QPACK_MAX_TABLE_CAPACITY = 0. Section Ack (1xxxxxxx) and Insert Count
                // Increment (00xxxxxx) are invalid without a dynamic table.
                let mut pos = 0usize;
                while pos < state.buf.len() {
                    let start = pos;
                    let b = state.buf[pos];
                    if b & 0xc0 != 0x40 {
                        self.close_with_error(
                            now,
                            QPACK_DECODER_STREAM_ERROR,
                            b"unexpected decoder data",
                        );
                        return;
                    }
                    // Consume 6-bit prefix integer
                    pos += 1;
                    if b & 0x3f == 0x3f {
                        let mut found_end = false;
                        while pos < state.buf.len() {
                            let cont = state.buf[pos];
                            pos += 1;
                            if cont & 0x80 == 0 {
                                found_end = true;
                                break;
                            }
                        }
                        if !found_end {
                            pos = start;
                            break;
                        }
                    }
                }
                if pos > 0 {
                    state.buf.drain(..pos);
                }
                if fin {
                    self.close_with_error(now, H3_CLOSED_CRITICAL_STREAM, b"qpack dec closed");
                    return;
                }
            }
            UniStreamKind::Ignored | UniStreamKind::Unknown => {
                if fin {
                    return;
                }
            }
        }
        self.uni_states.insert(sid, state);
    }

    #[allow(clippy::too_many_lines)]
    fn process_control_stream(&mut self, buf: &mut Vec<u8>, fin: bool, now: Instant) -> bool {
        if self.skip_ctrl_bytes > 0 {
            let take =
                usize::try_from(self.skip_ctrl_bytes.min(buf.len() as u64)).unwrap_or(buf.len());
            if take > 0 {
                buf.drain(..take);
                self.skip_ctrl_bytes -= take as u64;
            }
            if self.skip_ctrl_bytes > 0 {
                if fin {
                    self.close_with_error(now, H3_FRAME_ERROR, b"truncated unknown ctrl frame");
                    return false;
                }
                return true;
            }
        }
        let mut offset = 0usize;
        while offset < buf.len() {
            let Some((ftype, t_len)) = read_quic_varint(&buf[offset..]) else {
                if fin {
                    self.close_with_error(now, H3_FRAME_ERROR, b"truncated ctrl frame type");
                    return false;
                }
                break;
            };
            let Some((flen, l_len)) = read_quic_varint(&buf[offset + t_len..]) else {
                if fin {
                    self.close_with_error(now, H3_FRAME_ERROR, b"truncated ctrl frame len");
                    return false;
                }
                break;
            };
            let hdr_len = t_len + l_len;

            // Validate frame type and ordering before waiting for or buffering the payload.
            if matches!(ftype, 0x02 | 0x06 | 0x08 | 0x09) {
                self.close_with_error(now, H3_FRAME_UNEXPECTED, b"reserved h2 frame type");
                return false;
            }
            if !self.client_settings_seen && ftype != FRAME_SETTINGS {
                self.close_with_error(now, H3_MISSING_SETTINGS, b"first ctrl frame not settings");
                return false;
            }
            if self.client_settings_seen
                && matches!(
                    ftype,
                    FRAME_SETTINGS | FRAME_DATA | FRAME_HEADERS | FRAME_PUSH_PROMISE
                )
            {
                self.close_with_error(now, H3_FRAME_UNEXPECTED, b"unexpected ctrl frame");
                return false;
            }

            let is_known_ctrl = matches!(
                ftype,
                FRAME_SETTINGS | FRAME_CANCEL_PUSH | FRAME_MAX_PUSH_ID | FRAME_GOAWAY
            );
            if is_known_ctrl {
                if flen > MAX_CTRL_BUF_BYTES as u64 {
                    self.close_with_error(now, H3_EXCESSIVE_LOAD, b"over-long control frame");
                    return false;
                }
            } else {
                // Unknown control frame types MUST be ignored without buffering, however long.
                offset += hdr_len;
                let avail = buf.len() - offset;
                let take = usize::try_from(flen.min(avail as u64)).unwrap_or(avail);
                offset += take;
                if flen > take as u64 {
                    self.skip_ctrl_bytes = flen - take as u64;
                    if fin {
                        self.close_with_error(now, H3_FRAME_ERROR, b"truncated unknown ctrl frame");
                        return false;
                    }
                    break;
                }
                continue;
            }

            let Ok(flen_usize) = usize::try_from(flen) else {
                self.close_with_error(now, H3_EXCESSIVE_LOAD, b"over-long control frame");
                return false;
            };
            if buf.len() - offset < hdr_len + flen_usize {
                if fin {
                    self.close_with_error(now, H3_FRAME_ERROR, b"truncated ctrl frame payload");
                    return false;
                }
                break;
            }
            let payload = &buf[offset + hdr_len..offset + hdr_len + flen_usize];
            offset += hdr_len + flen_usize;

            if !self.client_settings_seen {
                if !self.parse_client_settings(payload, now) {
                    return false;
                }
                self.client_settings_seen = true;
                continue;
            }
            match ftype {
                FRAME_CANCEL_PUSH => {
                    let Some((_push_id, used)) = read_quic_varint(payload) else {
                        self.close_with_error(now, H3_FRAME_ERROR, b"malformed cancel_push");
                        return false;
                    };
                    if used != payload.len() {
                        self.close_with_error(now, H3_FRAME_ERROR, b"trailing cancel_push bytes");
                        return false;
                    }
                    // Server never sends PUSH_PROMISE.
                    self.close_with_error(now, H3_ID_ERROR, b"unpromised cancel_push");
                    return false;
                }
                FRAME_MAX_PUSH_ID => {
                    let Some((pid, used)) = read_quic_varint(payload) else {
                        self.close_with_error(now, H3_FRAME_ERROR, b"malformed max_push_id");
                        return false;
                    };
                    if used != payload.len() {
                        self.close_with_error(now, H3_FRAME_ERROR, b"trailing max_push_id bytes");
                        return false;
                    }
                    if let Some(prev) = self.max_push_id
                        && pid < prev
                    {
                        self.close_with_error(now, H3_ID_ERROR, b"decreasing max_push_id");
                        return false;
                    }
                    self.max_push_id = Some(pid);
                }
                FRAME_GOAWAY => {
                    let Some((id, used)) = read_quic_varint(payload) else {
                        self.close_with_error(now, H3_FRAME_ERROR, b"malformed goaway");
                        return false;
                    };
                    if used != payload.len() {
                        self.close_with_error(now, H3_FRAME_ERROR, b"trailing goaway bytes");
                        return false;
                    }
                    if let Some(prev) = self.client_goaway_id
                        && id > prev
                    {
                        self.close_with_error(now, H3_ID_ERROR, b"increasing goaway id");
                        return false;
                    }
                    self.client_goaway_id = Some(id);
                }
                _ => {}
            }
        }
        if offset > 0 {
            buf.drain(..offset);
        }
        true
    }

    fn parse_client_settings(&mut self, payload: &[u8], now: Instant) -> bool {
        let mut pos = 0usize;
        let mut seen = SmallVec::<[u64; 16]>::new();
        while pos < payload.len() {
            let Some((id, id_len)) = read_quic_varint(&payload[pos..]) else {
                self.close_with_error(now, H3_FRAME_ERROR, b"malformed setting id");
                return false;
            };
            pos += id_len;
            let Some((_val, val_len)) = read_quic_varint(&payload[pos..]) else {
                self.close_with_error(now, H3_FRAME_ERROR, b"malformed setting value");
                return false;
            };
            pos += val_len;
            if matches!(id, 0x00 | 0x02 | 0x03 | 0x04 | 0x05) {
                self.close_with_error(now, H3_SETTINGS_ERROR, b"reserved h2 setting id");
                return false;
            }
            if seen.contains(&id) {
                self.close_with_error(now, H3_SETTINGS_ERROR, b"duplicate setting id");
                return false;
            }
            seen.push(id);
        }
        true
    }

    #[allow(clippy::too_many_lines)]
    fn on_bidi_readable(&mut self, sid: StreamId, now: Instant) {
        if self.close_reason.is_some() {
            return;
        }
        let mut first_chunk: Option<Bytes> = None;
        let mut extra_chunks: SmallVec<[Bytes; 2]> = SmallVec::new();
        let mut fin = false;
        let mut reset = false;
        {
            let mut rs = self.conn.recv_stream(sid);
            let Ok(mut chunks) = rs.read(true) else {
                return;
            };
            loop {
                match chunks.next(usize::MAX) {
                    Ok(Some(chunk)) => {
                        if !chunk.bytes.is_empty() {
                            if first_chunk.is_none() {
                                first_chunk = Some(chunk.bytes);
                            } else {
                                extra_chunks.push(chunk.bytes);
                            }
                        }
                    }
                    Ok(None) => {
                        fin = true;
                        break;
                    }
                    Err(ReadError::Blocked) => break,
                    Err(ReadError::Reset(_)) => {
                        reset = true;
                        break;
                    }
                }
            }
            let _ = chunks.finalize();
        }
        if reset {
            self.bidi_states.remove(&sid);
            self.pending_sends.remove(&sid);
            return;
        }

        // Ultra-fast 1-shot path for GET/HEAD requests arriving completely in a single packet!
        if fin
            && extra_chunks.is_empty()
            && (self.bidi_states.is_empty() || !self.bidi_states.contains_key(&sid))
            && let Some(ref single) = first_chunk
            && let Some((hdr_block, body_slice)) = try_parse_single_h3_request(single.as_ref())
        {
            self.dispatch_complete_request(sid, hdr_block, body_slice, now);
            return;
        }

        let mut st = self.bidi_states.remove(&sid).unwrap_or(BidiStreamState {
            buf: Vec::new(),
            saw_headers: false,
            saw_data: false,
            target: None,
            method: SmallVec::new(),
            path: SmallVec::new(),
            query: SmallVec::new(),
            headers: SmallVec::new(),
            accept_encoding: None,
            range: None,
            expected_cl: None,
            max_body_bytes: DEFAULT_MAX_REQ_BODY_BYTES,
            is_head: false,
            body: Vec::new(),
        });
        if let Some(c) = first_chunk {
            st.buf.extend_from_slice(&c);
        }
        for c in extra_chunks {
            st.buf.extend_from_slice(&c);
        }

        let mut offset = 0usize;
        while offset < st.buf.len() {
            let Some((ftype, t_len)) = read_quic_varint(&st.buf[offset..]) else {
                if fin {
                    self.close_with_error(now, H3_FRAME_ERROR, b"truncated req frame type");
                    return;
                }
                break;
            };
            let Some((flen, l_len)) = read_quic_varint(&st.buf[offset + t_len..]) else {
                if fin {
                    self.close_with_error(now, H3_FRAME_ERROR, b"truncated req frame len");
                    return;
                }
                break;
            };
            let hdr_len = t_len + l_len;
            let Ok(flen_usize) = usize::try_from(flen) else {
                self.close_with_error(now, H3_FRAME_ERROR, b"req frame too large");
                return;
            };
            if st.buf.len() - offset < hdr_len + flen_usize {
                if fin {
                    self.close_with_error(now, H3_FRAME_ERROR, b"truncated req frame payload");
                    return;
                }
                break;
            }
            if matches!(ftype, 0x02 | 0x06 | 0x08 | 0x09) {
                self.close_with_error(now, H3_FRAME_UNEXPECTED, b"reserved h2 frame on req");
                return;
            }
            let payload_start = offset + hdr_len;
            let payload_end = payload_start + flen_usize;
            offset = payload_end;
            match ftype {
                FRAME_HEADERS => {
                    if st.saw_headers {
                        // Trailers
                        let block = &st.buf[payload_start..payload_end];
                        if let Err(err) = decode_qpack_field_section(block, &mut self.decoded, true)
                        {
                            self.handle_header_error(sid, err, now);
                            return;
                        }
                        if !fin {
                            self.reset_stream(sid, H3_MESSAGE_ERROR);
                            return;
                        }
                    } else {
                        st.saw_headers = true;
                        let block = &st.buf[payload_start..payload_end];
                        if let Err(err) =
                            decode_qpack_field_section(block, &mut self.decoded, false)
                        {
                            self.handle_header_error(sid, err, now);
                            return;
                        }
                        if !self.init_stream_from_decoded(sid, &mut st, fin, now) {
                            return;
                        }
                    }
                }
                FRAME_DATA => {
                    if !st.saw_headers {
                        self.close_with_error(now, H3_FRAME_UNEXPECTED, b"data before headers");
                        return;
                    }
                    st.saw_data = true;
                    let data = &st.buf[payload_start..payload_end];
                    if st.max_body_bytes > 0 {
                        if st.body.len().saturating_add(data.len()) > st.max_body_bytes {
                            self.send_simple_text(sid, 413, b"Payload Too Large");
                            return;
                        }
                        st.body.extend_from_slice(data);
                    }
                }
                FRAME_CANCEL_PUSH | FRAME_SETTINGS | FRAME_PUSH_PROMISE | FRAME_GOAWAY
                | FRAME_MAX_PUSH_ID => {
                    self.close_with_error(now, H3_FRAME_UNEXPECTED, b"ctrl frame on req stream");
                    return;
                }
                _ => {}
            }
        }
        if offset > 0 {
            st.buf.drain(..offset);
        }
        if fin {
            if !st.saw_headers {
                self.reset_stream(sid, H3_MESSAGE_ERROR);
                return;
            }
            self.finish_stream_state(sid, st);
        } else {
            self.bidi_states.insert(sid, st);
        }
    }

    fn handle_header_error(&mut self, sid: StreamId, err: H3HeaderError, now: Instant) {
        match err {
            H3HeaderError::Decompression => {
                self.close_with_error(now, QPACK_DECOMPRESSION_FAILED, b"qpack decode failed");
            }
            H3HeaderError::Message | H3HeaderError::ListTooLarge => {
                self.reset_stream(sid, H3_MESSAGE_ERROR);
            }
        }
    }

    fn reset_stream(&mut self, sid: StreamId, code: u32) {
        tracing::debug!(?sid, code, "fast H3 resetting stream");
        let _ = self.conn.recv_stream(sid).stop(VarInt::from_u32(code));
        let _ = self.conn.send_stream(sid).reset(VarInt::from_u32(code));
        self.bidi_states.remove(&sid);
        self.pending_sends.remove(&sid);
    }

    fn try_dispatch_qpack_memo(&mut self, sid: StreamId, hdr_block: &[u8], now: Instant) -> bool {
        let epoch = self.pipeline.router_epoch();
        let base = qpack_memo_set_base(hdr_block);
        let mut wire_hit: Option<Bytes> = None;
        let mut memo_hit: Option<(bool, Option<StaticResponse>)> = None;
        for slot_idx in base..base + QPACK_MEMO_WAYS {
            if let Some(m) = self.qpack_memo[slot_idx].as_mut()
                && usize::from(m.raw_len) == hdr_block.len()
                && m.router_epoch == epoch
                && &m.raw_hdr[..hdr_block.len()] == hdr_block
                && let Some(entry) = self.route_cache[usize::from(m.route_slot)].as_ref()
                && entry.epoch == epoch
            {
                match &entry.target {
                    CachedH3Target::Static(srv) => {
                        let ttl = srv.revalidate_ttl();
                        let cur_ep = srv.fast_epoch();
                        if !ttl.is_zero()
                            && let Some(ref sh) = m.static_hit
                            && sh.epoch() == cur_ep
                            && now.saturating_duration_since(sh.cached_at()) < ttl
                        {
                            match sh {
                                MemoStaticHit::Wire { frame, .. } => {
                                    wire_hit = Some(frame.clone());
                                }
                                MemoStaticHit::Resp { resp, .. } => {
                                    memo_hit = Some((m.is_head, Some(resp.clone())));
                                }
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
                                let hit = MemoStaticHit::from_response(
                                    fresh,
                                    m.is_head,
                                    now,
                                    srv.fast_epoch(),
                                );
                                match &hit {
                                    MemoStaticHit::Wire { frame, .. } => {
                                        wire_hit = Some(frame.clone());
                                    }
                                    MemoStaticHit::Resp { resp, .. } => {
                                        memo_hit = Some((m.is_head, Some(resp.clone())));
                                    }
                                }
                                m.static_hit = Some(hit);
                            } else {
                                m.static_hit = None;
                                memo_hit = Some((m.is_head, Some(fresh)));
                            }
                        }
                    }
                    CachedH3Target::Module { module, caps } => {
                        if !caps.needs_headers {
                            let mreq = ModuleRequest {
                                method: m.method.as_slice(),
                                path: m.path.as_slice(),
                                query: m.query.as_slice(),
                                headers: &[],
                                body: &[],
                                protocol: IngressProtocol::Http3,
                                is_tls: true,
                            };
                            self.mod_resp.clear();
                            module.handle(&mreq, &mut self.mod_resp);
                            memo_hit = Some((m.is_head, None));
                        }
                    }
                }
                break;
            }
        }
        if let Some(wf) = wire_hit {
            self.write_single_chunk_and_finish(sid, wf);
            return true;
        }
        if let Some((is_head, static_opt)) = memo_hit {
            if let Some(sresp) = static_opt {
                self.send_static_response(sid, &sresp);
            } else {
                self.send_module_response(sid, is_head);
            }
            return true;
        }
        false
    }

    #[allow(clippy::too_many_lines)]
    fn dispatch_complete_request(
        &mut self,
        sid: StreamId,
        hdr_block: &[u8],
        body_slice: &[u8],
        now: Instant,
    ) {
        if body_slice.is_empty()
            && hdr_block.len() <= MAX_QPACK_MEMO_HDR_BYTES
            && self.try_dispatch_qpack_memo(sid, hdr_block, now)
        {
            return;
        }

        if let Err(err) = decode_qpack_field_section(hdr_block, &mut self.decoded, false) {
            self.handle_header_error(sid, err, now);
            return;
        }
        if let Some(cl) = self.decoded.content_length
            && cl != body_slice.len() as u64
        {
            self.reset_stream(sid, H3_MESSAGE_ERROR);
            return;
        }
        let (path_span, query_span) = split_path_query_span(&self.decoded);
        let auth_raw = self.decoded.authority();
        let path_raw = &self.decoded.arena[path_span.0..path_span.1];

        let slot = if let Some(hit) = self.probe_route_cache(auth_raw, path_raw) {
            hit
        } else {
            let mut host_stack = [0u8; 128];
            let host_len = auth_raw.len().min(host_stack.len());
            host_stack[..host_len].copy_from_slice(&auth_raw[..host_len]);
            let mut path_stack = [0u8; 256];
            if path_raw.len() > path_stack.len() {
                self.send_simple_text(sid, 404, b"Not Found");
                return;
            }
            let path_len = path_raw.len();
            path_stack[..path_len].copy_from_slice(path_raw);
            let Some(resolved) =
                self.resolve_and_cache(&host_stack[..host_len], &path_stack[..path_len])
            else {
                let status = self.check_misdirected(&host_stack[..host_len]);
                if status == 421 {
                    self.send_simple_text(sid, 421, b"misdirected request");
                } else {
                    self.send_simple_text(sid, 404, b"no matching route");
                }
                return;
            };
            resolved
        };

        let Some(entry) = self.route_cache[slot].as_ref() else {
            self.send_simple_text(sid, 404, b"no matching route");
            return;
        };
        let method = self.decoded.method();
        let is_head = method == b"HEAD";
        let path_cmp = &self.decoded.arena[path_span.0..path_span.1];
        let query_bytes = &self.decoded.arena[query_span.0..query_span.1];
        let memo_ae = self.decoded.accept_encoding();
        let can_memo_base = body_slice.is_empty()
            && hdr_block.len() <= MAX_QPACK_MEMO_HDR_BYTES
            && self.decoded.content_length.is_none_or(|c| c == 0)
            && method.len() <= 8
            && path_cmp.len() <= 48
            && query_bytes.len() <= 32
            && memo_ae.is_none_or(|v| v.len() <= 32);
        let mut store_memo = false;
        let static_resp: Option<StaticResponse> = match &entry.target {
            CachedH3Target::Static(srv) => {
                let Ok(path_str) = std::str::from_utf8(path_cmp) else {
                    self.send_simple_text(sid, 400, b"Bad Request");
                    return;
                };
                let range_opt = self.decoded.range();
                if can_memo_base && range_opt.is_none() {
                    store_memo = true;
                }
                Some(srv.serve_raw(method, path_str, memo_ae, range_opt))
            }
            CachedH3Target::Module { module, caps } => {
                if let Some(cl) = self.decoded.content_length
                    && caps.accepts_body
                    && cl > caps.max_body_bytes as u64
                {
                    self.send_simple_text(sid, 413, b"Payload Too Large");
                    return;
                }
                if caps.accepts_body && body_slice.len() > caps.max_body_bytes {
                    self.send_simple_text(sid, 413, b"Payload Too Large");
                    return;
                }
                let mut hdr_pairs: SmallVec<[(&[u8], &[u8]); 16]> = SmallVec::new();
                if caps.needs_headers {
                    hdr_pairs.reserve(self.decoded.headers.len());
                    for (n, v) in &self.decoded.headers {
                        hdr_pairs
                            .push((n.slice(&self.decoded.arena), v.slice(&self.decoded.arena)));
                    }
                } else if can_memo_base {
                    store_memo = true;
                }
                let req_body = if caps.accepts_body { body_slice } else { &[] };
                let mreq = ModuleRequest {
                    method,
                    path: path_cmp,
                    query: query_bytes,
                    headers: &hdr_pairs,
                    body: req_body,
                    protocol: IngressProtocol::Http3,
                    is_tls: true,
                };
                self.mod_resp.clear();
                module.handle(&mreq, &mut self.mod_resp);
                None
            }
        };
        if store_memo
            && let Ok(raw_len) = u8::try_from(hdr_block.len())
            && let Ok(route_slot) = u8::try_from(slot)
        {
            let static_hit = match (&entry.target, &static_resp) {
                (CachedH3Target::Static(srv), Some(sr))
                    if !srv.revalidate_ttl().is_zero()
                        && sr.status == http::StatusCode::OK
                        && sr.content_range.is_none() =>
                {
                    Some(MemoStaticHit::from_response(
                        sr.clone(),
                        is_head,
                        now,
                        srv.fast_epoch(),
                    ))
                }
                _ => None,
            };
            let mut raw_hdr = [0u8; MAX_QPACK_MEMO_HDR_BYTES];
            raw_hdr[..hdr_block.len()].copy_from_slice(hdr_block);
            let ae_sv = memo_ae.map(|s| SmallVec::from_slice(s.as_bytes()));
            let base = qpack_memo_set_base(hdr_block);
            let set_idx = base / QPACK_MEMO_WAYS;
            let mut idx = base + usize::from(self.qpack_memo_way_cursor[set_idx]);
            let mut found_empty = false;
            for offset in 0..QPACK_MEMO_WAYS {
                if self.qpack_memo[base + offset].is_none() {
                    idx = base + offset;
                    found_empty = true;
                    break;
                }
            }
            if !found_empty {
                self.qpack_memo_way_cursor[set_idx] = (self.qpack_memo_way_cursor[set_idx] + 1) & 3;
            }
            self.qpack_memo[idx] = Some(QpackReqMemo {
                raw_hdr,
                raw_len,
                router_epoch: entry.epoch,
                route_slot,
                is_head,
                method: SmallVec::from_slice(method),
                path: SmallVec::from_slice(path_cmp),
                query: SmallVec::from_slice(query_bytes),
                accept_encoding: ae_sv,
                static_hit,
            });
        }
        if let Some(sresp) = static_resp {
            self.send_static_response(sid, &sresp);
        } else {
            self.send_module_response(sid, is_head);
        }
    }

    fn init_stream_from_decoded(
        &mut self,
        sid: StreamId,
        st: &mut BidiStreamState,
        fin: bool,
        _now: Instant,
    ) -> bool {
        let (path_span, query_span) = split_path_query_span(&self.decoded);
        let auth_raw = self.decoded.authority();
        let path_raw = &self.decoded.arena[path_span.0..path_span.1];
        let mut host_stack = [0u8; 128];
        let host_len = auth_raw.len().min(host_stack.len());
        host_stack[..host_len].copy_from_slice(&auth_raw[..host_len]);
        let mut path_stack = [0u8; 256];
        if path_raw.len() > path_stack.len() {
            self.send_simple_text(sid, 404, b"Not Found");
            return false;
        }
        let path_len = path_raw.len();
        path_stack[..path_len].copy_from_slice(path_raw);
        let slot = if let Some(idx) =
            self.probe_route_cache(&host_stack[..host_len], &path_stack[..path_len])
        {
            idx
        } else if let Some(idx) =
            self.resolve_and_cache(&host_stack[..host_len], &path_stack[..path_len])
        {
            idx
        } else {
            let status = self.check_misdirected(&host_stack[..host_len]);
            if status == 421 {
                self.send_simple_text(sid, 421, b"misdirected request");
            } else {
                self.send_simple_text(sid, 404, b"no matching route");
            }
            return false;
        };
        let Some(entry) = self.route_cache[slot].as_ref() else {
            self.send_simple_text(sid, 404, b"no matching route");
            return false;
        };
        let target = entry.target.clone();
        let method = self.decoded.method();
        let is_head = method == b"HEAD";
        let max_body = match &target {
            CachedH3Target::Static(_) => 0,
            CachedH3Target::Module { caps, .. } => {
                if caps.accepts_body {
                    caps.max_body_bytes
                } else {
                    0
                }
            }
        };
        if let Some(cl) = self.decoded.content_length
            && max_body > 0
            && cl > max_body as u64
        {
            self.send_simple_text(sid, 413, b"Payload Too Large");
            return false;
        }
        if fin && self.decoded.content_length.is_some_and(|cl| cl != 0) && !st.saw_data {
            self.reset_stream(sid, H3_MESSAGE_ERROR);
            return false;
        }
        st.method = SmallVec::from_slice(method);
        st.path = SmallVec::from_slice(&path_stack[..path_len]);
        st.query = SmallVec::from_slice(&self.decoded.arena[query_span.0..query_span.1]);
        st.accept_encoding = self.decoded.accept_encoding().map(str::to_owned);
        st.range = self.decoded.range().map(str::to_owned);
        st.expected_cl = self.decoded.content_length;
        st.max_body_bytes = max_body;
        st.is_head = is_head;
        if let CachedH3Target::Module { caps, .. } = &target
            && caps.needs_headers
        {
            for (n, v) in &self.decoded.headers {
                st.headers.push((
                    n.slice(&self.decoded.arena).to_vec(),
                    v.slice(&self.decoded.arena).to_vec(),
                ));
            }
        }
        st.target = Some(target);
        true
    }

    fn finish_stream_state(&mut self, sid: StreamId, st: BidiStreamState) {
        if let Some(cl) = st.expected_cl
            && st.max_body_bytes > 0
            && st.body.len() as u64 != cl
        {
            self.reset_stream(sid, H3_MESSAGE_ERROR);
            return;
        }
        let Some(target) = st.target else {
            self.reset_stream(sid, H3_MESSAGE_ERROR);
            return;
        };
        match target {
            CachedH3Target::Static(srv) => {
                let Ok(path_str) = std::str::from_utf8(&st.path) else {
                    self.send_simple_text(sid, 400, b"Bad Request");
                    return;
                };
                let sresp = srv.serve_raw(
                    &st.method,
                    path_str,
                    st.accept_encoding.as_deref(),
                    st.range.as_deref(),
                );
                self.send_static_response(sid, &sresp);
            }
            CachedH3Target::Module { module, .. } => {
                let hdr_pairs: SmallVec<[(&[u8], &[u8]); 16]> = st
                    .headers
                    .iter()
                    .map(|(n, v)| (n.as_slice(), v.as_slice()))
                    .collect();
                let mreq = ModuleRequest {
                    method: &st.method,
                    path: &st.path,
                    query: &st.query,
                    headers: &hdr_pairs,
                    body: &st.body,
                    protocol: IngressProtocol::Http3,
                    is_tls: true,
                };
                self.mod_resp.clear();
                module.handle(&mreq, &mut self.mod_resp);
                self.send_module_response(sid, st.is_head);
            }
        }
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

    fn resolve_and_cache(&mut self, raw_host: &[u8], path_bytes: &[u8]) -> Option<usize> {
        let epoch = self.pipeline.router_epoch();
        let path_str = std::str::from_utf8(path_bytes).ok()?;
        let host_str = std::str::from_utf8(raw_host).ok()?;
        let mut norm_buf = [0u8; 256];
        let norm_host = normalize_host_inline(host_str, &mut norm_buf)?;
        let (target, cache_path) = self.pipeline.with_router_snapshot(|router| {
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
                CachedH3Target::Static(srv)
            } else {
                let mod_name = m.route.spec.module.as_ref()?;
                let module = Arc::clone(self.pipeline.modules().get(mod_name)?);
                let caps = module.capabilities();
                CachedH3Target::Module { module, caps }
            };
            let cache_path = if m.is_leaf_prefix {
                let pfx = &path_bytes[..m.matched_prefix_len.min(path_bytes.len())];
                (pfx.len() <= 64).then(|| CachedH3Path::Prefix(SmallVec::from_slice(pfx)))
            } else {
                (path_bytes.len() <= 64)
                    .then(|| CachedH3Path::Exact(SmallVec::from_slice(path_bytes)))
            };
            Some((target, cache_path))
        })?;
        let cp = cache_path?;
        if raw_host.len() > 64 {
            return None;
        }
        let slot = self.cache_cursor;
        self.route_cache[slot] = Some(CachedH3Route {
            epoch,
            host: SmallVec::from_slice(raw_host),
            path: cp,
            target,
        });
        self.cache_cursor = (slot + 1) & 3;
        Some(slot)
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
        let misdir = self.pipeline.with_router_snapshot(|router| {
            router.is_misdirected_https(Some(self.local_port), self.tls_sni.as_deref(), norm_host)
        });
        if misdir { 421 } else { 404 }
    }

    #[inline]
    fn alloc_prefix_bytes(&mut self) -> Bytes {
        let len = self.out_scratch.len();
        if self.prefix_arena.capacity() - self.prefix_arena.len() < len {
            self.prefix_arena.reserve(len.max(16 * 1024));
        }
        self.prefix_arena.extend_from_slice(&self.out_scratch);
        self.prefix_arena.split().freeze()
    }

    fn send_simple_text(&mut self, sid: StreamId, status: u16, body: &[u8]) {
        self.qpack_scratch.clear();
        self.qpack_scratch.push(0x00);
        self.qpack_scratch.push(0x00);
        encode_qpack_status(&mut self.qpack_scratch, status);
        encode_qpack_content_type(&mut self.qpack_scratch, b"text/plain;charset=utf-8");
        encode_qpack_content_length(&mut self.qpack_scratch, body.len() as u64);

        self.out_scratch.clear();
        self.out_scratch.push(0x01); // HEADERS
        write_quic_varint(&mut self.out_scratch, self.qpack_scratch.len() as u64);
        self.out_scratch.extend_from_slice(&self.qpack_scratch);
        if !body.is_empty() {
            self.out_scratch.push(0x00); // DATA
            write_quic_varint(&mut self.out_scratch, body.len() as u64);
            self.out_scratch.extend_from_slice(body);
        }
        self.write_scratch_and_finish(sid);
    }

    fn send_module_response(&mut self, sid: StreamId, is_head: bool) {
        let body_len = self.mod_resp.body_len();
        // Ultra-fast single-buffer path for 200 OK text/plain or application/json without extra headers.
        if !is_head
            && self.mod_resp.status.as_u16() == 200
            && self.mod_resp.headers.is_empty()
            && body_len <= LARGE_BODY_ZERO_COPY_MIN
            && let Some(ref ct) = self.mod_resp.content_type
            && let Some(ct_byte) = match ct.as_bytes() {
                b"text/plain" => Some(0xc0 | 0x35),
                b"application/json" => Some(0xc0 | 0x2e),
                b"text/plain;charset=utf-8" => Some(0xc0 | 0x36),
                _ => None,
            }
        {
            self.out_scratch.clear();
            self.out_scratch
                .extend_from_slice(&[0x01, 0x04, 0x00, 0x00, 0xd9, ct_byte]);
            if body_len > 0 {
                self.out_scratch.push(0x00);
                write_quic_varint(&mut self.out_scratch, body_len as u64);
                self.out_scratch
                    .extend_from_slice(self.mod_resp.body_bytes());
            }
            self.mod_resp.clear_active_body();
            self.write_scratch_and_finish(sid);
            return;
        }

        self.qpack_scratch.clear();
        encode_qpack_prefix(&mut self.qpack_scratch);
        encode_qpack_status(&mut self.qpack_scratch, self.mod_resp.status.as_u16());
        if let Some(ref ct) = self.mod_resp.content_type {
            encode_qpack_content_type(&mut self.qpack_scratch, ct.as_bytes());
        }
        if is_head {
            encode_qpack_content_length(&mut self.qpack_scratch, body_len as u64);
        }
        for (name, val) in &self.mod_resp.headers {
            encode_qpack_literal_header(
                &mut self.qpack_scratch,
                name.as_str().as_bytes(),
                val.as_bytes(),
            );
        }

        self.out_scratch.clear();
        self.out_scratch.push(0x01); // HEADERS
        write_quic_varint(&mut self.out_scratch, self.qpack_scratch.len() as u64);
        self.out_scratch.extend_from_slice(&self.qpack_scratch);

        if is_head || body_len == 0 {
            self.mod_resp.clear_active_body();
            self.write_scratch_and_finish(sid);
            return;
        }
        if body_len <= LARGE_BODY_ZERO_COPY_MIN {
            self.out_scratch.push(0x00); // DATA
            write_quic_varint(&mut self.out_scratch, body_len as u64);
            self.out_scratch
                .extend_from_slice(self.mod_resp.body_bytes());
            self.mod_resp.clear_active_body();
            self.write_scratch_and_finish(sid);
            return;
        }
        self.out_scratch.push(0x00); // DATA
        write_quic_varint(&mut self.out_scratch, body_len as u64);
        let prefix = self.alloc_prefix_bytes();
        let body = if self.mod_resp.vec_body_is_empty() {
            self.mod_resp.body.split().freeze()
        } else {
            let b = Bytes::copy_from_slice(self.mod_resp.body_bytes());
            self.mod_resp.clear_active_body();
            b
        };
        self.write_chunks_and_finish(sid, prefix, body);
    }

    fn send_static_response(&mut self, sid: StreamId, sresp: &StaticResponse) {
        self.qpack_scratch.clear();
        encode_qpack_prefix(&mut self.qpack_scratch);
        encode_qpack_status(&mut self.qpack_scratch, sresp.status.as_u16());
        encode_qpack_content_type(&mut self.qpack_scratch, sresp.content_type.as_bytes());
        if sresp.status.as_u16() != 200 || sresp.body.is_empty() {
            encode_qpack_content_length(&mut self.qpack_scratch, sresp.content_length as u64);
        }
        if matches!(sresp.status.as_u16(), 200 | 206) {
            self.qpack_scratch.push(0xc0 | 32); // accept-ranges: bytes
        }
        if let Some(enc) = sresp.content_encoding {
            match enc {
                "br" => self.qpack_scratch.push(0xc0 | 0x2a),
                "gzip" => self.qpack_scratch.push(0xc0 | 0x2b),
                other => {
                    encode_qpack_static_name_literal(&mut self.qpack_scratch, 42, other.as_bytes());
                }
            }
        }
        if sresp.vary_accept_encoding {
            self.qpack_scratch.push(0xc0 | 0x3b); // vary: accept-encoding
        }
        if let Some(ref cr) = sresp.content_range {
            encode_qpack_literal_header(&mut self.qpack_scratch, b"content-range", cr.as_bytes());
        }
        if let Some(allow) = sresp.allow {
            encode_qpack_literal_header(&mut self.qpack_scratch, b"allow", allow.as_bytes());
        }

        self.out_scratch.clear();
        self.out_scratch.push(0x01); // HEADERS
        write_quic_varint(&mut self.out_scratch, self.qpack_scratch.len() as u64);
        self.out_scratch.extend_from_slice(&self.qpack_scratch);

        if sresp.body.is_empty() {
            self.write_scratch_and_finish(sid);
            return;
        }
        self.out_scratch.push(0x00); // DATA
        write_quic_varint(&mut self.out_scratch, sresp.body.len() as u64);
        if sresp.body.len() <= LARGE_BODY_ZERO_COPY_MIN {
            self.out_scratch.extend_from_slice(&sresp.body);
            self.write_scratch_and_finish(sid);
            return;
        }
        let prefix = self.alloc_prefix_bytes();
        self.write_chunks_and_finish(sid, prefix, sresp.body.clone());
    }

    #[inline]
    fn write_scratch_and_finish(&mut self, sid: StreamId) {
        let total = self.out_scratch.len();
        let written = match self.conn.send_stream(sid).write(&self.out_scratch) {
            Ok(n) => n,
            Err(WriteError::Blocked) => 0,
            Err(WriteError::Stopped(_) | WriteError::ClosedStream) => return,
        };
        if written >= total {
            let _ = self.conn.send_stream(sid).finish();
            return;
        }
        let mut chunks = SmallVec::new();
        chunks.push(Bytes::copy_from_slice(&self.out_scratch[written..]));
        self.pending_sends.insert(
            sid,
            PendingH3Send {
                chunks,
                idx: 0,
                finish_when_done: true,
            },
        );
        // Probe once more so quinn-proto observes `WriteError::Blocked` and registers
        // this stream for `StreamEvent::Writable` wakeups after a partial write.
        self.flush_pending_send(sid);
    }

    #[inline]
    fn write_single_chunk_and_finish(&mut self, sid: StreamId, chunk: Bytes) {
        let mut arr = [chunk];
        match self.conn.send_stream(sid).write_chunks(&mut arr) {
            Ok(written) => {
                if written.chunks >= 1 {
                    let _ = self.conn.send_stream(sid).finish();
                    return;
                }
                let mut chunks = SmallVec::new();
                if !arr[0].is_empty() {
                    chunks.push(arr[0].clone());
                }
                if chunks.is_empty() {
                    let _ = self.conn.send_stream(sid).finish();
                    return;
                }
                self.pending_sends.insert(
                    sid,
                    PendingH3Send {
                        chunks,
                        idx: 0,
                        finish_when_done: true,
                    },
                );
                // Probe once more so quinn-proto registers StreamEvent::Writable on partial write.
                self.flush_pending_send(sid);
            }
            Err(WriteError::Blocked) => {
                let mut chunks = SmallVec::new();
                for c in arr {
                    if !c.is_empty() {
                        chunks.push(c);
                    }
                }
                self.pending_sends.insert(
                    sid,
                    PendingH3Send {
                        chunks,
                        idx: 0,
                        finish_when_done: true,
                    },
                );
            }
            Err(WriteError::Stopped(_) | WriteError::ClosedStream) => {}
        }
    }

    #[inline]
    fn write_chunks_and_finish(&mut self, sid: StreamId, prefix: Bytes, body: Bytes) {
        let mut arr = [prefix, body];
        match self.conn.send_stream(sid).write_chunks(&mut arr) {
            Ok(written) => {
                if written.chunks >= arr.len() {
                    let _ = self.conn.send_stream(sid).finish();
                    return;
                }
                let mut chunks = SmallVec::new();
                for c in &arr[written.chunks..] {
                    if !c.is_empty() {
                        chunks.push(c.clone());
                    }
                }
                if chunks.is_empty() {
                    let _ = self.conn.send_stream(sid).finish();
                    return;
                }
                self.pending_sends.insert(
                    sid,
                    PendingH3Send {
                        chunks,
                        idx: 0,
                        finish_when_done: true,
                    },
                );
                // Probe once more so quinn-proto observes `WriteError::Blocked` and registers
                // this stream for `StreamEvent::Writable` wakeups after a partial write.
                self.flush_pending_send(sid);
            }
            Err(WriteError::Blocked) => {
                let mut chunks = SmallVec::new();
                for c in arr {
                    if !c.is_empty() {
                        chunks.push(c);
                    }
                }
                self.pending_sends.insert(
                    sid,
                    PendingH3Send {
                        chunks,
                        idx: 0,
                        finish_when_done: true,
                    },
                );
            }
            Err(WriteError::Stopped(_) | WriteError::ClosedStream) => {}
        }
    }

    fn flush_pending_send(&mut self, sid: StreamId) {
        let Some(mut ps) = self.pending_sends.remove(&sid) else {
            return;
        };
        while ps.idx < ps.chunks.len() {
            match self
                .conn
                .send_stream(sid)
                .write_chunks(&mut ps.chunks[ps.idx..])
            {
                Ok(written) => {
                    ps.idx += written.chunks;
                    if ps.idx < ps.chunks.len() && ps.chunks[ps.idx].is_empty() {
                        ps.idx += 1;
                    }
                    if written.bytes == 0 && written.chunks == 0 {
                        break;
                    }
                }
                Err(WriteError::Blocked) => break,
                Err(WriteError::Stopped(_) | WriteError::ClosedStream) => return,
            }
        }
        if ps.idx >= ps.chunks.len() {
            if ps.finish_when_done {
                let _ = self.conn.send_stream(sid).finish();
            }
        } else {
            self.pending_sends.insert(sid, ps);
        }
    }
}

#[inline]
fn try_parse_single_h3_request(buf: &[u8]) -> Option<(&[u8], &[u8])> {
    let (ftype, t_len) = read_quic_varint(buf)?;
    if ftype != FRAME_HEADERS {
        return None;
    }
    let (flen, l_len) = read_quic_varint(&buf[t_len..])?;
    let flen = usize::try_from(flen).ok()?;
    let hdr_start = t_len + l_len;
    let hdr_end = hdr_start.checked_add(flen)?;
    if buf.len() == hdr_end {
        return Some((&buf[hdr_start..hdr_end], &[]));
    }
    if buf.len() < hdr_end {
        return None;
    }
    let rest = &buf[hdr_end..];
    let (data_type, data_type_len) = read_quic_varint(rest)?;
    if data_type != FRAME_DATA {
        return None;
    }
    let (dlen, dlen_varint_len) = read_quic_varint(&rest[data_type_len..])?;
    let dlen = usize::try_from(dlen).ok()?;
    let data_start = data_type_len + dlen_varint_len;
    let data_end = data_start.checked_add(dlen)?;
    if rest.len() == data_end {
        return Some((&buf[hdr_start..hdr_end], &rest[data_start..data_end]));
    }
    None
}

#[inline]
fn split_path_query_span(decoded: &DecodedH3Headers) -> ((usize, usize), (usize, usize)) {
    let raw_pq = decoded.path();
    let base = decoded.path.start as usize;
    match raw_pq.iter().position(|&b| b == b'?') {
        Some(i) => ((base, base + i), (base + i + 1, decoded.path.end as usize)),
        None => ((base, decoded.path.end as usize), (0, 0)),
    }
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
fn proto_ecn(ecn: UdpEcn) -> ProtoEcn {
    match ecn {
        UdpEcn::Ect0 => ProtoEcn::Ect0,
        UdpEcn::Ect1 => ProtoEcn::Ect1,
        UdpEcn::Ce => ProtoEcn::Ce,
    }
}

#[inline]
fn udp_ecn(ecn: ProtoEcn) -> UdpEcn {
    match ecn {
        ProtoEcn::Ect0 => UdpEcn::Ect0,
        ProtoEcn::Ect1 => UdpEcn::Ect1,
        ProtoEcn::Ce => UdpEcn::Ce,
    }
}

#[inline]
fn to_udp_transmit<'a>(t: &ProtoTransmit, buf: &'a [u8]) -> UdpTransmit<'a> {
    UdpTransmit {
        destination: t.destination,
        ecn: t.ecn.map(udp_ecn),
        contents: buf,
        segment_size: t.segment_size,
        src_ip: t.src_ip,
    }
}

#[inline]
fn try_send_udp(io: &UdpSocket, udp_state: &UdpSocketState, t: &ProtoTransmit, buf: &[u8]) -> bool {
    match io.try_io(Interest::WRITABLE, || {
        udp_state.try_send(io.into(), &to_udp_transmit(t, buf))
    }) {
        Ok(()) => true,
        Err(ref e) if e.kind() == io::ErrorKind::WouldBlock => false,
        Err(_) => {
            // Never silently drop a multi-segment GSO burst (e.g. Linux EMSGSIZE above 65,507B):
            // split into single datagrams and send via the non-fatal fallback helper.
            if let Some(seg) = t.segment_size
                && seg > 0
                && buf.len() > seg
            {
                for chunk in buf.chunks(seg) {
                    let single = UdpTransmit {
                        destination: t.destination,
                        ecn: t.ecn.map(udp_ecn),
                        contents: chunk,
                        segment_size: None,
                        src_ip: t.src_ip,
                    };
                    let _ = udp_state.send(io.into(), &single);
                }
            }
            true
        }
    }
}

#[allow(clippy::too_many_lines)]
async fn serve_h3_fast_endpoint(
    mut ep: BoundH3FastEndpoint,
    pipeline: Arc<ProxyPipeline>,
    mut shutdown: watch::Receiver<bool>,
    drain: ServerDrainConfig,
    balancer: Option<(
        usize,
        Arc<H3FastShardBalancer>,
        tokio::sync::mpsc::UnboundedReceiver<HandedOffH3Initial>,
    )>,
    max_window_bytes: u64,
) {
    let (bal_info, mut handoff_rx) = match balancer {
        Some((idx, bal, rx)) => (Some((idx, bal)), Some(rx)),
        None => (None, None),
    };
    let max_udp_payload =
        usize::try_from(ep.endpoint.config().get_max_udp_payload_size()).unwrap_or(1472);
    let slot_size = max_udp_payload
        .saturating_mul(ep.gro_segments)
        .clamp(16 * 1024, 64 * 1024);
    let mut recv_buf: Option<Box<[u8]>> = None;
    let mut rx_arena = BytesMut::with_capacity(64 * 1024);
    let mut tx_buf = Vec::with_capacity(MAX_TX_BUF_CAP);
    let mut resp_buf = Vec::with_capacity(2048);
    let mut conns: FxHashMap<ConnectionHandle, FastH3Conn> = FxHashMap::default();
    let mut extra_sockets: FxHashMap<ConnectionHandle, (UdpSocket, UdpSocketState)> =
        FxHashMap::default();
    let mut local_peers: FxHashMap<SocketAddr, u32> = FxHashMap::default();
    let mut forwarded_peers: FxHashMap<SocketAddr, (usize, Instant)> = FxHashMap::default();
    let mut rr_cursor: usize = 0;
    let mut dirty: VecDeque<ConnectionHandle> = VecDeque::new();
    let mut pending_tx: Option<(Option<ConnectionHandle>, ProtoTransmit, Vec<u8>)> = None;
    let mut draining = false;
    let mut drain_deadline: Option<Instant> = None;
    let mut sub_ms_yield_streak: u8 = 0;
    let sleep = tokio::time::sleep(Duration::from_secs(3600));
    tokio::pin!(sleep);

    let mark_dirty =
        |ch: ConnectionHandle, c: &mut FastH3Conn, q: &mut VecDeque<ConnectionHandle>| {
            if !c.dirty {
                c.dirty = true;
                q.push_back(ch);
            }
        };

    loop {
        if !draining && *shutdown.borrow_and_update() {
            draining = true;
            drain_deadline = Some(Instant::now() + drain.drain_timeout);
            ep.endpoint.set_server_config(None);
            let now = Instant::now();
            for (&ch, c) in &mut conns {
                c.send_goaway(now);
                mark_dirty(ch, c, &mut dirty);
            }
        }

        // Flush any previously WouldBlock-deferred UDP transmit first.
        if let Some((owner, t, buf)) = pending_tx.take() {
            let (tx_io, tx_state) = owner
                .and_then(|ch| extra_sockets.get(&ch))
                .map_or((&ep.io, &ep.udp_state), |(s, st)| (s, st));
            if !try_send_udp(tx_io, tx_state, &t, &buf[..t.size]) {
                pending_tx = Some((owner, t, buf));
            }
        }

        // 0. Process any handed-off Initial or racing follow-up datagrams from busier shards.
        if let Some(ref mut rx) = handoff_rx {
            let hnow = Instant::now();
            while let Ok(item) = rx.try_recv() {
                sub_ms_yield_streak = 0;
                let has_guard = item.load_guard.is_some();
                let conn_sock = if has_guard
                    && !draining
                    && extra_sockets.len() < MAX_CONNECTED_H3_SOCKETS_PER_SHARD
                {
                    bind_connected_h3_udp(
                        ep.local_addr,
                        item.peer_addr,
                        item.dst_ip,
                        max_window_bytes,
                    )
                    .ok()
                } else {
                    None
                };
                resp_buf.clear();
                match ep.endpoint.handle(
                    hnow,
                    item.peer_addr,
                    item.dst_ip,
                    item.ecn,
                    item.data,
                    &mut resp_buf,
                ) {
                    Some(DatagramEvent::NewConnection(incoming)) => {
                        if draining {
                            let tr = ep.endpoint.refuse(incoming, &mut resp_buf);
                            let _ = try_send_udp(&ep.io, &ep.udp_state, &tr, &resp_buf[..tr.size]);
                        } else {
                            let canon = incoming.remote_address().ip().to_canonical();
                            let override_cfg = if canon.is_loopback() {
                                Some(Arc::clone(if canon.is_ipv4() {
                                    &ep.loopback_v4_server_config
                                } else {
                                    &ep.loopback_v6_server_config
                                }))
                            } else {
                                None
                            };
                            match ep
                                .endpoint
                                .accept(incoming, hnow, &mut resp_buf, override_cfg)
                            {
                                Ok((ch, conn)) => {
                                    let mut state = FastH3Conn::new(
                                        conn,
                                        item.peer_addr,
                                        ep.local_addr.port(),
                                        Arc::clone(&pipeline),
                                        item.load_guard,
                                    );
                                    state.dirty = true;
                                    dirty.push_back(ch);
                                    *local_peers.entry(item.peer_addr).or_insert(0) += 1;
                                    if let Some(cs) = conn_sock {
                                        extra_sockets.insert(ch, cs);
                                    }
                                    conns.insert(ch, state);
                                }
                                Err(err) => {
                                    if let Some(tr) = err.response {
                                        let _ = try_send_udp(
                                            &ep.io,
                                            &ep.udp_state,
                                            &tr,
                                            &resp_buf[..tr.size],
                                        );
                                    }
                                }
                            }
                        }
                    }
                    Some(DatagramEvent::ConnectionEvent(ch, ev)) => {
                        if let Some(c) = conns.get_mut(&ch) {
                            c.conn.handle_event(ev);
                            mark_dirty(ch, c, &mut dirty);
                        }
                    }
                    Some(DatagramEvent::Response(tr)) => {
                        let _ = try_send_udp(&ep.io, &ep.udp_state, &tr, &resp_buf[..tr.size]);
                    }
                    None => {}
                }
            }
        }

        // 1. Drain incoming UDP batches (`recvmmsg` + GRO stride splitting) on wildcard + connected sockets.
        let now = Instant::now();
        let mut metas = [RecvMeta::default(); RECV_BATCH_SLOTS];
        let mut recv_err: Option<io::Error> = None;
        let rb = recv_buf
            .get_or_insert_with(|| vec![0u8; slot_size * RECV_BATCH_SLOTS].into_boxed_slice());
        for _ in 0..MAX_RECV_BATCHES_PER_TURN {
            let mut bufs = rb.chunks_mut(slot_size).map(IoSliceMut::new);
            let mut iovs: [IoSliceMut<'_>; RECV_BATCH_SLOTS] =
                std::array::from_fn(|_| bufs.next().unwrap_or_else(|| IoSliceMut::new(&mut [])));
            match ep.io.try_io(Interest::READABLE, || {
                ep.udp_state.recv((&ep.io).into(), &mut iovs, &mut metas)
            }) {
                Ok(msgs) => {
                    if msgs == 0 {
                        break;
                    }
                    sub_ms_yield_streak = 0;
                    for (meta, buf) in metas.iter().zip(iovs.iter()).take(msgs) {
                        if meta.len == 0 {
                            continue;
                        }
                        let stride = meta.stride.max(1);
                        if rx_arena.capacity() - rx_arena.len() < meta.len {
                            rx_arena.reserve((meta.len * 2).max(64 * 1024));
                        }
                        rx_arena.extend_from_slice(&buf[..meta.len]);
                        let mut data = rx_arena.split();
                        while !data.is_empty() {
                            let piece = data.split_to(stride.min(data.len()));
                            if !draining
                                && (piece[0] & 0x80) != 0
                                && let Some((my_idx, ref bal)) = bal_info
                                && bal.loads.len() > 1
                                && !local_peers.contains_key(&meta.addr)
                            {
                                if let Some(&(target_idx, ts)) = forwarded_peers.get(&meta.addr) {
                                    if now.saturating_duration_since(ts) < Duration::from_secs(2) {
                                        if bal.handoff_txs[target_idx]
                                            .send(HandedOffH3Initial {
                                                peer_addr: meta.addr,
                                                dst_ip: meta.dst_ip,
                                                ecn: meta.ecn.map(proto_ecn),
                                                data: piece,
                                                load_guard: None,
                                            })
                                            .is_ok()
                                        {
                                            continue;
                                        }
                                        // Target dropped; fall through to local handle.
                                        break;
                                    }
                                    forwarded_peers.remove(&meta.addr);
                                } else if piece.len() >= 1200 && (piece[0] & 0xf0) == 0xc0 {
                                    let shards = bal.loads.len();
                                    let my_load = bal.loads[my_idx]
                                        .0
                                        .load(std::sync::atomic::Ordering::Relaxed);
                                    let mut best_idx = my_idx;
                                    let mut best_load = my_load;
                                    for offset in 0..shards {
                                        let cand = (my_idx + rr_cursor + offset) % shards;
                                        let cand_load = bal.loads[cand]
                                            .0
                                            .load(std::sync::atomic::Ordering::Relaxed);
                                        if cand_load < best_load {
                                            best_load = cand_load;
                                            best_idx = cand;
                                        }
                                    }
                                    rr_cursor = rr_cursor.wrapping_add(1);
                                    if best_idx != my_idx && my_load > best_load {
                                        if forwarded_peers.len() >= 4096 {
                                            forwarded_peers.clear();
                                        }
                                        forwarded_peers.insert(meta.addr, (best_idx, now));
                                        let guard = bal.acquire_on(best_idx);
                                        if bal.handoff_txs[best_idx]
                                            .send(HandedOffH3Initial {
                                                peer_addr: meta.addr,
                                                dst_ip: meta.dst_ip,
                                                ecn: meta.ecn.map(proto_ecn),
                                                data: piece,
                                                load_guard: Some(guard),
                                            })
                                            .is_ok()
                                        {
                                            continue;
                                        }
                                        break;
                                    }
                                }
                            }
                            resp_buf.clear();
                            match ep.endpoint.handle(
                                now,
                                meta.addr,
                                meta.dst_ip,
                                meta.ecn.map(proto_ecn),
                                piece,
                                &mut resp_buf,
                            ) {
                                Some(DatagramEvent::NewConnection(incoming)) => {
                                    if draining {
                                        let tr = ep.endpoint.refuse(incoming, &mut resp_buf);
                                        let _ = try_send_udp(
                                            &ep.io,
                                            &ep.udp_state,
                                            &tr,
                                            &resp_buf[..tr.size],
                                        );
                                    } else {
                                        let canon = incoming.remote_address().ip().to_canonical();
                                        let override_cfg = if canon.is_loopback() {
                                            Some(Arc::clone(if canon.is_ipv4() {
                                                &ep.loopback_v4_server_config
                                            } else {
                                                &ep.loopback_v6_server_config
                                            }))
                                        } else {
                                            None
                                        };
                                        match ep.endpoint.accept(
                                            incoming,
                                            now,
                                            &mut resp_buf,
                                            override_cfg,
                                        ) {
                                            Ok((ch, conn)) => {
                                                let load_guard = bal_info
                                                    .as_ref()
                                                    .map(|(my_idx, bal)| bal.acquire_on(*my_idx));
                                                let mut state = FastH3Conn::new(
                                                    conn,
                                                    meta.addr,
                                                    ep.local_addr.port(),
                                                    Arc::clone(&pipeline),
                                                    load_guard,
                                                );
                                                state.dirty = true;
                                                dirty.push_back(ch);
                                                *local_peers.entry(meta.addr).or_insert(0) += 1;
                                                conns.insert(ch, state);
                                            }
                                            Err(err) => {
                                                if let Some(tr) = err.response {
                                                    let _ = try_send_udp(
                                                        &ep.io,
                                                        &ep.udp_state,
                                                        &tr,
                                                        &resp_buf[..tr.size],
                                                    );
                                                }
                                            }
                                        }
                                    }
                                }
                                Some(DatagramEvent::ConnectionEvent(ch, ev)) => {
                                    if let Some(c) = conns.get_mut(&ch) {
                                        c.conn.handle_event(ev);
                                        mark_dirty(ch, c, &mut dirty);
                                    }
                                }
                                Some(DatagramEvent::Response(tr)) => {
                                    let _ = try_send_udp(
                                        &ep.io,
                                        &ep.udp_state,
                                        &tr,
                                        &resp_buf[..tr.size],
                                    );
                                }
                                None => {}
                            }
                        }
                    }
                }
                Err(ref e) if e.kind() == io::ErrorKind::WouldBlock => break,
                Err(ref e) if e.kind() == io::ErrorKind::ConnectionReset => {}
                Err(e) => {
                    recv_err = Some(e);
                    break;
                }
            }
        }
        if !extra_sockets.is_empty() {
            let extra_keys: SmallVec<[ConnectionHandle; 16]> =
                extra_sockets.keys().copied().collect();
            for ch in extra_keys {
                let Some((s_io, s_state)) = extra_sockets.get(&ch) else {
                    continue;
                };
                for _ in 0..MAX_RECV_BATCHES_PER_TURN {
                    let mut bufs = rb.chunks_mut(slot_size).map(IoSliceMut::new);
                    let mut iovs: [IoSliceMut<'_>; RECV_BATCH_SLOTS] = std::array::from_fn(|_| {
                        bufs.next().unwrap_or_else(|| IoSliceMut::new(&mut []))
                    });
                    match s_io.try_io(Interest::READABLE, || {
                        s_state.recv(s_io.into(), &mut iovs, &mut metas)
                    }) {
                        Ok(msgs) => {
                            if msgs == 0 {
                                break;
                            }
                            sub_ms_yield_streak = 0;
                            for (meta, buf) in metas.iter().zip(iovs.iter()).take(msgs) {
                                if meta.len == 0 {
                                    continue;
                                }
                                let stride = meta.stride.max(1);
                                if rx_arena.capacity() - rx_arena.len() < meta.len {
                                    rx_arena.reserve((meta.len * 4).max(256 * 1024));
                                }
                                rx_arena.extend_from_slice(&buf[..meta.len]);
                                let mut data = rx_arena.split();
                                while !data.is_empty() {
                                    let piece = data.split_to(stride.min(data.len()));
                                    resp_buf.clear();
                                    match ep.endpoint.handle(
                                        now,
                                        meta.addr,
                                        meta.dst_ip,
                                        meta.ecn.map(proto_ecn),
                                        piece,
                                        &mut resp_buf,
                                    ) {
                                        Some(DatagramEvent::ConnectionEvent(tch, ev)) => {
                                            if let Some(c) = conns.get_mut(&tch) {
                                                c.conn.handle_event(ev);
                                                mark_dirty(tch, c, &mut dirty);
                                            }
                                        }
                                        Some(DatagramEvent::Response(tr)) => {
                                            let _ = try_send_udp(
                                                s_io,
                                                s_state,
                                                &tr,
                                                &resp_buf[..tr.size],
                                            );
                                        }
                                        _ => {}
                                    }
                                }
                            }
                        }
                        Err(ref e) if e.kind() == io::ErrorKind::WouldBlock => break,
                        Err(ref e) if e.kind() == io::ErrorKind::ConnectionReset => {}
                        Err(_) => break,
                    }
                }
            }
        }
        if let Some(err) = recv_err {
            tracing::warn!(error = %err, "fast H3 UDP receive error");
        }

        // 2. Drive dirty connections (application events, endpoint events, full-GSO transmits).
        let mut to_remove = SmallVec::<[ConnectionHandle; 8]>::new();
        let mut requeue = SmallVec::<[ConnectionHandle; 8]>::new();
        let max_gso = ep.max_gso_segments;
        let drive_now = if dirty.is_empty() {
            now
        } else {
            Instant::now()
        };
        while let Some(ch) = dirty.pop_front() {
            let Some(c) = conns.get_mut(&ch) else {
                continue;
            };
            c.dirty = false;
            if c.conn.poll_timeout().is_some_and(|t| t <= drive_now) {
                c.conn.handle_timeout(drive_now);
            }
            c.process_events(drive_now);
            while let Some(ep_ev) = c.conn.poll_endpoint_events() {
                if ep_ev.is_drained() {
                    c.drained = true;
                }
                if let Some(ce) = ep.endpoint.handle_event(ch, ep_ev) {
                    c.conn.handle_event(ce);
                }
            }
            if c.drained {
                to_remove.push(ch);
                continue;
            }
            if pending_tx.is_none() {
                let (tx_owner, tx_io, tx_state) = extra_sockets
                    .get(&ch)
                    .map_or((None, &ep.io, &ep.udp_state), |(s, st)| (Some(ch), s, st));
                let conn_mtu = usize::from(c.conn.current_mtu().max(1200));
                let conn_max_gso = if conn_mtu > 4096 {
                    1
                } else {
                    max_gso.min(MAX_SAFE_GSO_PAYLOAD_BYTES / conn_mtu).max(1)
                };
                let mut hit_cap = false;
                for i in 0..MAX_GSO_TRANSMITS_PER_CONN {
                    tx_buf.clear();
                    let Some(tr) = c.conn.poll_transmit(drive_now, conn_max_gso, &mut tx_buf)
                    else {
                        break;
                    };
                    if !try_send_udp(tx_io, tx_state, &tr, &tx_buf[..tr.size]) {
                        let deferred =
                            std::mem::replace(&mut tx_buf, Vec::with_capacity(MAX_TX_BUF_CAP));
                        pending_tx = Some((tx_owner, tr, deferred));
                        hit_cap = true;
                        break;
                    }
                    if i + 1 == MAX_GSO_TRANSMITS_PER_CONN {
                        hit_cap = true;
                    }
                }
                if hit_cap {
                    requeue.push(ch);
                }
            } else {
                requeue.push(ch);
            }
        }
        for ch in to_remove {
            if let Some(removed) = conns.remove(&ch)
                && let Some(cnt) = local_peers.get_mut(&removed.peer_addr)
            {
                if *cnt <= 1 {
                    local_peers.remove(&removed.peer_addr);
                } else {
                    *cnt -= 1;
                }
            }
            extra_sockets.remove(&ch);
        }
        for ch in requeue {
            if let Some(c) = conns.get_mut(&ch) {
                mark_dirty(ch, c, &mut dirty);
            }
        }

        // 3. Check graceful drain completion.
        if draining {
            let active_reqs: usize = conns.values().map(FastH3Conn::active_requests).sum();
            let timed_out = drain_deadline.is_some_and(|dl| Instant::now() >= dl);
            if conns.is_empty() && pending_tx.is_none() {
                break;
            }
            if (active_reqs == 0 || timed_out) && !conns.is_empty() {
                let close_now = Instant::now();
                for (&ch, c) in &mut conns {
                    c.close_with_error(close_now, H3_NO_ERROR, b"graceful shutdown");
                    tx_buf.clear();
                    if let Some(tr) = c.conn.poll_transmit(close_now, 1, &mut tx_buf) {
                        let (tx_io, tx_state) = extra_sockets
                            .get(&ch)
                            .map_or((&ep.io, &ep.udp_state), |(s, st)| (s, st));
                        let _ = try_send_udp(tx_io, tx_state, &tr, &tx_buf[..tr.size]);
                    }
                    mark_dirty(ch, c, &mut dirty);
                }
                if timed_out || active_reqs == 0 {
                    break;
                }
            }
        }

        // 4. Fire any already-expired QUIC timers immediately (preventing `biased;` readable
        //    selection from starving `Timer::Pacing` / `Timer::LossDetection` under load) and
        //    compute the earliest future timeout.
        let check_now = Instant::now();
        let mut earliest: Option<Instant> = None;
        for (&ch, c) in &mut conns {
            if let Some(t) = c.conn.poll_timeout() {
                if t <= check_now {
                    c.conn.handle_timeout(check_now);
                    mark_dirty(ch, c, &mut dirty);
                } else {
                    earliest = Some(match earliest {
                        Some(cur) => cur.min(t),
                        None => t,
                    });
                }
            }
        }
        if !dirty.is_empty() && pending_tx.is_none() {
            tokio::task::yield_now().await;
            continue;
        }
        if pending_tx.is_none()
            && sub_ms_yield_streak < 8
            && earliest.is_some_and(|t| t <= check_now + Duration::from_micros(250))
        {
            sub_ms_yield_streak = sub_ms_yield_streak.saturating_add(1);
            tokio::task::yield_now().await;
            continue;
        }
        sub_ms_yield_streak = 0;
        if draining && let Some(dl) = drain_deadline {
            earliest = Some(match earliest {
                Some(cur) => cur.min(dl),
                None => dl,
            });
        }
        if let Some(t) = earliest {
            sleep.as_mut().reset(tokio::time::Instant::from_std(t));
        } else {
            sleep
                .as_mut()
                .reset(tokio::time::Instant::now() + Duration::from_secs(3600));
        }

        let need_write = pending_tx.is_some();
        let pending_write_owner = pending_tx.as_ref().and_then(|(o, _, _)| *o);
        let mut deferred_handoff: Option<HandedOffH3Initial> = None;
        let mut fatal_io_err = false;
        let mut triggered_drain = false;
        let mut timer_fired = false;
        tokio::select! {
            biased;
            res = std::future::poll_fn(|cx| {
                if let std::task::Poll::Ready(r) = ep.io.poll_recv_ready(cx) {
                    return std::task::Poll::Ready(r);
                }
                for (s, _) in extra_sockets.values() {
                    if let std::task::Poll::Ready(r) = s.poll_recv_ready(cx) {
                        return std::task::Poll::Ready(r);
                    }
                }
                std::task::Poll::Pending
            }), if !need_write => {
                if res.is_err() {
                    fatal_io_err = true;
                }
            }
            res = std::future::poll_fn(|cx| {
                let target = pending_write_owner
                    .and_then(|ch| extra_sockets.get(&ch))
                    .map_or(&ep.io, |(s, _)| s);
                target.poll_send_ready(cx)
            }), if need_write => {
                if res.is_err() {
                    fatal_io_err = true;
                }
            }
            msg = async {
                match handoff_rx.as_mut() {
                    Some(rx) => rx.recv().await,
                    None => std::future::pending().await,
                }
            }, if handoff_rx.is_some() => {
                if let Some(m) = msg {
                    deferred_handoff = Some(m);
                } else {
                    handoff_rx = None;
                }
            }
            () = &mut sleep => {
                timer_fired = true;
            }
            changed = shutdown.changed(), if !draining => {
                if changed.is_err() || *shutdown.borrow_and_update() {
                    triggered_drain = true;
                }
            }
        }
        if fatal_io_err {
            break;
        }
        if let Some(item) = deferred_handoff {
            let hnow = Instant::now();
            sub_ms_yield_streak = 0;
            let has_guard = item.load_guard.is_some();
            let conn_sock = if has_guard
                && !draining
                && extra_sockets.len() < MAX_CONNECTED_H3_SOCKETS_PER_SHARD
            {
                bind_connected_h3_udp(ep.local_addr, item.peer_addr, item.dst_ip, max_window_bytes)
                    .ok()
            } else {
                None
            };
            resp_buf.clear();
            match ep.endpoint.handle(
                hnow,
                item.peer_addr,
                item.dst_ip,
                item.ecn,
                item.data,
                &mut resp_buf,
            ) {
                Some(DatagramEvent::NewConnection(incoming)) => {
                    if draining {
                        let tr = ep.endpoint.refuse(incoming, &mut resp_buf);
                        let _ = try_send_udp(&ep.io, &ep.udp_state, &tr, &resp_buf[..tr.size]);
                    } else {
                        let canon = incoming.remote_address().ip().to_canonical();
                        let override_cfg = if canon.is_loopback() {
                            Some(Arc::clone(if canon.is_ipv4() {
                                &ep.loopback_v4_server_config
                            } else {
                                &ep.loopback_v6_server_config
                            }))
                        } else {
                            None
                        };
                        match ep
                            .endpoint
                            .accept(incoming, hnow, &mut resp_buf, override_cfg)
                        {
                            Ok((ch, conn)) => {
                                let mut state = FastH3Conn::new(
                                    conn,
                                    item.peer_addr,
                                    ep.local_addr.port(),
                                    Arc::clone(&pipeline),
                                    item.load_guard,
                                );
                                state.dirty = true;
                                dirty.push_back(ch);
                                *local_peers.entry(item.peer_addr).or_insert(0) += 1;
                                if let Some(cs) = conn_sock {
                                    extra_sockets.insert(ch, cs);
                                }
                                conns.insert(ch, state);
                            }
                            Err(err) => {
                                if let Some(tr) = err.response {
                                    let _ = try_send_udp(
                                        &ep.io,
                                        &ep.udp_state,
                                        &tr,
                                        &resp_buf[..tr.size],
                                    );
                                }
                            }
                        }
                    }
                }
                Some(DatagramEvent::ConnectionEvent(ch, ev)) => {
                    if let Some(c) = conns.get_mut(&ch) {
                        c.conn.handle_event(ev);
                        mark_dirty(ch, c, &mut dirty);
                    }
                }
                Some(DatagramEvent::Response(tr)) => {
                    let _ = try_send_udp(&ep.io, &ep.udp_state, &tr, &resp_buf[..tr.size]);
                }
                None => {}
            }
        }
        if timer_fired {
            let tnow = Instant::now();
            for (&ch, c) in &mut conns {
                if c.conn.poll_timeout().is_some_and(|t| t <= tnow) {
                    c.conn.handle_timeout(tnow);
                    mark_dirty(ch, c, &mut dirty);
                }
            }
        }
        if triggered_drain {
            draining = true;
            drain_deadline = Some(Instant::now() + drain.drain_timeout);
            ep.endpoint.set_server_config(None);
            let snow = Instant::now();
            for (&ch, c) in &mut conns {
                c.send_goaway(snow);
                mark_dirty(ch, c, &mut dirty);
            }
        }
    }
    tracing::info!(
        local_addr = %ep.local_addr,
        max_gso_segments = ep.max_gso_segments,
        gro_segments = ep.gro_segments,
        "fast H3 endpoint stopped"
    );
}

/// Validates QPACK encoder stream bytes when `SETTINGS_QPACK_MAX_TABLE_CAPACITY = 0`.
/// Returns `Ok(consumed)` keeping incomplete trailing instructions buffered (so stream FIN inside
/// an instruction triggers `H3_CLOSED_CRITICAL_STREAM`), or `Err(())` for any non-zero capacity
/// or dynamic-table mutation (`QPACK_ENCODER_STREAM_ERROR`).
fn consume_qpack_encoder_stream_zero_cap(buf: &[u8]) -> Result<usize, ()> {
    let mut pos = 0usize;
    while pos < buf.len() {
        let start = pos;
        let b = buf[pos];
        if b & 0xe0 == 0x20 {
            // Set Dynamic Table Capacity (001xxxxx, 5-bit prefix integer).
            let mut val = u64::from(b & 0x1f);
            pos += 1;
            if val == 0x1f {
                let mut shift = 0u32;
                let mut complete = false;
                while pos < buf.len() {
                    let cont = buf[pos];
                    pos += 1;
                    if shift >= 63 {
                        return Err(());
                    }
                    let add = u64::from(cont & 0x7f).checked_shl(shift).ok_or(())?;
                    val = val.checked_add(add).ok_or(())?;
                    if val > 0 {
                        return Err(());
                    }
                    if cont & 0x80 == 0 {
                        complete = true;
                        break;
                    }
                    shift += 7;
                }
                if !complete {
                    return Ok(start);
                }
            }
            if val > 0 {
                return Err(());
            }
        } else {
            // Insert With Name Reference (1Txxxxxx), Insert With Literal Name (01Hxxxxx),
            // or Duplicate (000xxxxx) all require a non-zero dynamic table. If the leading
            // prefix integer is cut off at stream end, wait for completion/FIN first.
            let prefix_mask = if b & 0x80 != 0 { 0x3f } else { 0x1f };
            if b & prefix_mask == prefix_mask {
                let mut i = pos + 1;
                let mut complete = false;
                while i < buf.len() {
                    let cont = buf[i];
                    i += 1;
                    if cont & 0x80 == 0 {
                        complete = true;
                        break;
                    }
                }
                if !complete {
                    return Ok(start);
                }
            }
            return Err(());
        }
    }
    Ok(pos)
}

#[cfg(test)]
mod tests {
    use super::consume_qpack_encoder_stream_zero_cap;

    #[test]
    fn qpack_encoder_zero_cap_handles_truncated_and_excessive_capacity() {
        // Incomplete SetDynamicTableCapacity (h3spec QPACK 4.2) waits for more bytes / FIN.
        assert_eq!(consume_qpack_encoder_stream_zero_cap(b"\x3f"), Ok(0));
        // Capacity 0 is valid and consumed.
        assert_eq!(consume_qpack_encoder_stream_zero_cap(b"\x20"), Ok(1));
        assert_eq!(consume_qpack_encoder_stream_zero_cap(b"\x20\x3f"), Ok(1));
        // h3spec largeTableCapacity (10_000_000_000) fails immediately.
        assert_eq!(
            consume_qpack_encoder_stream_zero_cap(b"\x3f\xe1\xc7\xaf\xa0\x25"),
            Err(())
        );
        // Any non-zero capacity or insert instruction fails immediately.
        assert_eq!(consume_qpack_encoder_stream_zero_cap(b"\x21"), Err(()));
        assert_eq!(consume_qpack_encoder_stream_zero_cap(b"\x3f\x00"), Err(()));
        assert_eq!(consume_qpack_encoder_stream_zero_cap(b"\x80"), Err(()));
    }
}
