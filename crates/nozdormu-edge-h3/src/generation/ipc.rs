//! Cross-process Unix-datagram H3 CID router (`Front`) and abstract-socket `quinn::Endpoint`
//! adapter (`Worker`) supporting `>= 4` shards without `unsafe`.

use std::collections::HashMap;
use std::future::Future;
use std::io::{self, IoSliceMut};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll, ready};
use std::time::Instant;

use nozdormu_edge_proxy::{ProxyPipeline, ServerDrainConfig};
use parking_lot::Mutex;
use quinn::udp::{RecvMeta, Transmit};
use quinn::{AsyncUdpSocket, Endpoint, EndpointConfig, ServerConfig, UdpPoller};
use rustls::crypto::aws_lc_rs;
use tokio::io::ReadBuf;
use tokio::net::{UdpSocket, UnixDatagram};
use tokio::sync::watch;

use super::{INITIAL_LEASE, ISSUED, Issuer, NONCE, ORIGINAL, RouteKey, drain_worker};
use crate::server::serve_with_outcome;

const IPC_HEADER_LEN: usize = 21;
const IPC_MAX_PACKET: usize = 1500;
const IPC_BUF_LEN: usize = IPC_HEADER_LEN + IPC_MAX_PACKET + 1;
const IPC_MAGIC: [u8; 2] = *b"NZ";

fn encode_ipc_packet(peer: SocketAddr, packet: &[u8]) -> io::Result<Vec<u8>> {
    if packet.is_empty() || packet.len() > IPC_MAX_PACKET {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "QUIC packet exceeds IPC frame limit",
        ));
    }
    let mut out = Vec::with_capacity(IPC_HEADER_LEN + packet.len());
    out.extend_from_slice(&IPC_MAGIC);
    match peer.ip() {
        IpAddr::V4(v4) => {
            out.push(4);
            out.extend_from_slice(&v4.octets());
            out.extend_from_slice(&[0u8; 12]);
        }
        IpAddr::V6(v6) => {
            out.push(6);
            out.extend_from_slice(&v6.octets());
        }
    }
    out.extend_from_slice(&peer.port().to_be_bytes());
    out.extend_from_slice(packet);
    Ok(out)
}

fn decode_ipc_packet(frame: &[u8]) -> io::Result<(SocketAddr, &[u8])> {
    if frame.len() <= IPC_HEADER_LEN || frame.len() >= IPC_BUF_LEN || frame[0..2] != IPC_MAGIC {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "invalid H3 IPC datagram frame",
        ));
    }
    let ip = match frame[2] {
        4 => {
            let octets: [u8; 4] = frame[3..7]
                .try_into()
                .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "bad ipv4"))?;
            IpAddr::V4(Ipv4Addr::from(octets))
        }
        6 => {
            let octets: [u8; 16] = frame[3..19]
                .try_into()
                .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "bad ipv6"))?;
            IpAddr::V6(Ipv6Addr::from(octets))
        }
        _ => {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "invalid IP family tag in H3 IPC frame",
            ));
        }
    };
    let port = u16::from_be_bytes([frame[19], frame[20]]);
    Ok((SocketAddr::new(ip, port), &frame[IPC_HEADER_LEN..]))
}

/// Generates a fresh 32-byte cryptographic seed for a shard's QUIC CID `RouteKey`.
///
/// # Errors
///
/// Returns an I/O error if CSPRNG generation fails.
pub fn generate_route_seed() -> io::Result<[u8; 32]> {
    let mut seed = [0u8; 32];
    aws_lc_rs::default_provider()
        .secure_random
        .fill(&mut seed)
        .map_err(|_| io::Error::other("route randomness unavailable"))?;
    Ok(seed)
}

struct IpcWorkerTarget {
    incarnation: u64,
    key: RouteKey,
    sock_path: PathBuf,
    ready: bool,
    draining: bool,
}

struct IpcInitialPin {
    incarnation: u64,
    source: quinn::ConnectionId,
    expires: Instant,
}

#[derive(Default)]
struct IpcRoutes {
    workers: Vec<IpcWorkerTarget>,
    accepting: Option<u64>,
    initials: HashMap<quinn::ConnectionId, IpcInitialPin>,
}

impl IpcRoutes {
    fn select(&mut self, packet: &[u8], now: Instant) -> Option<(u64, PathBuf)> {
        let first = *packet.first()?;
        let inc = if first & 0x80 == 0 {
            self.match_issued(packet.get(1..=ISSUED)?)?
        } else {
            if packet.get(1..5)? != 1_u32.to_be_bytes() {
                return None;
            }
            let len = usize::from(*packet.get(5)?);
            let dst = packet.get(6..6 + len)?;
            match len {
                ISSUED => self.match_issued(dst)?,
                ORIGINAL if first & 0x70 == 0x40 && packet.len() >= 1200 => {
                    let tail = packet.get(6 + len..)?;
                    let n = usize::from(*tail.first()?);
                    if n > 20 || *tail.get(1 + n)? != 0 {
                        return None;
                    }
                    let src = quinn::ConnectionId::new(tail.get(1..=n)?);
                    let cid = quinn::ConnectionId::new(dst);
                    if let Some(pin) = self.initials.get(&cid) {
                        if pin.source == src && now < pin.expires {
                            pin.incarnation
                        } else {
                            return None;
                        }
                    } else {
                        let target = self.accepting?;
                        if self.initials.len() >= 4096 {
                            self.initials.retain(|_, v| v.expires > now);
                        }
                        self.initials.insert(
                            cid,
                            IpcInitialPin {
                                incarnation: target,
                                source: src,
                                expires: now + INITIAL_LEASE,
                            },
                        );
                        target
                    }
                }
                _ => return None,
            }
        };
        let worker = self
            .workers
            .iter()
            .find(|w| w.incarnation == inc && w.ready)?;
        Some((worker.incarnation, worker.sock_path.clone()))
    }

    fn match_issued(&self, dst: &[u8]) -> Option<u64> {
        let nonce = dst.get(..NONCE)?;
        let mut matches = self
            .workers
            .iter()
            .filter(|w| w.ready && &w.key.cid(nonce)[..] == dst);
        let inc = matches.next()?.incarnation;
        matches.next().is_none().then_some(inc)
    }
}

/// Multi-shard cross-process H3 CID router embedded inside the `Front` process.
#[derive(Clone)]
pub struct FrontH3ShardRouter {
    shard_id: u16,
    front_udp: Arc<UdpSocket>,
    front_ipc: Arc<UnixDatagram>,
    routes: Arc<Mutex<IpcRoutes>>,
}

impl std::fmt::Debug for FrontH3ShardRouter {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("FrontH3ShardRouter")
            .field("shard_id", &self.shard_id)
            .finish_non_exhaustive()
    }
}

impl FrontH3ShardRouter {
    /// Binds an IPC datagram socket at `front_dgram_path` paired with the external `front_udp`.
    ///
    /// # Errors
    ///
    /// Returns an I/O error if removing a stale socket or binding fails.
    pub fn bind(
        shard_id: u16,
        front_udp: std::net::UdpSocket,
        front_dgram_path: &Path,
    ) -> io::Result<Self> {
        let _ = std::fs::remove_file(front_dgram_path);
        if let Some(parent) = front_dgram_path.parent() {
            std::fs::create_dir_all(parent)?;
        }
        front_udp.set_nonblocking(true)?;
        let front_udp = Arc::new(UdpSocket::from_std(front_udp)?);
        let front_ipc = Arc::new(UnixDatagram::bind(front_dgram_path)?);
        Ok(Self {
            shard_id,
            front_udp,
            front_ipc,
            routes: Arc::new(Mutex::new(IpcRoutes::default())),
        })
    }

    /// Registers a worker incarnation for this shard with its CID `route_seed` and socket path.
    ///
    /// # Errors
    ///
    /// Returns an I/O error if building the `RouteKey` fails.
    pub fn register_worker(
        &self,
        incarnation: u64,
        worker_dgram_path: PathBuf,
        route_seed: [u8; 32],
    ) -> io::Result<()> {
        let key = RouteKey::new(&route_seed)?;
        let mut routes = self.routes.lock();
        routes.workers.retain(|w| w.incarnation != incarnation);
        routes.workers.push(IpcWorkerTarget {
            incarnation,
            key,
            sock_path: worker_dgram_path,
            ready: false,
            draining: false,
        });
        Ok(())
    }

    /// Marks `incarnation` as ready to accept routed packets.
    #[must_use]
    pub fn mark_ready(&self, incarnation: u64) -> bool {
        let mut routes = self.routes.lock();
        let Some(w) = routes
            .workers
            .iter_mut()
            .find(|w| w.incarnation == incarnation)
        else {
            return false;
        };
        w.ready = true;
        true
    }

    /// Switches new QUIC Initial admissions for this shard to `incarnation`.
    #[must_use]
    pub fn switch_accepting(&self, incarnation: u64) -> bool {
        let mut routes = self.routes.lock();
        if !routes
            .workers
            .iter()
            .any(|w| w.incarnation == incarnation && w.ready && !w.draining)
        {
            return false;
        }
        routes.accepting = Some(incarnation);
        true
    }

    /// Rolls back accepting owner to `previous` if `failed` is still active.
    #[must_use]
    pub fn rollback(&self, failed: u64, previous: u64) -> bool {
        let mut routes = self.routes.lock();
        if routes.accepting != Some(failed)
            || !routes
                .workers
                .iter()
                .any(|w| w.incarnation == previous && w.ready && !w.draining)
        {
            return false;
        }
        routes.accepting = Some(previous);
        true
    }

    /// Marks `incarnation` draining (still routes its issued CIDs until retired).
    pub fn begin_drain(&self, incarnation: u64) {
        let mut routes = self.routes.lock();
        if let Some(w) = routes
            .workers
            .iter_mut()
            .find(|w| w.incarnation == incarnation)
        {
            w.draining = true;
        }
    }

    /// Retires `incarnation` after natural idle completion.
    pub fn retire_worker(&self, incarnation: u64) {
        let mut routes = self.routes.lock();
        if routes.accepting == Some(incarnation) {
            routes.accepting = None;
        }
        routes.workers.retain(|w| w.incarnation != incarnation);
        routes.initials.retain(|_, p| p.incarnation != incarnation);
    }

    /// Runs the UDP <-> `UnixDatagram` relay loop until `shutdown` fires.
    pub async fn run(&self, mut shutdown: watch::Receiver<bool>) {
        let mut udp_buf = [0u8; IPC_MAX_PACKET + 1];
        let mut ipc_buf = [0u8; IPC_BUF_LEN + 8];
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
                recv = self.front_udp.recv_from(&mut udp_buf) => {
                    if let Ok((len, peer)) = recv
                        && len <= IPC_MAX_PACKET
                    {
                        let packet = &udp_buf[..len];
                        let selected = self.routes.lock().select(packet, Instant::now());
                        if let Some((_inc, sock_path)) = selected
                            && let Ok(frame) = encode_ipc_packet(peer, packet)
                        {
                            let _ = self.front_ipc.send_to(&frame, sock_path).await;
                        }
                    }
                }
                ipc = self.front_ipc.recv(&mut ipc_buf) => {
                    if let Ok(len) = ipc
                        && let Ok((peer, payload)) = decode_ipc_packet(&ipc_buf[..len])
                    {
                        let _ = self.front_udp.send_to(payload, peer).await;
                    }
                }
            }
        }
    }
}

/// Multi-shard H3 CID router multiplexing `shard_count >= 4` independent shard `RouteKey`s and
/// `UnixDatagram` channels over one bound UDP socket.
#[derive(Clone)]
pub struct FrontH3MultiShardRouter {
    front_udp: Arc<UdpSocket>,
    local_addr: SocketAddr,
    shards: Vec<FrontH3ShardSlot>,
}

#[derive(Clone)]
struct FrontH3ShardSlot {
    front_dgram_path: PathBuf,
    front_ipc: Arc<UnixDatagram>,
    routes: Arc<Mutex<IpcRoutes>>,
}

impl std::fmt::Debug for FrontH3MultiShardRouter {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("FrontH3MultiShardRouter")
            .field("local_addr", &self.local_addr)
            .field("shards", &self.shards.len())
            .finish_non_exhaustive()
    }
}

impl FrontH3MultiShardRouter {
    /// Creates a `shard_count`-shard H3 router (`>= 4`) over `front_udp`.
    ///
    /// # Errors
    ///
    /// Returns an I/O error if binding any shard's `UnixDatagram` socket fails.
    pub fn bind(
        front_udp: std::net::UdpSocket,
        ipc_dir: &Path,
        shard_count: usize,
    ) -> io::Result<Self> {
        let count = shard_count.max(1);
        front_udp.set_nonblocking(true)?;
        let local_addr = front_udp.local_addr()?;
        let front_udp = Arc::new(UdpSocket::from_std(front_udp)?);
        std::fs::create_dir_all(ipc_dir)?;
        let mut shards = Vec::with_capacity(count);
        for idx in 0..count {
            let shard_id = u16::try_from(idx).unwrap_or(0);
            let path = ipc_dir.join(format!("front_h3_s{shard_id}.dgram"));
            let _ = std::fs::remove_file(&path);
            let front_ipc = Arc::new(UnixDatagram::bind(&path)?);
            shards.push(FrontH3ShardSlot {
                front_dgram_path: path,
                front_ipc,
                routes: Arc::new(Mutex::new(IpcRoutes::default())),
            });
        }
        Ok(Self {
            front_udp,
            local_addr,
            shards,
        })
    }

    /// Returns the bound external UDP listener address.
    #[must_use]
    pub const fn local_addr(&self) -> SocketAddr {
        self.local_addr
    }

    /// Returns the number of configured H3 CID shards.
    #[must_use]
    pub fn shard_count(&self) -> usize {
        self.shards.len()
    }

    /// Returns the bound `Front` Unix datagram path for `shard_id`.
    #[must_use]
    pub fn front_dgram_path(&self, shard_id: usize) -> Option<&Path> {
        self.shards
            .get(shard_id)
            .map(|s| s.front_dgram_path.as_path())
    }

    /// Registers a worker incarnation on `shard_id` with its socket path and CID `route_seed`.
    ///
    /// # Errors
    ///
    /// Returns an I/O error if `shard_id` is out of range or `route_seed` is invalid.
    pub fn register_worker_shard(
        &self,
        shard_id: usize,
        incarnation: u64,
        worker_dgram_path: PathBuf,
        route_seed: [u8; 32],
    ) -> io::Result<()> {
        let slot = self
            .shards
            .get(shard_id)
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "invalid H3 shard_id"))?;
        let key = RouteKey::new(&route_seed)?;
        let mut routes = slot.routes.lock();
        routes.workers.retain(|w| w.incarnation != incarnation);
        routes.workers.push(IpcWorkerTarget {
            incarnation,
            key,
            sock_path: worker_dgram_path,
            ready: false,
            draining: false,
        });
        Ok(())
    }

    /// Marks `incarnation` ready across every shard.
    pub fn mark_ready_all(&self, incarnation: u64) {
        for slot in &self.shards {
            let mut routes = slot.routes.lock();
            if let Some(w) = routes
                .workers
                .iter_mut()
                .find(|w| w.incarnation == incarnation)
            {
                w.ready = true;
            }
        }
    }

    /// Atomically switches new Initial admissions across every shard to `incarnation`.
    #[must_use]
    pub fn switch_accepting_all(&self, incarnation: u64) -> bool {
        for slot in &self.shards {
            let routes = slot.routes.lock();
            if !routes
                .workers
                .iter()
                .any(|w| w.incarnation == incarnation && w.ready && !w.draining)
            {
                return false;
            }
        }
        for slot in &self.shards {
            slot.routes.lock().accepting = Some(incarnation);
        }
        true
    }

    /// Marks `incarnation` draining across every shard (issued CIDs still route cleanly).
    pub fn begin_drain_all(&self, incarnation: u64) {
        for slot in &self.shards {
            let mut routes = slot.routes.lock();
            if let Some(w) = routes
                .workers
                .iter_mut()
                .find(|w| w.incarnation == incarnation)
            {
                w.draining = true;
            }
        }
    }

    /// Retires `incarnation` from every shard after natural idle completion.
    pub fn retire_worker_all(&self, incarnation: u64) {
        for slot in &self.shards {
            let mut routes = slot.routes.lock();
            if routes.accepting == Some(incarnation) {
                routes.accepting = None;
            }
            routes.workers.retain(|w| w.incarnation != incarnation);
            routes.initials.retain(|_, p| p.incarnation != incarnation);
        }
    }

    fn select_shard_target(&self, peer: SocketAddr, packet: &[u8]) -> Option<(usize, PathBuf)> {
        let first = *packet.first()?;
        if first & 0x80 == 0 {
            let dst = packet.get(1..=ISSUED)?;
            return self.match_issued_across_shards(dst);
        }
        if packet.get(1..5)? != 1_u32.to_be_bytes() {
            return None;
        }
        let len = usize::from(*packet.get(5)?);
        let dst = packet.get(6..6 + len)?;
        if len == ISSUED {
            return self.match_issued_across_shards(dst);
        }
        if len == ORIGINAL && first & 0x70 == 0x40 && packet.len() >= 1200 {
            let shard_idx = hash_initial_shard(peer, dst, self.shards.len());
            let slot = self.shards.get(shard_idx)?;
            let (_inc, path) = slot.routes.lock().select(packet, Instant::now())?;
            return Some((shard_idx, path));
        }
        None
    }

    fn match_issued_across_shards(&self, dst: &[u8]) -> Option<(usize, PathBuf)> {
        for (idx, slot) in self.shards.iter().enumerate() {
            let routes = slot.routes.lock();
            if let Some(inc) = routes.match_issued(dst)
                && let Some(w) = routes
                    .workers
                    .iter()
                    .find(|w| w.incarnation == inc && w.ready)
            {
                return Some((idx, w.sock_path.clone()));
            }
        }
        None
    }

    /// Runs the external UDP dispatcher and per-shard reply forwarders until `shutdown` fires.
    pub async fn run(self, mut shutdown: watch::Receiver<bool>) {
        let mut reply_tasks = Vec::with_capacity(self.shards.len());
        for slot in &self.shards {
            let udp = Arc::clone(&self.front_udp);
            let ipc = Arc::clone(&slot.front_ipc);
            let mut rx = shutdown.clone();
            reply_tasks.push(tokio::spawn(async move {
                let mut ipc_buf = [0u8; IPC_BUF_LEN + 8];
                loop {
                    tokio::select! {
                        biased;
                        changed = rx.changed() => {
                            if changed.is_err() || *rx.borrow() {
                                break;
                            }
                        }
                        ipc_res = ipc.recv(&mut ipc_buf) => {
                            if let Ok(len) = ipc_res
                                && let Ok((peer, payload)) = decode_ipc_packet(&ipc_buf[..len])
                            {
                                let _ = udp.send_to(payload, peer).await;
                            }
                        }
                    }
                }
            }));
        }

        let mut udp_buf = [0u8; IPC_MAX_PACKET + 1];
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
                recv = self.front_udp.recv_from(&mut udp_buf) => {
                    if let Ok((len, peer)) = recv
                        && len <= IPC_MAX_PACKET
                    {
                        let packet = &udp_buf[..len];
                        if let Some((shard_idx, path)) = self.select_shard_target(peer, packet)
                            && let Some(slot) = self.shards.get(shard_idx)
                            && let Ok(frame) = encode_ipc_packet(peer, packet)
                        {
                            let _ = slot.front_ipc.send_to(&frame, path).await;
                        }
                    }
                }
            }
        }
        for t in reply_tasks {
            let _ = t.await;
        }
    }
}

fn hash_initial_shard(peer: SocketAddr, dcid: &[u8], shards: usize) -> usize {
    let mut h: u64 = 0xcbf2_9ce4_8422_2325;
    for b in peer.port().to_le_bytes() {
        h ^= u64::from(b);
        h = h.wrapping_mul(0x0100_0000_01b3);
    }
    for &b in dcid {
        h ^= u64::from(b);
        h = h.wrapping_mul(0x0100_0000_01b3);
    }
    usize::try_from(h % u64::try_from(shards.max(1)).unwrap_or(1)).unwrap_or(0)
}

/// Binds a worker-side `quinn::Endpoint` communicating over Unix datagrams with `FrontH3ShardRouter`.
///
/// # Errors
///
/// Returns an I/O error if binding `worker_dgram_path` or initializing `quinn::Endpoint` fails.
pub fn worker_endpoint_ipc(
    worker_dgram_path: &Path,
    front_dgram_path: PathBuf,
    local_addr: SocketAddr,
    route_seed: [u8; 32],
    server: ServerConfig,
) -> io::Result<Endpoint> {
    let _ = std::fs::remove_file(worker_dgram_path);
    if let Some(parent) = worker_dgram_path.parent() {
        std::fs::create_dir_all(parent)?;
    }
    let sock = std::os::unix::net::UnixDatagram::bind(worker_dgram_path)?;
    sock.set_nonblocking(true)?;
    let channel = Arc::new(UnixDatagram::from_std(sock)?);
    let issuer = Issuer {
        key: Arc::new(RouteKey::new(&route_seed)?),
        serial: Arc::default(),
    };
    let mut cfg = EndpointConfig::default();
    cfg.cid_generator(move || Box::new(issuer.clone()));
    let abs = WorkerIpcSocket {
        channel,
        front_dgram_path,
        local_addr,
    };
    Endpoint::new_with_abstract_socket(
        cfg,
        Some(server),
        Arc::new(abs),
        Arc::new(quinn::TokioRuntime),
    )
}

/// Serves a worker-side IPC `quinn::Endpoint` until `seal` triggers, drains naturally within
/// `drain_timeout`, and verifies clean idle closure.
///
/// # Errors
///
/// Returns an I/O error if draining exceeds timeout or fails before natural idle.
pub async fn serve_ipc_worker_endpoint(
    endpoint: Endpoint,
    pipeline: Arc<ProxyPipeline>,
    seal: tokio::sync::oneshot::Receiver<()>,
    drain: ServerDrainConfig,
) -> io::Result<u64> {
    let (stop, rx) = watch::channel(false);
    let server = serve_with_outcome(endpoint.clone(), pipeline, rx, drain);
    tokio::pin!(server);
    let drained = tokio::select! {
        _ = &mut server => return Err(io::Error::other("worker H3 endpoint stopped before retirement")),
        result = async {
            seal.await.map_err(|_| io::Error::other("worker did not receive seal"))?;
            drain_worker(&endpoint, drain.drain_timeout).await
        } => result,
    };
    stop.send_replace(true);
    let outcome = server.await;
    drained?;
    if !outcome.was_idle_before_close() {
        return Err(io::Error::other("incomplete H3 worker retirement"));
    }
    Ok(endpoint.stats().accepted_handshakes)
}

#[derive(Debug)]
struct WorkerIpcSocket {
    channel: Arc<UnixDatagram>,
    front_dgram_path: PathBuf,
    local_addr: SocketAddr,
}

impl AsyncUdpSocket for WorkerIpcSocket {
    fn local_addr(&self) -> io::Result<SocketAddr> {
        Ok(self.local_addr)
    }

    fn try_send(&self, transmit: &Transmit<'_>) -> io::Result<()> {
        if transmit.segment_size.is_some() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "GSO unsupported over H3 IPC socket",
            ));
        }
        let frame = encode_ipc_packet(transmit.destination, transmit.contents)?;
        let _ = self.channel.try_send_to(&frame, &self.front_dgram_path)?;
        Ok(())
    }

    fn create_io_poller(self: Arc<Self>) -> Pin<Box<dyn UdpPoller>> {
        Box::pin(IpcWritable {
            channel: Arc::clone(&self.channel),
            waiting: None,
        })
    }

    fn poll_recv(
        &self,
        cx: &mut Context<'_>,
        bufs: &mut [IoSliceMut<'_>],
        metas: &mut [RecvMeta],
    ) -> Poll<io::Result<usize>> {
        let mut raw = [0u8; IPC_BUF_LEN + 8];
        let mut buf = ReadBuf::new(&mut raw);
        ready!(self.channel.poll_recv(cx, &mut buf))?;
        let (peer, packet) = decode_ipc_packet(buf.filled())?;
        let len = packet.len();
        bufs.first_mut()
            .and_then(|b| b.get_mut(..len))
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "short recv buffer"))?
            .copy_from_slice(packet);
        *metas.first_mut().ok_or_else(|| {
            io::Error::new(io::ErrorKind::InvalidInput, "missing RecvMeta slot")
        })? = RecvMeta {
            addr: peer,
            len,
            stride: len,
            ecn: None,
            dst_ip: Some(self.local_addr.ip()),
        };
        Poll::Ready(Ok(1))
    }
}

type WaitFuture = Pin<Box<dyn Future<Output = io::Result<()>> + Send + Sync>>;

struct IpcWritable {
    channel: Arc<UnixDatagram>,
    waiting: Option<WaitFuture>,
}

impl std::fmt::Debug for IpcWritable {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("IpcWritable").finish_non_exhaustive()
    }
}

impl UdpPoller for IpcWritable {
    fn poll_writable(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = &mut *self;
        let wait = this.waiting.get_or_insert_with(|| {
            let channel = Arc::clone(&this.channel);
            Box::pin(async move { channel.writable().await })
        });
        let res = ready!(wait.as_mut().poll(cx));
        this.waiting = None;
        Poll::Ready(res)
    }
}
