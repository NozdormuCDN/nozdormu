//! Anonymous Unix datagram pair per worker. Each record carries one intact
//! datagram. Only the dispatcher has the sending half for inbound records.
use std::future::Future;
use std::io::{self, IoSliceMut};
use std::net::{Ipv4Addr, SocketAddr};
use std::os::unix::net::UnixDatagram as StdChannel;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll, ready};

use parking_lot::Mutex;
use quinn::udp::{RecvMeta, Transmit};
use quinn::{AsyncUdpSocket, Endpoint, EndpointConfig, ServerConfig, UdpPoller};
use tokio::io::ReadBuf;
use tokio::net::UnixDatagram;
use tokio::sync::oneshot;

use super::{Issuer, Owner, RouteKey};

const OWNER_LEN: usize = 10;
const BOOTSTRAP: usize = OWNER_LEN + 2 + 32;
pub(super) const HEADER: usize = OWNER_LEN + 1 + 4 + 2;
// Match the pinned Quinn endpoint's UDP payload limit. One extra byte on
// receive makes a truncated oversized record distinguishable from a full one.
pub(super) const MAX_PACKET: usize = 1472;
pub(super) const RECEIVE: usize = HEADER + MAX_PACKET + 1;
pub(super) const INBOUND: u8 = 1;
pub(super) const REPLY: u8 = 2;
const DRAIN: u8 = 3;

fn invalid() -> io::Error {
    io::Error::new(
        io::ErrorKind::InvalidData,
        "invalid generation channel record",
    )
}

impl Owner {
    fn bytes(self) -> [u8; OWNER_LEN] {
        let mut id = [0; OWNER_LEN];
        id[..8].copy_from_slice(&self.instance.to_be_bytes());
        id[8..].copy_from_slice(&self.shard.to_be_bytes());
        id
    }

    pub(super) fn bootstrap(
        self,
        port: u16,
        seed: &[u8; 32],
    ) -> io::Result<(UnixDatagram, StdChannel)> {
        let (parent, child) = StdChannel::pair()?;
        parent.set_nonblocking(true)?;
        parent.send(&[self.bytes().as_slice(), &port.to_be_bytes(), seed].concat())?;
        Ok((UnixDatagram::from_std(parent)?, child))
    }

    pub(super) fn drain_record(self) -> Vec<u8> {
        [self.bytes().as_slice(), &[DRAIN]].concat()
    }

    pub(super) fn encode(self, kind: u8, peer: SocketAddr, packet: &[u8]) -> io::Result<Vec<u8>> {
        if !valid_peer(peer) || packet.is_empty() || packet.len() > MAX_PACKET {
            return Err(invalid());
        }
        let SocketAddr::V4(source) = peer else {
            return Err(invalid());
        };
        Ok([
            self.bytes().as_slice(),
            &[kind],
            &source.ip().octets(),
            &peer.port().to_be_bytes(),
            packet,
        ]
        .concat())
    }

    pub(super) fn decode(self, kind: u8, record: &[u8]) -> io::Result<(SocketAddr, &[u8])> {
        if record.len() <= HEADER
            || record.len() >= RECEIVE
            || record[..OWNER_LEN] != self.bytes()
            || record[OWNER_LEN] != kind
        {
            return Err(invalid());
        }
        let ip = Ipv4Addr::from(<[u8; 4]>::try_from(&record[11..15]).map_err(|_| invalid())?);
        let peer = SocketAddr::from((ip, u16::from_be_bytes([record[15], record[16]])));
        if !valid_peer(peer) {
            return Err(invalid());
        }
        Ok((peer, &record[HEADER..]))
    }
}

pub(super) fn valid_peer(peer: SocketAddr) -> bool {
    peer.ip() == Ipv4Addr::LOCALHOST && peer.port() != 0
}

/// Start the compatible endpoint on the inherited, unnamed half of the pair
/// returned by [`super::Admissions::register`]. The receiver signals a sealed
/// admission window, not permission to forcibly close existing streams.
///
/// # Errors
/// Returns an error on invalid bootstrap data or endpoint setup failure.
pub async fn worker_endpoint(
    channel: StdChannel,
    server: ServerConfig,
) -> io::Result<(Owner, Endpoint, oneshot::Receiver<()>)> {
    if !channel.local_addr()?.is_unnamed() || !channel.peer_addr()?.is_unnamed() {
        return Err(invalid());
    }
    channel.set_nonblocking(true)?;
    let channel = Arc::new(UnixDatagram::from_std(channel)?);
    let mut bytes = [0; BOOTSTRAP + 1];
    if channel.recv(&mut bytes).await? != BOOTSTRAP {
        return Err(invalid());
    }
    let owner = Owner {
        instance: u64::from_be_bytes(bytes[..8].try_into().map_err(|_| invalid())?),
        shard: u16::from_be_bytes([bytes[8], bytes[9]]),
    };
    let local = SocketAddr::from((
        Ipv4Addr::LOCALHOST,
        u16::from_be_bytes([bytes[10], bytes[11]]),
    ));
    if !valid_peer(local) || owner.instance == 0 {
        return Err(invalid());
    }
    let issuer = Issuer {
        key: Arc::new(RouteKey::new(
            bytes[12..BOOTSTRAP].try_into().map_err(|_| invalid())?,
        )?),
        serial: Arc::default(),
    };
    let mut config = EndpointConfig::default();
    config.cid_generator(move || Box::new(issuer.clone()));
    let (seal, drain) = oneshot::channel();
    let socket = WorkerSocket {
        owner,
        channel,
        local,
        seal: Mutex::new(Some(seal)),
    };
    let endpoint = Endpoint::new_with_abstract_socket(
        config,
        Some(server),
        Arc::new(socket),
        Arc::new(quinn::TokioRuntime),
    )?;
    Ok((owner, endpoint, drain))
}

#[derive(Debug)]
struct WorkerSocket {
    owner: Owner,
    channel: Arc<UnixDatagram>,
    local: SocketAddr,
    seal: Mutex<Option<oneshot::Sender<()>>>,
}

impl AsyncUdpSocket for WorkerSocket {
    fn local_addr(&self) -> io::Result<SocketAddr> {
        Ok(self.local)
    }

    fn try_send(&self, transmit: &Transmit<'_>) -> io::Result<()> {
        if transmit.segment_size.is_some() {
            return Err(invalid());
        }
        let record = self
            .owner
            .encode(REPLY, transmit.destination, transmit.contents)?;
        self.channel.try_send(&record)?;
        Ok(())
    }

    fn create_io_poller(self: Arc<Self>) -> Pin<Box<dyn UdpPoller>> {
        Box::pin(Writable {
            channel: self.channel.clone(),
            waiting: None,
        })
    }

    fn poll_recv(
        &self,
        cx: &mut Context<'_>,
        bufs: &mut [IoSliceMut<'_>],
        metas: &mut [RecvMeta],
    ) -> Poll<io::Result<usize>> {
        let mut bytes = [0; RECEIVE];
        loop {
            let mut buf = ReadBuf::new(&mut bytes);
            ready!(self.channel.poll_recv(cx, &mut buf))?;
            let record = buf.filled();
            if record.len() == OWNER_LEN + 1 && record == self.owner.drain_record() {
                self.seal
                    .lock()
                    .take()
                    .ok_or_else(invalid)?
                    .send(())
                    .map_err(|()| invalid())?;
                continue;
            }
            let (addr, packet) = self.owner.decode(INBOUND, record)?;
            let len = packet.len();
            bufs.first_mut()
                .and_then(|b| b.get_mut(..len))
                .ok_or_else(invalid)?
                .copy_from_slice(packet);
            *metas.first_mut().ok_or_else(invalid)? = RecvMeta {
                addr,
                len,
                stride: len,
                ecn: None,
                dst_ip: Some(self.local.ip()),
            };
            return Poll::Ready(Ok(1));
        }
    }
}

// Each Quinn connection needs an independent waiter; poll_send_ready alone
// would only wake the most recently registered task on a shared channel.
type WaitWritable = Pin<Box<dyn Future<Output = io::Result<()>> + Send + Sync>>;

struct Writable {
    channel: Arc<UnixDatagram>,
    waiting: Option<WaitWritable>,
}

impl std::fmt::Debug for Writable {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Writable").finish_non_exhaustive()
    }
}

impl UdpPoller for Writable {
    fn poll_writable(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = &mut *self;
        let wait = this.waiting.get_or_insert_with(|| {
            let channel = this.channel.clone();
            Box::pin(async move { channel.writable().await })
        });
        let result = ready!(wait.as_mut().poll(cx));
        this.waiting = None;
        Poll::Ready(result)
    }
}
