//! Bounded loopback experiment for compatible QUIC v1 workers. The ordinary H3
//! listener never installs this dispatcher. A dispatcher lives for one trial.

mod channel;
pub mod ipc;
pub use channel::worker_endpoint;
use channel::{INBOUND, MAX_PACKET, RECEIVE, REPLY, valid_peer};
pub use ipc::{
    FrontH3MultiShardRouter, FrontH3ShardRouter, generate_route_seed, serve_ipc_worker_endpoint,
    worker_endpoint_ipc,
};

use std::collections::{HashMap, HashSet};
use std::future::poll_fn;
use std::io;
use std::net::{Ipv4Addr, SocketAddr};
use std::os::unix::net::UnixDatagram as StdChannel;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::task::{Context, Poll};
use std::time::{Duration, Instant};

use parking_lot::Mutex;
use quinn::{ConnectionId, ConnectionIdGenerator};
use rustls::crypto::{aws_lc_rs, tls13::HkdfExpander};
use tokio::io::ReadBuf;
use tokio::net::{UdpSocket, UnixDatagram};

const LOCAL: (Ipv4Addr, u16) = (Ipv4Addr::LOCALHOST, 0);
const MAX_WORKERS: usize = 8;
static NEXT_INSTANCE: AtomicU64 = AtomicU64::new(1);
const MAX_INITIALS: usize = 256;
const MAX_PATHS: usize = 512;
const TRIAL: Duration = Duration::from_secs(60);
const INITIAL_LEASE: Duration = Duration::from_secs(2);
// The pinned Quinn client's original DCID is 20 bytes. Keep the two namespaces
// disjoint even after a worker exits and its routing key is destroyed.
const ORIGINAL: usize = 20;
const ISSUED: usize = 19;
const NONCE: usize = 10;

/// One generation incarnation and one endpoint shard, stable across slot changes.
#[derive(Debug, Clone, Copy, Hash, PartialEq, Eq)]
pub struct Owner {
    instance: u64,
    shard: u16,
}

struct RouteKey(Box<dyn HkdfExpander>);

impl RouteKey {
    fn new(seed: &[u8; 32]) -> io::Result<Self> {
        let suite = aws_lc_rs::cipher_suite::TLS13_AES_128_GCM_SHA256
            .tls13()
            .ok_or_else(|| io::Error::other("TLS 1.3 provider unavailable"))?;
        Ok(Self(
            suite
                .hkdf_provider
                .extract_from_secret(Some(b"edge-g2-loopback"), seed),
        ))
    }

    // No plaintext process, shard or sequence information on the wire. This
    // tag selects an endpoint only. Quinn retains all connection/packet checks.
    fn cid(&self, nonce: &[u8]) -> ConnectionId {
        let tag = self.0.expand_block(&[b"route", nonce]);
        let mut bytes = [0; ISSUED];
        bytes[..NONCE].copy_from_slice(nonce);
        bytes[NONCE..].copy_from_slice(&tag.as_ref()[..ISSUED - NONCE]);
        ConnectionId::new(&bytes)
    }
}

#[derive(Clone)]
struct Issuer {
    key: Arc<RouteKey>,
    serial: Arc<AtomicU64>,
}

impl ConnectionIdGenerator for Issuer {
    fn generate_cid(&mut self) -> ConnectionId {
        let serial = self.serial.fetch_add(1, Ordering::Relaxed);
        let nonce = self.key.0.expand_block(&[b"nonce", &serial.to_be_bytes()]);
        self.key.cid(&nonce.as_ref()[..NONCE])
    }

    fn cid_len(&self) -> usize {
        ISSUED
    }

    fn cid_lifetime(&self) -> Option<Duration> {
        Some(Duration::from_secs(10))
    }
}

impl Owner {
    /// Private readiness acknowledgement, never a client-visible connection ID.
    #[must_use]
    pub fn instance(self) -> u64 {
        self.instance
    }
}

struct Worker {
    owner: Owner,
    key: RouteKey,
    channel: Arc<UnixDatagram>,
    peers: HashSet<SocketAddr>,
    ready: bool,
    draining: bool,
}

struct Initial {
    owner: Owner,
    source: ConnectionId,
    expires: Instant,
}

#[derive(Default)]
struct Routes {
    workers: Vec<Worker>,
    accepting: Option<Owner>,
    initials: HashMap<ConnectionId, Initial>,
}

impl Routes {
    fn can_accept(&self, owner: Owner) -> bool {
        self.workers
            .iter()
            .any(|w| w.owner == owner && w.ready && !w.draining)
    }

    fn select(&mut self, packet: &[u8], now: Instant) -> Option<Owner> {
        let first = *packet.first()?;
        let owner = if first & 0x80 == 0 {
            self.issued(packet.get(1..=ISSUED)?)?
        } else {
            if packet.get(1..5)? != 1_u32.to_be_bytes() {
                return None;
            }
            let len = usize::from(*packet.get(5)?);
            let dst = packet.get(6..6 + len)?;
            match len {
                ISSUED => self.issued(dst)?,
                ORIGINAL if first & 0x70 == 0x40 && packet.len() >= 1200 => {
                    let tail = packet.get(6 + len..)?;
                    let n = usize::from(*tail.first()?);
                    // Tokenless first Initial only. No Retry or 0-RTT in this trial.
                    if n > 20 || *tail.get(1 + n)? != 0 {
                        return None;
                    }
                    let source = ConnectionId::new(tail.get(1..=n)?);
                    self.initial(ConnectionId::new(dst), source, now)?
                }
                _ => return None,
            }
        };
        let worker = self.workers.iter().find(|w| w.owner == owner)?;
        worker.ready.then_some(owner)
    }

    fn issued(&self, dst: &[u8]) -> Option<Owner> {
        let mut matches = self
            .workers
            .iter()
            .filter(|w| w.ready && &w.key.cid(&dst[..NONCE])[..] == dst);
        let owner = matches.next()?.owner;
        matches.next().is_none().then_some(owner)
    }

    fn initial(&mut self, dst: ConnectionId, source: ConnectionId, now: Instant) -> Option<Owner> {
        if let Some(entry) = self.initials.get(&dst) {
            return (entry.source == source && now < entry.expires).then_some(entry.owner);
        }
        // Expired entries remain as tombstones until trial end. Never evict a
        // live handshake or assign its delayed retransmission to a new worker.
        if self.initials.len() >= MAX_INITIALS {
            return None;
        }
        let owner = self.accepting?;
        self.initials.insert(
            dst,
            Initial {
                owner,
                source,
                expires: now + INITIAL_LEASE,
            },
        );
        Some(owner)
    }
}

type Delivery = (Arc<UnixDatagram>, Vec<u8>);

impl Routes {
    fn forward(&mut self, peer: SocketAddr, packet: &[u8]) -> io::Result<Option<Delivery>> {
        if !valid_peer(peer) || packet.len() > MAX_PACKET {
            return Ok(None);
        }
        let Some(owner) = self.select(packet, Instant::now()) else {
            return Ok(None);
        };
        let full = self.workers.iter().map(|w| w.peers.len()).sum::<usize>() >= MAX_PATHS;
        let Some(worker) = self.workers.iter_mut().find(|w| w.owner == owner) else {
            return Ok(None);
        };
        if full && !worker.peers.contains(&peer) {
            return Err(io::Error::other("path limit"));
        }
        worker.peers.insert(peer);
        Ok(Some((
            worker.channel.clone(),
            owner.encode(INBOUND, peer, packet)?,
        )))
    }

    fn poll_reply(
        &self,
        cx: &mut Context<'_>,
        bytes: &mut [u8],
    ) -> Poll<io::Result<(SocketAddr, usize)>> {
        for worker in &self.workers {
            let mut buf = ReadBuf::new(bytes);
            if worker.channel.poll_recv(cx, &mut buf)?.is_ready() {
                let (peer, packet) = worker.owner.decode(REPLY, buf.filled())?;
                if !worker.ready || !worker.peers.contains(&peer) {
                    return Poll::Ready(Err(io::Error::other("unobserved return path")));
                }
                return Poll::Ready(Ok((peer, packet.len())));
            }
        }
        Poll::Pending
    }
}

/// Admission control for one stable loopback listener. All changes serialize
/// with datagram selection. There is no default or fallback owner.
#[derive(Clone)]
pub struct Admissions(Arc<Mutex<Routes>>, u16);

/// After admission has stopped, wait for natural close before signalling the
/// existing H3 server's shutdown. On timeout the owner must remain registered;
/// the caller can wait again, but may not report a clean drain.
///
/// # Errors
/// Returns `TimedOut` without forcibly closing any in-flight connection.
pub async fn drain_worker(endpoint: &quinn::Endpoint, budget: Duration) -> io::Result<()> {
    endpoint.set_server_config(None);
    tokio::time::timeout(budget, endpoint.wait_idle())
        .await
        .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "worker still active"))
}

impl Admissions {
    /// Allocate a fresh endpoint incarnation and bootstrap it with a private datagram pair.
    /// Pass the returned end exclusively to the new worker.
    ///
    /// # Errors
    /// Fails on capacity, randomness, provider or channel failures.
    pub fn register(&self, shard: u16) -> io::Result<(Owner, StdChannel)> {
        let mut seed = [0; 32];
        aws_lc_rs::default_provider()
            .secure_random
            .fill(&mut seed)
            .map_err(|_| io::Error::other("route randomness unavailable"))?;
        let key = RouteKey::new(&seed)?;
        let instance = NEXT_INSTANCE
            .try_update(Ordering::Relaxed, Ordering::Relaxed, |n| n.checked_add(1))
            .map_err(|_| io::Error::other("instance limit"))?;
        let owner = Owner { instance, shard };
        let (channel, child) = owner.bootstrap(self.1, &seed)?;
        let mut routes = self.0.lock();
        if routes.workers.len() >= MAX_WORKERS {
            return Err(io::Error::other("worker limit"));
        }
        routes.workers.push(Worker {
            owner,
            key,
            channel: Arc::new(channel),
            peers: HashSet::new(),
            ready: false,
            draining: false,
        });
        Ok((owner, child))
    }

    /// Record the worker's one-time ready acknowledgement after endpoint startup.
    #[must_use]
    pub fn ready(&self, owner: Owner, instance: u64) -> bool {
        let mut routes = self.0.lock();
        let Some(worker) = routes
            .workers
            .iter_mut()
            .find(|w| w.owner == owner && !w.ready && owner.instance == instance)
        else {
            return false;
        };
        worker.ready = true;
        true
    }

    /// Switch or roll back only new admissions. `None` pauses admissions.
    #[must_use]
    pub fn switch(&self, target: Option<Owner>) -> bool {
        let mut routes = self.0.lock();
        if let Some(owner) = target
            && !routes.can_accept(owner)
        {
            return false;
        }
        routes.accepting = target;
        true
    }

    /// Roll back a failed rollout only if it is still the active one. Stale
    /// reports must not undo a later cutover or switch to a draining worker.
    #[must_use]
    pub fn rollback(&self, failed: Owner, previous: Owner) -> bool {
        let mut routes = self.0.lock();
        if routes.accepting != Some(failed) || failed == previous || !routes.can_accept(previous) {
            return false;
        }
        routes.accepting = Some(previous);
        true
    }

    /// Seal a non-accepting worker once outstanding Initial leases have expired.
    /// Continue routing issued CIDs until the worker confirms `wait_idle`.
    #[must_use]
    pub fn begin_drain(&self, owner: Owner) -> bool {
        let mut routes = self.0.lock();
        let now = Instant::now();
        if routes.accepting == Some(owner)
            || routes
                .initials
                .values()
                .any(|i| i.owner == owner && i.expires > now)
        {
            return false;
        }
        let Some(worker) = routes.workers.iter_mut().find(|w| w.owner == owner) else {
            return false;
        };
        if worker.draining || worker.channel.try_send(&owner.drain_record()).is_err() {
            return false;
        }
        worker.draining = true;
        true
    }

    /// Remove a sealed worker only on receiving its idle acknowledgement.
    #[must_use]
    pub fn confirm_idle(&self, owner: Owner) -> bool {
        let mut routes = self.0.lock();
        let Some(slot) = routes
            .workers
            .iter()
            .position(|w| w.owner == owner && w.draining)
        else {
            return false;
        };
        routes.workers.swap_remove(slot);
        true
    }
}

/// A stable, IPv4 loopback-only front socket. Reverse paths are limited to
/// peers observed by this socket for the selected worker, never CID owners.
pub struct Dispatcher {
    front: UdpSocket,
    admissions: Admissions,
}

impl Dispatcher {
    /// Bind an ephemeral loopback port without sharing an existing listener.
    ///
    /// # Errors
    /// Returns any UDP bind error.
    pub async fn bind() -> io::Result<Self> {
        let front = UdpSocket::bind(LOCAL).await?;
        let port = front.local_addr()?.port();
        Ok(Self {
            front,
            admissions: Admissions(Arc::default(), port),
        })
    }

    /// Return the client-facing loopback address.
    ///
    /// # Errors
    /// Returns any socket inspection error.
    pub fn local_addr(&self) -> io::Result<SocketAddr> {
        self.front.local_addr()
    }

    /// Obtain the switch handle for this trial.
    #[must_use]
    pub fn admissions(&self) -> Admissions {
        self.admissions.clone()
    }

    /// Run until cancelled. Dropping this future also cancels reverse forwarding.
    ///
    /// # Errors
    /// Any forwarding failure, path limit or trial timeout fails the trial.
    /// Once the Initial table is full, additional handshakes are not routed.
    pub async fn run(self) -> io::Result<()> {
        tokio::time::timeout(TRIAL, self.relay())
            .await
            .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "trial expired"))?
    }

    async fn relay(&self) -> io::Result<()> {
        let mut buffer = [0; MAX_PACKET + 1];
        let mut reply = [0; RECEIVE];
        loop {
            tokio::select! {
                received = self.front.recv_from(&mut buffer) => {
                    let (len, peer) = received?;
                    let target = self.admissions.0.lock().forward(peer, &buffer[..len])?;
                    if let Some((channel, packet)) = target {
                        channel.send(&packet).await?;
                    }
                }
                result = poll_fn(|cx| self.admissions.0.lock().poll_reply(cx, &mut reply)) => {
                    let (peer, len) = result?;
                    self.front.send_to(&reply[channel::HEADER..channel::HEADER+len], peer).await?;
                }
            }
        }
    }
}

impl Drop for Dispatcher {
    fn drop(&mut self) {
        *self.admissions.0.lock() = Routes::default();
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    fn worker(control: &Admissions, shard: u16) -> (Owner, RouteKey, StdChannel) {
        let (owner, channel) = control.register(shard).unwrap();
        let mut bootstrap = [0; 44];
        assert_eq!(channel.recv(&mut bootstrap).unwrap(), bootstrap.len());
        assert!(!control.switch(Some(owner)));
        assert!(!control.ready(owner, owner.instance() + 1));
        assert!(control.ready(owner, owner.instance()));
        (
            owner,
            RouteKey::new(bootstrap[12..].try_into().unwrap()).unwrap(),
            channel,
        )
    }

    #[tokio::test]
    async fn failed_or_stale_cutover_never_overwrites_a_live_selection() {
        let control = Admissions(Arc::default(), 10000);
        let (a, _, _a_channel) = worker(&control, 10001);
        assert!(control.switch(Some(a)));
        let (b, _, _b_channel) = worker(&control, 10002);
        assert_eq!(control.0.lock().accepting, Some(a));
        assert!(!control.rollback(b, a));
        assert!(control.switch(Some(b)));
        assert!(!control.rollback(a, b));
        tokio::task::yield_now().await;
        assert!(control.begin_drain(a));
        assert!(!control.rollback(b, a));
        assert_eq!(control.0.lock().accepting, Some(b));
        let other = Admissions(Arc::default(), 10000);
        let (foreign, _, _foreign_channel) = worker(&other, 10001);
        assert!(!control.switch(Some(foreign)));
    }

    #[tokio::test]
    async fn initial_lease_pins_retransmits_and_rejects_conflicts_and_expiry() {
        let control = Admissions(Arc::default(), 10000);
        let (a, _, _a_channel) = worker(&control, 10001);
        let (b, _, _b_channel) = worker(&control, 10002);
        let now = Instant::now();
        let mut packet = [0; 1200];
        packet[..7].copy_from_slice(&[0xc0, 0, 0, 0, 1, 20, 1]);
        packet[26] = 8;
        assert!(control.0.lock().select(&packet, now).is_none());
        assert!(control.switch(Some(a)));
        assert_eq!(control.0.lock().select(&packet, now).unwrap(), a);
        assert!(control.switch(Some(b)));
        assert!(!control.begin_drain(a));
        assert!(!control.confirm_idle(a));
        assert_eq!(control.0.lock().select(&packet, now).unwrap(), a);
        packet[27] = 1;
        assert!(control.0.lock().select(&packet, now).is_none());
        packet[27] = 0;
        assert!(
            control
                .0
                .lock()
                .select(&packet, now + INITIAL_LEASE)
                .is_none()
        );
        packet[6] = 2;
        assert_eq!(control.0.lock().select(&packet, now).unwrap(), b);
    }

    #[tokio::test]
    async fn full_initial_table_never_evicts_existing_owners() {
        let control = Admissions(Arc::default(), 10000);
        let (owner, _, _owner_channel) = worker(&control, 10001);
        assert!(control.switch(Some(owner)));
        let mut routes = control.0.lock();
        let now = Instant::now();
        let src = ConnectionId::new(&[1; 8]);
        let id = |n: usize| ConnectionId::new(&n.to_be_bytes());
        for n in 0..MAX_INITIALS {
            assert_eq!(routes.initial(id(n), src, now), Some(owner));
        }
        assert_eq!(routes.initial(id(MAX_INITIALS), src, now), None);
        assert_eq!(routes.initial(id(0), src, now), Some(owner));
        assert_eq!(routes.initial(id(0), src, now + INITIAL_LEASE), None);
        assert_eq!(
            routes.initial(id(MAX_INITIALS), src, now + INITIAL_LEASE),
            None
        );
    }

    #[tokio::test]
    async fn unknown_ambiguous_and_retired_cids_never_fall_back_to_new_ingress() {
        let control = Admissions(Arc::default(), 10000);
        let (old, key, _old_channel) = worker(&control, 10001);
        let (new, _, _new_channel) = worker(&control, 10002);
        assert!(control.switch(Some(new)));
        let now = Instant::now();
        let mut packet = [0; 1200];
        packet[0] = 0x40;
        assert!(control.0.lock().select(&packet, now).is_none());
        packet[1..=ISSUED].copy_from_slice(&key.cid(&[0; NONCE]));
        assert_eq!(control.0.lock().select(&packet, now).unwrap(), old);
        // Duplicate the key to exercise fail-closed handling of two matches.
        let saved = std::mem::replace(&mut control.0.lock().workers[1].key, key);
        assert!(control.0.lock().select(&packet, now).is_none());
        control.0.lock().workers[1].key = saved;
        tokio::task::yield_now().await;
        assert!(control.begin_drain(old));
        assert_eq!(control.0.lock().select(&packet, now).unwrap(), old);
        assert!(control.confirm_idle(old));
        let (replacement, _, _replacement_channel) = worker(&control, 10001);
        assert_ne!(replacement, old);
        assert!(control.0.lock().select(&packet, now).is_none());
        // An old issued CID in a long header is not a fresh client Initial.
        packet.copy_within(1..=ISSUED, 6);
        packet[..6].copy_from_slice(&[0xc0, 0, 0, 0, 1, 19]);
        assert!(control.0.lock().select(&packet, now).is_none());
        assert!(control.0.lock().initials.is_empty());
    }

    #[tokio::test]
    async fn records_require_the_observed_source_direction_and_exact_incarnation() {
        let control = Admissions(Arc::default(), 10000);
        let (a, _, _a_channel) = worker(&control, 0);
        let (b, _, _b_channel) = worker(&control, 0);
        let peer = SocketAddr::from((Ipv4Addr::LOCALHOST, 5050));
        let data = [42; 1200];
        let record = a.encode(INBOUND, peer, &data).unwrap();
        assert_eq!(a.decode(INBOUND, &record).unwrap(), (peer, data.as_slice()));
        assert!(b.decode(INBOUND, &record).is_err());
        assert!(a.decode(REPLY, &record).is_err());
        assert!(a.decode(INBOUND, &record[..channel::HEADER]).is_err());
        let mut missing = record.clone();
        missing[channel::HEADER - 2..channel::HEADER].fill(0);
        assert!(a.decode(INBOUND, &missing).is_err());
        missing.resize(RECEIVE, 0);
        assert!(a.decode(INBOUND, &missing).is_err());
        let mut packet = [0; 1200];
        packet[..7].copy_from_slice(&[0xc0, 0, 0, 0, 1, 20, 1]);
        assert!(control.switch(Some(a)));
        let mut routes = control.0.lock();
        for unavailable in [
            SocketAddr::from(LOCAL),
            SocketAddr::from((Ipv4Addr::UNSPECIFIED, 1)),
        ] {
            assert!(routes.forward(unavailable, &packet).unwrap().is_none());
        }
        assert!(routes.initials.is_empty());
        let (_, first) = routes.forward(peer, &packet).unwrap().unwrap();
        routes.accepting = Some(b);
        let (_, repeated) = routes.forward(peer, &packet).unwrap().unwrap();
        assert_eq!(first, repeated);
        assert_eq!(
            a.decode(INBOUND, &repeated).unwrap(),
            (peer, packet.as_slice())
        );
        assert!(routes.workers[1].peers.is_empty());
    }

    #[tokio::test]
    async fn unobserved_reply_fails_the_trial_and_releases_channels_and_front() {
        let dispatcher = Dispatcher::bind().await.unwrap();
        let front = dispatcher.local_addr().unwrap();
        let control = dispatcher.admissions();
        let (owner, _, child) = worker(&control, 0);
        let channel = Arc::downgrade(&control.0.lock().workers[0].channel);
        child
            .send(&owner.encode(REPLY, front, &[1]).unwrap())
            .unwrap();
        let result = tokio::time::timeout(Duration::from_secs(1), dispatcher.run())
            .await
            .unwrap();
        assert_eq!(result.unwrap_err().to_string(), "unobserved return path");
        assert!(channel.upgrade().is_none());
        assert!(!control.switch(Some(owner)));
        assert!(UdpSocket::bind(front).await.is_ok());
    }
}
