//! `UDPRoute` forwarding engine with a 64-shard bounded 5-tuple NAT session table and idle TTL
//! eviction.

use std::collections::HashMap;
use std::collections::hash_map::DefaultHasher;
use std::hash::{Hash as _, Hasher as _};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use arc_swap::ArcSwap;
use nozdormu_edge_proxy::select_weighted_backend;
use nozdormu_edge_upstream::UpstreamPoolManager;
use parking_lot::Mutex;
use tokio::net::UdpSocket;
use tokio::sync::watch;
use tokio::task::JoinHandle;

use crate::router::L4RouteTable;

const NAT_SHARDS: usize = 64;
const MAX_UDP_DATAGRAM_BYTES: usize = 65_507;
const DEFAULT_MAX_NAT_SESSIONS: usize = 65_536;
const EVICTION_INTERVAL: Duration = Duration::from_secs(5);

struct NatSession {
    backend_sock: Arc<UdpSocket>,
    last_active_ms: Arc<AtomicU64>,
    idle_ms: u64,
    reply_task: JoinHandle<()>,
}

impl Drop for NatSession {
    fn drop(&mut self) {
        self.reply_task.abort();
    }
}

#[derive(Default)]
struct NatShard {
    entries: Mutex<HashMap<SocketAddr, NatSession>>,
}

struct NatTable {
    shards: Vec<NatShard>,
    total: AtomicUsize,
    max_sessions: usize,
}

impl NatTable {
    fn new(max_sessions: usize) -> Self {
        let mut shards = Vec::with_capacity(NAT_SHARDS);
        for _ in 0..NAT_SHARDS {
            shards.push(NatShard::default());
        }
        Self {
            shards,
            total: AtomicUsize::new(0),
            max_sessions: max_sessions.max(1),
        }
    }

    fn shard_index(client: SocketAddr) -> usize {
        let mut hasher = DefaultHasher::new();
        client.hash(&mut hasher);
        usize::try_from(hasher.finish()).unwrap_or(0) & (NAT_SHARDS - 1)
    }

    fn get_and_touch(&self, client: SocketAddr, now_ms: u64) -> Option<Arc<UdpSocket>> {
        let shard = &self.shards[Self::shard_index(client)];
        let guard = shard.entries.lock();
        guard.get(&client).map(|sess| {
            sess.last_active_ms.store(now_ms, Ordering::Relaxed);
            Arc::clone(&sess.backend_sock)
        })
    }

    fn insert(
        &self,
        client: SocketAddr,
        backend_sock: Arc<UdpSocket>,
        last_active_ms: Arc<AtomicU64>,
        idle_ms: u64,
        reply_task: JoinHandle<()>,
    ) -> bool {
        let shard = &self.shards[Self::shard_index(client)];
        let mut guard = shard.entries.lock();
        if guard.contains_key(&client) {
            reply_task.abort();
            return true;
        }
        if self.total.load(Ordering::Relaxed) >= self.max_sessions {
            reply_task.abort();
            return false;
        }
        guard.insert(
            client,
            NatSession {
                backend_sock,
                last_active_ms,
                idle_ms,
                reply_task,
            },
        );
        self.total.fetch_add(1, Ordering::Relaxed);
        true
    }

    fn evict_expired(&self, now_ms: u64) {
        let mut removed = 0usize;
        for shard in &self.shards {
            let mut guard = shard.entries.lock();
            let before = guard.len();
            guard.retain(|_, sess| {
                now_ms.saturating_sub(sess.last_active_ms.load(Ordering::Relaxed)) < sess.idle_ms
            });
            removed += before.saturating_sub(guard.len());
        }
        if removed > 0 {
            self.total.fetch_sub(removed, Ordering::Relaxed);
        }
    }

    fn clear(&self) {
        for shard in &self.shards {
            shard.entries.lock().clear();
        }
        self.total.store(0, Ordering::Relaxed);
    }
}

fn now_unix_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX))
}

/// Serves a `UDPRoute` socket shard until `shutdown` becomes `true`, forwarding datagrams to
/// selected upstream endpoints and relaying responses back via a bounded 64-shard NAT table.
pub async fn serve_udp_listener(
    socket: Arc<UdpSocket>,
    declared_port: u16,
    l4_routes: Arc<ArcSwap<L4RouteTable>>,
    upstreams: Arc<UpstreamPoolManager>,
    mut shutdown: watch::Receiver<bool>,
) {
    let local_port = socket.local_addr().map_or(0, |a| a.port());
    let nat = Arc::new(NatTable::new(DEFAULT_MAX_NAT_SESSIONS));
    let mut buf = vec![0u8; MAX_UDP_DATAGRAM_BYTES];
    let mut evict_ticker = tokio::time::interval(EVICTION_INTERVAL);
    evict_ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);

    loop {
        if *shutdown.borrow() {
            break;
        }
        tokio::select! {
            recv = socket.recv_from(&mut buf) => {
                let Ok((n, client_addr)) = recv else {
                    continue;
                };
                let now_ms = now_unix_ms();
                let l4_snap = l4_routes.load();
                let route_port = if declared_port != 0 { declared_port } else { local_port };
                let Some(route) = l4_snap
                    .match_udp(route_port)
                    .or_else(|| l4_snap.match_udp(local_port))
                    .or_else(|| (declared_port == 0).then(|| l4_snap.match_udp(0)).flatten())
                else {
                    continue;
                };
                if !route.acl.is_allowed(client_addr.ip()) {
                    continue;
                }
                let sock = if let Some(existing) = nat.get_and_touch(client_addr, now_ms) {
                    existing
                } else {
                    let Some(backend_ref) = select_weighted_backend(&route.backends) else {
                        continue;
                    };
                    let Some(pool) = upstreams.get(&backend_ref.pool_id) else {
                        continue;
                    };
                    let Some(target_addr_str) = pool.select_endpoint_addr(&client_addr.ip().to_string()) else {
                        continue;
                    };
                    let Ok(target_addr) = target_addr_str.parse::<SocketAddr>() else {
                        continue;
                    };
                    let bind_ip = match target_addr.ip() {
                        IpAddr::V4(_) => IpAddr::V4(Ipv4Addr::UNSPECIFIED),
                        IpAddr::V6(_) => IpAddr::V6(Ipv6Addr::UNSPECIFIED),
                    };
                    let Ok(raw_sock) = UdpSocket::bind(SocketAddr::new(bind_ip, 0)).await else {
                        continue;
                    };
                    if raw_sock.connect(target_addr).await.is_err() {
                        continue;
                    }
                    let backend_sock = Arc::new(raw_sock);
                    let last_active = Arc::new(AtomicU64::new(now_ms));
                    let idle_ms = u64::try_from(route.idle_timeout.as_millis()).unwrap_or(60_000).max(1);
                    let reply_sock = Arc::clone(&backend_sock);
                    let front_sock = Arc::clone(&socket);
                    let la = Arc::clone(&last_active);
                    let reply_task = tokio::spawn(async move {
                        let mut rbuf = vec![0u8; MAX_UDP_DATAGRAM_BYTES];
                        while let Ok(rn) = reply_sock.recv(&mut rbuf).await {
                            la.store(now_unix_ms(), Ordering::Relaxed);
                            let _ = front_sock.send_to(&rbuf[..rn], client_addr).await;
                        }
                    });
                    if !nat.insert(client_addr, Arc::clone(&backend_sock), last_active, idle_ms, reply_task) {
                        continue;
                    }
                    backend_sock
                };
                let _ = sock.send(&buf[..n]).await;
            }
            _ = evict_ticker.tick() => {
                nat.evict_expired(now_unix_ms());
            }
            changed = shutdown.changed() => {
                if changed.is_err() || *shutdown.borrow() {
                    break;
                }
            }
        }
    }
    nat.clear();
}
