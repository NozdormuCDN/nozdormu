//! Multi-worker `SO_REUSEPORT` `UDP` listener with `EDNS0` `max_bytes` negotiation and `RRL`.

use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::Ordering;

use nozdormu_dns_gslb::{AuthoritativeEngine, QueryContext};
use nozdormu_dns_wire::{DnsHeader, DnsMessage, RCode, decode_message, encode_message};
use socket2::{Domain, Protocol, SockAddr, Socket, Type};
use tokio::net::UdpSocket;
use tokio::sync::watch;
use tokio::task::JoinHandle;
use tracing::{debug, warn};

use crate::drain::DrainTracker;
use crate::error::ServerError;
use crate::metrics::ServerMetrics;
use crate::rrl::{RrlDecision, ShardedRrlLimiter, build_slip_response};

const MAX_UDP_RECV_BUF: usize = 4096;

pub(crate) struct BoundUdpGroup {
    pub(crate) public_addrs: Vec<SocketAddr>,
    pub(crate) sockets: Vec<UdpSocket>,
}

pub(crate) fn bind_udp_workers(
    addrs: &[SocketAddr],
    workers: usize,
) -> Result<BoundUdpGroup, ServerError> {
    let mut public_addrs = Vec::with_capacity(addrs.len());
    let mut sockets = Vec::with_capacity(addrs.len() * workers);

    for &addr in addrs {
        let first_std = bind_single_reuseport_udp(addr)?;
        let actual_addr = first_std.local_addr().map_err(|source| ServerError::Io {
            context: "query bound UDP local_addr",
            source,
        })?;
        public_addrs.push(actual_addr);
        sockets.push(
            UdpSocket::from_std(first_std).map_err(|source| ServerError::Io {
                context: "convert std UdpSocket to tokio UdpSocket",
                source,
            })?,
        );

        for _ in 1..workers {
            let std_sock = bind_single_reuseport_udp(actual_addr)?;
            sockets.push(
                UdpSocket::from_std(std_sock).map_err(|source| ServerError::Io {
                    context: "convert worker std UdpSocket to tokio UdpSocket",
                    source,
                })?,
            );
        }
    }

    Ok(BoundUdpGroup {
        public_addrs,
        sockets,
    })
}

fn bind_single_reuseport_udp(addr: SocketAddr) -> Result<std::net::UdpSocket, ServerError> {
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

pub(crate) fn spawn_udp_worker(
    socket: UdpSocket,
    engine: Arc<AuthoritativeEngine>,
    rrl: Arc<ShardedRrlLimiter>,
    metrics: Arc<ServerMetrics>,
    drain: Arc<DrainTracker>,
    mut shutdown: watch::Receiver<bool>,
) -> JoinHandle<()> {
    tokio::spawn(async move {
        let mut buf = vec![0u8; MAX_UDP_RECV_BUF];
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
                recv = socket.recv_from(&mut buf) => {
                    match recv {
                        Ok((len, peer_addr)) => {
                            let _guard = drain.enter();
                            handle_udp_packet(
                                &socket,
                                &buf[..len],
                                peer_addr,
                                &engine,
                                &rrl,
                                &metrics,
                            )
                            .await;
                        }
                        Err(err) => {
                            if *shutdown.borrow() {
                                break;
                            }
                            warn!(error = %err, "UDP recv_from error");
                        }
                    }
                }
            }
        }
    })
}

async fn handle_udp_packet(
    socket: &UdpSocket,
    packet: &[u8],
    peer_addr: SocketAddr,
    engine: &AuthoritativeEngine,
    rrl: &ShardedRrlLimiter,
    metrics: &ServerMetrics,
) {
    metrics.udp_queries_total.fetch_add(1, Ordering::Relaxed);

    let query = match decode_message(packet) {
        Ok(msg) => msg,
        Err(err) => {
            metrics
                .malformed_packets_total
                .fetch_add(1, Ordering::Relaxed);
            debug!(error = %err, %peer_addr, "malformed UDP DNS packet");
            if let Ok(hdr) = DnsHeader::decode(packet)
                && !hdr.qr
            {
                let formerr = build_formerr_from_header(hdr);
                if let Ok(wire) = encode_message(&formerr, 512) {
                    metrics
                        .formerr_responses_total
                        .fetch_add(1, Ordering::Relaxed);
                    let _ = socket.send_to(&wire, peer_addr).await;
                }
            }
            return;
        }
    };

    // Ignore inbound DNS responses to avoid amplification/reflection loops.
    if query.header.qr {
        return;
    }

    let max_bytes = query.edns.as_ref().map_or(512, |opt| {
        usize::from(opt.udp_payload_size.clamp(512, 1232))
    });

    if rrl.is_enabled()
        && let Some(question) = query.questions.first()
    {
        match rrl.check(peer_addr.ip(), &question.name, question.qtype) {
            RrlDecision::Allow => {}
            RrlDecision::Drop => return,
            RrlDecision::Slip => {
                let aa = engine
                    .snapshot()
                    .find_zone(&question.name.to_canonical())
                    .is_some();
                let slip = build_slip_response(&query, aa);
                if let Ok(wire) = encode_message(&slip, max_bytes) {
                    let _ = socket.send_to(&wire, peer_addr).await;
                }
                return;
            }
        }
    }

    let response = engine.resolve(&query, QueryContext::new(peer_addr.ip()));
    match encode_message(&response, max_bytes) {
        Ok(wire) => {
            if let Err(err) = socket.send_to(&wire, peer_addr).await {
                debug!(error = %err, %peer_addr, "UDP send_to failed");
            }
        }
        Err(err) => {
            debug!(error = %err, %peer_addr, max_bytes, "failed to encode UDP DNS response");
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
