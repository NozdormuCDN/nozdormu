//! Shared `SO_REUSEPORT` `TCP` listener binding and pipelined 2-byte-framed `DNS` stream handler.

use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::{Duration, Instant};

use bytes::BytesMut;
use nozdormu_dns_gslb::{AuthoritativeEngine, ClusterResolution, QueryContext};
use nozdormu_dns_wire::{
    DnsHeader, DnsMessage, FastPacketDisposition, MAX_TCP_FRAME_LEN, RCode, decode_message,
    encode_message_into, inspect_fast_query,
};
use socket2::{Domain, Protocol, SockAddr, Socket, Type};
use tokio::io::{AsyncRead, AsyncReadExt as _, AsyncWrite, AsyncWriteExt as _};
use tokio::net::TcpListener;
use tokio::sync::{OwnedSemaphorePermit, watch};
use tracing::debug;

use crate::diag::{DiagnosticEvent, now_unix_ms};
use crate::drain::DrainGuard;
use crate::error::ServerError;
use crate::forward::UpstreamForwarder;
use crate::metrics::ServerMetrics;
use crate::udp::build_formerr_from_header;

/// Unified 3-tier async resolution: Cluster DNS -> Authoritative/GSLB -> Forwarder/Cache.
#[allow(clippy::too_many_lines)]
pub(crate) async fn resolve_unified_async(
    engine: &AuthoritativeEngine,
    forwarder: Option<&UpstreamForwarder>,
    query: &DnsMessage,
    ctx: QueryContext,
) -> DnsMessage {
    let ra_avail = forwarder.is_some();

    // Tier 1: Kubernetes Cluster DNS, NodeHosts, and reverse PTR.
    let cluster_opt = engine.load_cluster_dns_snapshot().as_ref().clone();
    if let Some(cluster) = cluster_opt {
        match cluster.resolve(query, ra_avail) {
            ClusterResolution::Answered(resp) => {
                engine
                    .metrics()
                    .cluster_queries_total
                    .fetch_add(1, Ordering::Relaxed);
                engine
                    .metrics()
                    .queries_total
                    .fetch_add(1, Ordering::Relaxed);
                if resp.header.rcode == RCode::NxDomain {
                    engine
                        .metrics()
                        .cluster_nxdomain_total
                        .fetch_add(1, Ordering::Relaxed);
                    engine
                        .metrics()
                        .nxdomain_total
                        .fetch_add(1, Ordering::Relaxed);
                }
                return resp;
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
                engine
                    .metrics()
                    .cluster_queries_total
                    .fetch_add(1, Ordering::Relaxed);
                engine
                    .metrics()
                    .queries_total
                    .fetch_add(1, Ordering::Relaxed);
                if let Some(fwd) = forwarder
                    && rd
                {
                    return fwd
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
                }
                return DnsMessage {
                    header: DnsHeader {
                        id: query_id,
                        qr: true,
                        opcode: query.header.opcode,
                        aa: true,
                        tc: false,
                        rd,
                        ra: ra_avail && rd,
                        z: false,
                        ad: false,
                        cd,
                        rcode: RCode::NoError,
                        qd_count: 1,
                        an_count: 1,
                        ns_count: 0,
                        ar_count: u16::from(client_edns.is_some()),
                    },
                    questions: vec![question],
                    answers: vec![cname_record],
                    authorities: Vec::new(),
                    additionals: Vec::new(),
                    edns: client_edns,
                };
            }
            ClusterResolution::Fallthrough => {}
        }
    }

    // Tier 2: Existing Authoritative zones + GSLB + DNSSEC.
    let zone_match = query
        .questions
        .first()
        .is_some_and(|q| engine.load_zone_snapshot().find_zone(&q.name).is_some());
    if zone_match || forwarder.is_none() || !query.header.rd {
        let mut resp = engine.resolve(query, ctx);
        if ra_avail && query.header.rd {
            resp.header.ra = true;
        }
        return resp;
    }

    // Tier 3: Sharded Forward Cache + Singleflight Upstream Forwarder (UDP+TC->TCP / TCP / DoT).
    engine
        .metrics()
        .queries_total
        .fetch_add(1, Ordering::Relaxed);
    if let Some(fwd) = forwarder {
        return fwd.forward_query(query).await;
    }
    engine.resolve(query, ctx)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum StreamProtocol {
    Tcp,
    Dot,
}

pub(crate) fn bind_reuseport_tcp(addr: SocketAddr) -> Result<TcpListener, ServerError> {
    let domain = Domain::for_address(addr);
    let socket = Socket::new(domain, Type::STREAM, Some(Protocol::TCP)).map_err(|source| {
        ServerError::Io {
            context: "create TCP socket",
            source,
        }
    })?;
    socket
        .set_reuse_address(true)
        .map_err(|source| ServerError::Io {
            context: "set SO_REUSEADDR on TCP socket",
            source,
        })?;
    #[cfg(unix)]
    socket
        .set_reuse_port(true)
        .map_err(|source| ServerError::Io {
            context: "set SO_REUSEPORT on TCP socket",
            source,
        })?;
    if addr.is_ipv6() {
        let _ = socket.set_only_v6(true);
    }
    socket
        .set_tcp_nodelay(true)
        .map_err(|source| ServerError::Io {
            context: "set TCP_NODELAY on TCP socket",
            source,
        })?;
    socket
        .set_nonblocking(true)
        .map_err(|source| ServerError::Io {
            context: "set nonblocking on TCP socket",
            source,
        })?;
    socket
        .bind(&SockAddr::from(addr))
        .map_err(|source| ServerError::Io {
            context: "bind TCP socket",
            source,
        })?;
    socket.listen(1024).map_err(|source| ServerError::Io {
        context: "listen on TCP socket",
        source,
    })?;
    let std_listener: std::net::TcpListener = socket.into();
    TcpListener::from_std(std_listener).map_err(|source| ServerError::Io {
        context: "convert std TcpListener to tokio TcpListener",
        source,
    })
}

struct ActiveConnMetricGuard {
    metrics: Arc<ServerMetrics>,
    protocol: StreamProtocol,
}

impl ActiveConnMetricGuard {
    fn new(metrics: Arc<ServerMetrics>, protocol: StreamProtocol) -> Self {
        match protocol {
            StreamProtocol::Tcp => {
                metrics
                    .active_tcp_connections
                    .fetch_add(1, Ordering::Relaxed);
            }
            StreamProtocol::Dot => {
                metrics
                    .active_dot_connections
                    .fetch_add(1, Ordering::Relaxed);
            }
        }
        metrics.observe_conn_change();
        Self { metrics, protocol }
    }
}

impl Drop for ActiveConnMetricGuard {
    fn drop(&mut self) {
        match self.protocol {
            StreamProtocol::Tcp => {
                self.metrics
                    .active_tcp_connections
                    .fetch_sub(1, Ordering::Relaxed);
            }
            StreamProtocol::Dot => {
                self.metrics
                    .active_dot_connections
                    .fetch_sub(1, Ordering::Relaxed);
            }
        }
        self.metrics.observe_conn_change();
    }
}

#[allow(clippy::too_many_arguments)]
pub(crate) async fn serve_dns_stream<S>(
    mut stream: S,
    peer_addr: SocketAddr,
    engine: Arc<AuthoritativeEngine>,
    forwarder: Option<Arc<UpstreamForwarder>>,
    metrics: Arc<ServerMetrics>,
    protocol: StreamProtocol,
    idle_timeout: Duration,
    mut shutdown: watch::Receiver<bool>,
    _permit: OwnedSemaphorePermit,
    _drain_guard: DrainGuard,
) where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let _conn_metric = ActiveConnMetricGuard::new(Arc::clone(&metrics), protocol);
    let mut read_buf = BytesMut::with_capacity(4096);
    let mut write_buf = Vec::with_capacity(4096);
    let mut msg_scratch = Vec::with_capacity(512);
    let mut fast_tx = [0u8; 512];
    let mut chunk = [0u8; 4096];

    loop {
        write_buf.clear();
        let mut saw_invalid_unrecoverable = false;

        while read_buf.len() >= 2 {
            let frame_len = usize::from(u16::from_be_bytes([read_buf[0], read_buf[1]]));
            if read_buf.len() < 2 + frame_len {
                break;
            }
            let _ = read_buf.split_to(2);
            let payload = read_buf.split_to(frame_len);
            if !process_single_frame(
                &payload,
                peer_addr,
                &engine,
                forwarder.as_deref(),
                &metrics,
                protocol,
                &mut write_buf,
                &mut msg_scratch,
                &mut fast_tx,
            )
            .await
            {
                saw_invalid_unrecoverable = true;
            }
        }

        if !write_buf.is_empty() {
            if let Err(err) = stream.write_all(&write_buf).await {
                debug!(error = %err, %peer_addr, "DNS stream write failed");
                break;
            }
            if let Err(err) = stream.flush().await {
                debug!(error = %err, %peer_addr, "DNS stream flush failed");
                break;
            }
        }

        if saw_invalid_unrecoverable {
            break;
        }

        // During graceful drain, close idle connections immediately once no partial frame remains.
        if *shutdown.borrow() && read_buf.is_empty() {
            break;
        }

        let read_res = if read_buf.is_empty() {
            tokio::select! {
                biased;
                changed = shutdown.changed() => {
                    if changed.is_err() || *shutdown.borrow() {
                        break;
                    }
                    continue;
                }
                res = tokio::time::timeout(idle_timeout, stream.read(&mut chunk)) => res,
            }
        } else {
            tokio::time::timeout(idle_timeout, stream.read(&mut chunk)).await
        };

        match read_res {
            Ok(Ok(0)) => break,
            Ok(Ok(n)) => {
                read_buf.extend_from_slice(&chunk[..n]);
            }
            Ok(Err(err)) => {
                debug!(error = %err, %peer_addr, "DNS stream read error");
                break;
            }
            Err(_) => {
                debug!(%peer_addr, "DNS stream idle timeout");
                break;
            }
        }
    }

    let _ = stream.shutdown().await;
}

#[allow(clippy::too_many_arguments, clippy::too_many_lines)]
async fn process_single_frame(
    payload: &[u8],
    peer_addr: SocketAddr,
    engine: &AuthoritativeEngine,
    forwarder: Option<&UpstreamForwarder>,
    metrics: &ServerMetrics,
    protocol: StreamProtocol,
    write_buf: &mut Vec<u8>,
    msg_scratch: &mut Vec<u8>,
    fast_tx: &mut [u8; 512],
) -> bool {
    match protocol {
        StreamProtocol::Tcp => {
            metrics.tcp_queries_total.fetch_add(1, Ordering::Relaxed);
        }
        StreamProtocol::Dot => {
            metrics.dot_queries_total.fetch_add(1, Ordering::Relaxed);
        }
    }

    if let FastPacketDisposition::Fast(fast) = inspect_fast_query(payload)
        && let Some(cluster) = engine.load_cluster_dns_snapshot().as_ref().as_deref()
        && let Some((len, is_nx)) =
            cluster.try_resolve_fast_udp_into(&fast, forwarder.is_some(), 512, fast_tx)
        && let Ok(len_u16) = u16::try_from(len)
    {
        engine
            .metrics()
            .cluster_queries_total
            .fetch_add(1, Ordering::Relaxed);
        let rc = if is_nx {
            engine
                .metrics()
                .cluster_nxdomain_total
                .fetch_add(1, Ordering::Relaxed);
            engine
                .metrics()
                .nxdomain_total
                .fetch_add(1, Ordering::Relaxed);
            RCode::NxDomain
        } else {
            RCode::NoError
        };
        metrics.record_query_outcome(fast.qtype, rc, is_nx, 0);
        let total = engine
            .metrics()
            .queries_total
            .fetch_add(1, Ordering::Relaxed)
            .saturating_add(1);
        metrics.observe_query_spike(total);
        write_buf.extend_from_slice(&len_u16.to_be_bytes());
        write_buf.extend_from_slice(&fast_tx[..len]);
        return true;
    }

    match decode_message(payload) {
        Ok(query) => {
            if query.header.qr {
                return true;
            }
            let t0 = Instant::now();
            let response =
                resolve_unified_async(engine, forwarder, &query, QueryContext::new(peer_addr.ip()))
                    .await;
            let elapsed_us = u64::try_from(t0.elapsed().as_micros()).unwrap_or(u64::MAX);
            if let Some(q) = query.questions.first() {
                metrics.record_query_outcome(
                    q.qtype,
                    response.header.rcode,
                    response.answers.is_empty(),
                    elapsed_us,
                );
                let is_sf = response.header.rcode == RCode::ServFail;
                let is_slow = metrics.diagnostics.is_slow(elapsed_us);
                let is_dbg = metrics.diagnostics.has_debug_domains()
                    && metrics
                        .diagnostics
                        .matches_debug_domain(&q.name.to_string());
                if is_sf || is_slow || is_dbg {
                    let reason = if is_sf {
                        "servfail"
                    } else if is_slow {
                        "slow_query"
                    } else {
                        "debug_domain"
                    };
                    metrics.diagnostics.record_event(DiagnosticEvent {
                        timestamp_unix_ms: now_unix_ms(),
                        client_ip: peer_addr.ip().to_string(),
                        protocol: match protocol {
                            StreamProtocol::Tcp => "tcp",
                            StreamProtocol::Dot => "dot",
                        },
                        qname: q.name.to_string(),
                        qtype: format!("{:?}", q.qtype),
                        tier: "unified",
                        rcode: format!("{:?}", response.header.rcode),
                        upstream: None,
                        elapsed_us,
                        reason: reason.to_owned(),
                    });
                }
            }
            metrics.observe_query_spike(engine.metrics().queries_total.load(Ordering::Relaxed));
            msg_scratch.clear();
            if encode_message_into(&response, MAX_TCP_FRAME_LEN, msg_scratch).is_ok()
                && let Ok(len_u16) = u16::try_from(msg_scratch.len())
            {
                write_buf.extend_from_slice(&len_u16.to_be_bytes());
                write_buf.extend_from_slice(msg_scratch);
            }
            true
        }
        Err(err) => {
            metrics
                .malformed_packets_total
                .fetch_add(1, Ordering::Relaxed);
            debug!(error = %err, %peer_addr, "malformed framed DNS query");
            if let Ok(hdr) = DnsHeader::decode(payload)
                && !hdr.qr
            {
                let formerr = build_formerr_from_header(hdr);
                msg_scratch.clear();
                if encode_message_into(&formerr, MAX_TCP_FRAME_LEN, msg_scratch).is_ok()
                    && let Ok(len_u16) = u16::try_from(msg_scratch.len())
                {
                    metrics
                        .formerr_responses_total
                        .fetch_add(1, Ordering::Relaxed);
                    write_buf.extend_from_slice(&len_u16.to_be_bytes());
                    write_buf.extend_from_slice(msg_scratch);
                }
                return true;
            }
            false
        }
    }
}
