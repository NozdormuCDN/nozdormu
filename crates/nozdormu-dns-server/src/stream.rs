//! Shared `SO_REUSEPORT` `TCP` listener binding and pipelined 2-byte-framed `DNS` stream handler.

use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::Duration;

use bytes::BytesMut;
use nozdormu_dns_gslb::{AuthoritativeEngine, QueryContext};
use nozdormu_dns_wire::{
    DnsHeader, MAX_TCP_FRAME_LEN, decode_message, encode_message, encode_tcp_frame,
};
use socket2::{Domain, Protocol, SockAddr, Socket, Type};
use tokio::io::{AsyncRead, AsyncReadExt as _, AsyncWrite, AsyncWriteExt as _};
use tokio::net::TcpListener;
use tokio::sync::{OwnedSemaphorePermit, watch};
use tracing::debug;

use crate::drain::DrainGuard;
use crate::error::ServerError;
use crate::metrics::ServerMetrics;
use crate::udp::build_formerr_from_header;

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
                &metrics,
                protocol,
                &mut write_buf,
            ) {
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

fn process_single_frame(
    payload: &[u8],
    peer_addr: SocketAddr,
    engine: &AuthoritativeEngine,
    metrics: &ServerMetrics,
    protocol: StreamProtocol,
    write_buf: &mut Vec<u8>,
) -> bool {
    match protocol {
        StreamProtocol::Tcp => {
            metrics.tcp_queries_total.fetch_add(1, Ordering::Relaxed);
        }
        StreamProtocol::Dot => {
            metrics.dot_queries_total.fetch_add(1, Ordering::Relaxed);
        }
    }

    match decode_message(payload) {
        Ok(query) => {
            if query.header.qr {
                return true;
            }
            let response = engine.resolve(&query, QueryContext::new(peer_addr.ip()));
            metrics.observe_query_spike(engine.metrics().queries_total.load(Ordering::Relaxed));
            if let Ok(wire) = encode_message(&response, MAX_TCP_FRAME_LEN)
                && let Ok(framed) = encode_tcp_frame(&wire)
            {
                write_buf.extend_from_slice(&framed);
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
                if let Ok(wire) = encode_message(&formerr, MAX_TCP_FRAME_LEN)
                    && let Ok(framed) = encode_tcp_frame(&wire)
                {
                    metrics
                        .formerr_responses_total
                        .fetch_add(1, Ordering::Relaxed);
                    write_buf.extend_from_slice(&framed);
                }
                return true;
            }
            false
        }
    }
}
