//! Transport-agnostic mesh relay abstractions injected into [`UpstreamPoolManager`](crate::UpstreamPoolManager)
//! without introducing circular crate dependencies between `nozdormu-edge-upstream` and
//! `nozdormu-mesh-te`.

use std::fmt::Debug;
use std::future::Future;
use std::io;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::Duration;

use http::Request;
use nozdormu_proto::{MeshRouteColor, UpstreamPoolId};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::net::TcpStream;

use crate::body::BoxBody;
use crate::error::UpstreamError;
use crate::pool::{SendOptions, UpstreamResponse};

/// Aggregated direct origin-pool health and congestion snapshot exported to `nozdormu-mesh-te`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OriginLegSnapshot {
    /// Upstream pool identifier.
    pub pool_id: UpstreamPoolId,
    /// `true` when at least one endpoint in the pool is healthy and closed-circuit.
    pub healthy: bool,
    /// Minimum/average passive TTFB EWMA across healthy endpoints (`µs`).
    pub ttfb_ewma_us: u32,
    /// Estimated reverse goodput in kbps (`0` if unknown).
    pub rev_goodput_kbps: u32,
    /// Recent origin error rate in basis points (`0..=10_000`).
    pub error_rate_bps: u16,
    /// Latest `windlord` `Q0.16` congestion probability observed on H3 upstream connections.
    pub windlord_q_ema_u16: u16,
    /// Cumulative payload bytes received across all endpoints in this pool.
    pub rx_bytes_total: u64,
}

/// Boxed bidirectional L4 stream returned by a mesh relay (preserves TCP half-close via `poll_shutdown`).
pub trait MeshL4Io: AsyncRead + AsyncWrite + Unpin + Send + 'static {}

impl<T: AsyncRead + AsyncWrite + Unpin + Send + 'static> MeshL4Io for T {}

/// Unified L4 TCP/TLS stream: either a direct socket or a QUIC-relayed bidirectional stream.
pub enum MeshL4Stream {
    /// Direct TCP connection to the local upstream pool endpoint.
    Direct(TcpStream),
    /// Relayed QUIC bidirectional stream through one or more mesh `PoPs`.
    Relayed(Box<dyn MeshL4Io>),
}

impl std::fmt::Debug for MeshL4Stream {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Direct(s) => f.debug_tuple("MeshL4Stream::Direct").field(s).finish(),
            Self::Relayed(_) => f.write_str("MeshL4Stream::Relayed(...)"),
        }
    }
}

impl AsyncRead for MeshL4Stream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        match &mut *self {
            Self::Direct(stream) => Pin::new(stream).poll_read(cx, buf),
            Self::Relayed(stream) => Pin::new(stream.as_mut()).poll_read(cx, buf),
        }
    }
}

impl AsyncWrite for MeshL4Stream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        match &mut *self {
            Self::Direct(stream) => Pin::new(stream).poll_write(cx, buf),
            Self::Relayed(stream) => Pin::new(stream.as_mut()).poll_write(cx, buf),
        }
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match &mut *self {
            Self::Direct(stream) => Pin::new(stream).poll_flush(cx),
            Self::Relayed(stream) => Pin::new(stream.as_mut()).poll_flush(cx),
        }
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match &mut *self {
            Self::Direct(stream) => Pin::new(stream).poll_shutdown(cx),
            Self::Relayed(stream) => Pin::new(stream.as_mut()).poll_shutdown(cx),
        }
    }
}

/// Abstract bidirectional UDP flow carried over QUIC RFC 9221 datagrams (with stream fallback).
pub trait MeshUdpFlow: Send + Sync + Debug {
    /// Sends one UDP payload through the relayed flow.
    fn send_packet<'a>(
        &'a self,
        payload: &'a [u8],
    ) -> Pin<Box<dyn Future<Output = io::Result<usize>> + Send + 'a>>;

    /// Receives one UDP payload from the relayed flow into `buf`.
    fn recv_packet<'a>(
        &'a self,
        buf: &'a mut [u8],
    ) -> Pin<Box<dyn Future<Output = io::Result<usize>> + Send + 'a>>;
}

/// Unified L4 UDP socket handle: either a direct connected `UdpSocket` or a QUIC-relayed flow.
#[derive(Debug)]
pub enum MeshUdpSocket {
    /// Direct connected kernel UDP socket.
    Direct(Arc<tokio::net::UdpSocket>),
    /// Relayed UDP flow over QUIC datagrams / fallback stream.
    Relayed(Arc<dyn MeshUdpFlow>),
}

impl MeshUdpSocket {
    /// Sends a single UDP datagram payload.
    ///
    /// # Errors
    ///
    /// Returns an `io::Error` if the underlying socket or relay flow fails.
    pub async fn send(&self, payload: &[u8]) -> io::Result<usize> {
        match self {
            Self::Direct(sock) => sock.send(payload).await,
            Self::Relayed(flow) => flow.send_packet(payload).await,
        }
    }

    /// Receives a single UDP datagram payload into `buf`.
    ///
    /// # Errors
    ///
    /// Returns an `io::Error` if the underlying socket or relay flow fails or closes.
    pub async fn recv(&self, buf: &mut [u8]) -> io::Result<usize> {
        match self {
            Self::Direct(sock) => sock.recv(buf).await,
            Self::Relayed(flow) => flow.recv_packet(buf).await,
        }
    }
}

/// Outcome returned by [`MeshRelayClient::try_send_l7`].
#[derive(Debug)]
pub enum MeshL7DispatchOutcome {
    /// No relay path enforced for this `(pool_id, color)`; caller should dispatch directly.
    Bypass(Request<BoxBody>),
    /// Request was served successfully via one or more mesh relay `PoPs`.
    Relayed(UpstreamResponse),
    /// Relay path failed before consuming the body; caller falls back directly with `req`.
    Fallback {
        /// Untouched original request for seamless direct fallback.
        req: Request<BoxBody>,
        /// Underlying relay error for logging/telemetry.
        error: UpstreamError,
    },
    /// Relay failed after consuming the request body; caller surfaces the error.
    Failed(UpstreamError),
}

/// Boxed future helper type alias.
pub type BoxMeshFuture<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;
/// Outcome of dialing a relayed L4 TCP/TLS stream.
pub type MeshL4DialOutcome = Option<Result<(Box<dyn MeshL4Io>, String), UpstreamError>>;

/// Transport-agnostic client hook invoked by `UpstreamPoolManager` when mesh routing is enforced.
pub trait MeshRelayClient: Send + Sync + Debug {
    /// Attempts to route an L7 HTTP request through the enforced directional mesh path.
    fn try_send_l7<'a>(
        &'a self,
        pool_id: &'a UpstreamPoolId,
        host: &'a str,
        color: MeshRouteColor,
        req: Request<BoxBody>,
        opts: SendOptions,
    ) -> BoxMeshFuture<'a, MeshL7DispatchOutcome>;

    /// Attempts to open a relayed L4 TCP/TLS bidirectional stream.
    ///
    /// Returns `None` if no enforced relay path exists for `pool_id`.
    fn try_dial_l4_tcp<'a>(
        &'a self,
        pool_id: &'a UpstreamPoolId,
        lb_key: &'a str,
        connect_timeout: Option<Duration>,
    ) -> BoxMeshFuture<'a, MeshL4DialOutcome>;

    /// Attempts to open a relayed L4 UDP flow using QUIC datagrams.
    ///
    /// Returns `None` if no enforced relay path exists for `pool_id`.
    fn try_open_l4_udp<'a>(
        &'a self,
        pool_id: &'a UpstreamPoolId,
        lb_key: &'a str,
    ) -> BoxMeshFuture<'a, Option<Result<Arc<dyn MeshUdpFlow>, UpstreamError>>>;
}

/// Terminal exit handler invoked by `nozdormu-mesh-te` when a relayed L7 request reaches its
/// final egress `PoP` (serves L1/L2 cache HITs when matching a cached site, otherwise dispatches
/// directly to the local upstream pool inside a loop-free direct-only task scope).
pub trait MeshTerminalL7Handler: Send + Sync + Debug {
    /// Handles a terminal L7 HTTP request that arrived over the mesh relay.
    fn handle_terminal_l7<'a>(
        &'a self,
        pool_id: &'a UpstreamPoolId,
        host: &'a str,
        req: Request<BoxBody>,
        opts: SendOptions,
    ) -> BoxMeshFuture<'a, Result<http::Response<BoxBody>, UpstreamError>>;
}

/// Infers the directional [`MeshRouteColor`] from an HTTP request method and upgrade flags.
#[must_use]
pub fn infer_l7_route_color(method: &http::Method, force_h1_upgrade: bool) -> MeshRouteColor {
    if force_h1_upgrade {
        MeshRouteColor::Interactive
    } else if matches!(
        *method,
        http::Method::POST | http::Method::PUT | http::Method::PATCH | http::Method::DELETE
    ) {
        MeshRouteColor::Upload
    } else {
        MeshRouteColor::Download
    }
}
