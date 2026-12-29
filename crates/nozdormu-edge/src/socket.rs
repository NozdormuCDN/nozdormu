//! `socket2` TCP listener helper with `SO_REUSEPORT` support.

use std::net::SocketAddr;

use socket2::{Domain, Protocol, SockAddr, Socket, Type};
use tokio::net::TcpListener;

use crate::error::EdgeError;

/// Creates and binds a non-blocking [`std::net::TcpListener`] via `socket2` with `SO_REUSEADDR`
/// and optional `SO_REUSEPORT` (on Unix platforms), ready to register on any Tokio runtime.
///
/// # Errors
///
/// Returns [`EdgeError::Io`] if socket creation, option setting, binding, or listening fails.
pub fn bind_std_tcp_listener(
    addr: SocketAddr,
    reuse_port: bool,
) -> Result<std::net::TcpListener, EdgeError> {
    let domain = Domain::for_address(addr);
    let socket = Socket::new(domain, Type::STREAM, Some(Protocol::TCP))?;
    if addr.is_ipv6() && addr.ip().is_unspecified() {
        let _ = socket.set_only_v6(false);
    }
    socket.set_reuse_address(true)?;
    #[cfg(unix)]
    if reuse_port {
        socket.set_reuse_port(true)?;
    }
    #[cfg(not(unix))]
    let _ = reuse_port;

    socket.set_nonblocking(true)?;
    socket.bind(&SockAddr::from(addr))?;
    socket.listen(4096)?;

    Ok(socket.into())
}

/// Creates and binds a non-blocking [`TcpListener`] via `socket2` with `SO_REUSEADDR` and
/// optional `SO_REUSEPORT` (on Unix platforms).
///
/// # Errors
///
/// Returns [`EdgeError::Io`] if socket creation, option setting, binding, or listening fails.
pub fn bind_tcp_listener(addr: SocketAddr, reuse_port: bool) -> Result<TcpListener, EdgeError> {
    Ok(TcpListener::from_std(bind_std_tcp_listener(
        addr, reuse_port,
    )?)?)
}

/// Creates and binds a non-blocking [`std::net::UdpSocket`] via `socket2` with `SO_REUSEADDR` and
/// optional `SO_REUSEPORT` (on Unix platforms) for QUIC/HTTP/3 ingress.
///
/// # Errors
///
/// Returns [`EdgeError::Io`] if socket creation, option setting, or binding fails.
pub fn bind_udp_socket(
    addr: SocketAddr,
    reuse_port: bool,
) -> Result<std::net::UdpSocket, EdgeError> {
    bind_udp_socket_with_buf(addr, reuse_port, None)
}

/// Creates and binds a non-blocking [`std::net::UdpSocket`] with optional high-BDP
/// `SO_RCVBUF`/`SO_SNDBUF` sizing bounded to `[1, 16] MiB`.
///
/// # Errors
///
/// Returns [`EdgeError::Io`] if socket creation, option setting, or binding fails.
pub fn bind_udp_socket_with_buf(
    addr: SocketAddr,
    reuse_port: bool,
    max_window_bytes: Option<u64>,
) -> Result<std::net::UdpSocket, EdgeError> {
    let domain = Domain::for_address(addr);
    let socket = Socket::new(domain, Type::DGRAM, Some(Protocol::UDP))?;
    if addr.is_ipv6() && addr.ip().is_unspecified() {
        let _ = socket.set_only_v6(false);
    }
    socket.set_reuse_address(true)?;
    #[cfg(unix)]
    if reuse_port {
        socket.set_reuse_port(true)?;
    }
    #[cfg(not(unix))]
    let _ = reuse_port;
    if let Some(max_win) = max_window_bytes {
        nozdormu_edge_upstream::tune_udp_socket_buffers(&socket, max_win);
    }

    socket.set_nonblocking(true)?;
    socket.bind(&SockAddr::from(addr))?;
    Ok(socket.into())
}
