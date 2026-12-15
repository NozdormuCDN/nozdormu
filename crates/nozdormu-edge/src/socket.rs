//! `socket2` TCP listener helper with `SO_REUSEPORT` support.

use std::net::SocketAddr;

use socket2::{Domain, Protocol, SockAddr, Socket, Type};
use tokio::net::TcpListener;

use crate::error::EdgeError;

/// Creates and binds a non-blocking [`TcpListener`] via `socket2` with `SO_REUSEADDR` and
/// optional `SO_REUSEPORT` (on Unix platforms).
///
/// # Errors
///
/// Returns [`EdgeError::Io`] if socket creation, option setting, binding, or listening fails.
pub fn bind_tcp_listener(addr: SocketAddr, reuse_port: bool) -> Result<TcpListener, EdgeError> {
    let domain = Domain::for_address(addr);
    let socket = Socket::new(domain, Type::STREAM, Some(Protocol::TCP))?;
    socket.set_reuse_address(true)?;
    #[cfg(unix)]
    if reuse_port {
        socket.set_reuse_port(true)?;
    }
    #[cfg(not(unix))]
    let _ = reuse_port;

    socket.set_nonblocking(true)?;
    socket.bind(&SockAddr::from(addr))?;
    socket.listen(1024)?;

    let std_listener: std::net::TcpListener = socket.into();
    Ok(TcpListener::from_std(std_listener)?)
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
    let domain = Domain::for_address(addr);
    let socket = Socket::new(domain, Type::DGRAM, Some(Protocol::UDP))?;
    socket.set_reuse_address(true)?;
    #[cfg(unix)]
    if reuse_port {
        socket.set_reuse_port(true)?;
    }
    #[cfg(not(unix))]
    let _ = reuse_port;

    socket.set_nonblocking(true)?;
    socket.bind(&SockAddr::from(addr))?;
    Ok(socket.into())
}
