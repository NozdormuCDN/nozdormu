//! Errors returned by `nozdormu-gateway-l4`.

use std::net::SocketAddr;

use thiserror::Error;

/// Error produced by L4 proxy protocol parsing, `ClientHello` peeking, routing, or listener
/// reconciliation.
#[derive(Debug, Error)]
pub enum L4Error {
    /// Failed to bind or configure a listener socket.
    #[error("listener bind error at {addr}: {source}")]
    Bind {
        /// Target socket address.
        addr: SocketAddr,
        /// Underlying I/O error.
        source: std::io::Error,
    },

    /// Invalid listener bind address in [`GatewaySnapshot`](nozdormu_gateway_ir::GatewaySnapshot).
    #[error("invalid listener bind address `{bind_addr}:{port}`: {reason}")]
    InvalidBindAddr {
        /// Raw bind address string.
        bind_addr: String,
        /// Target port.
        port: u16,
        /// Validation reason.
        reason: String,
    },

    /// Invalid CIDR entry in listener or route ACL.
    #[error("invalid CIDR ACL: {0}")]
    Rules(#[from] nozdormu_edge_rules::RulesError),

    /// Malformed or oversized inbound PROXY Protocol v1/v2 header.
    #[error("invalid PROXY protocol header: {0}")]
    ProxyProtocol(String),

    /// Peer IP is not in `trusted_proxy_cidrs`.
    #[error("untrusted PROXY protocol peer {0}")]
    UntrustedProxyPeer(SocketAddr),

    /// Malformed, truncated, oversized, or timed-out TLS `ClientHello`.
    #[error("invalid TLS ClientHello: {0}")]
    ClientHello(String),

    /// HTTP/3 endpoint initialization error.
    #[error("HTTP/3 bind error: {0}")]
    H3(#[from] nozdormu_edge_h3::H3Error),

    /// I/O error during peeking or relaying.
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),

    /// Operation timed out.
    #[error("L4 handshake or header read timed out")]
    Timeout,
}
