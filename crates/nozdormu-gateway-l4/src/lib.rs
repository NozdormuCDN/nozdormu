#![forbid(unsafe_code)]
//! L4 TCP/TLS SNI passthrough/UDP proxying, PROXY Protocol v1/v2, pure-safe-Rust TLS
//! `ClientHello` peeking, and dynamic [`ListenerManager`] for `nozdormu-edge`.

mod client_hello;
mod error;
mod listener_manager;
mod prefixed_io;
mod proxy_protocol;
mod router;
mod tcp_tls;
mod udp;

pub use client_hello::{
    DEFAULT_CLIENT_HELLO_MAX_BYTES, DEFAULT_CLIENT_HELLO_TIMEOUT, PeekedClientHello,
    peek_client_hello,
};
pub use error::L4Error;
pub use listener_manager::{ListenerManager, ListenerReconcileStats};
pub use prefixed_io::PrefixedIo;
pub use proxy_protocol::{
    PROXY_V2_SIGNATURE, ProxyHeaderInfo, encode_proxy_protocol_v2, parse_inbound_proxy_protocol,
};
pub use router::{
    CompiledL4Route, ConnLimitExceeded, ConnPermit, L4RouteTable, PerIpConnLimiter,
    compile_trusted_proxy_acl,
};
pub use tcp_tls::{
    L4ListenerDeps, ListenerRuntimeConfig, relay_bidirectional_half_close,
    serve_http_gateway_listener, serve_tcp_listener, serve_tls_or_https_listener,
};
pub use udp::serve_udp_listener;
