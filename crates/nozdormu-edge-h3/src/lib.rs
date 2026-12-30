#![forbid(unsafe_code)]
//! Native UDP HTTP/3 ingress for `nozdormu-edge` built on `quinn` (`rustls-aws-lc-rs`),
//! `h3-quinn`, and `h3`.
//!
//! - Shares [`TlsIngressState`](nozdormu_edge_tls::TlsIngressState) / [`SniCertRouter`](nozdormu_edge_tls::SniCertRouter)
//!   so hot-reloaded certificates take effect immediately on new QUIC handshakes.
//! - Adapts HTTP/3 request streams directly into [`ProxyPipeline::handle`](nozdormu_edge_proxy::ProxyPipeline::handle)
//!   with zero-copy `Bytes` streaming and graceful connection draining.

mod congestion;
mod error;
mod fast_reactor;
#[cfg(unix)]
pub mod generation;
mod qpack_fast;
mod server;
mod tls;

pub use congestion::{
    DEFAULT_H3_MAX_WINDOW_BYTES, H3CongestionAlgo, H3TransportOptions, MAX_H3_MAX_WINDOW_BYTES,
    ProbConfig, ProbController, build_controller_factory,
};
pub use error::H3Error;
pub use fast_reactor::{
    BoundH3FastEndpoint, H3FastShardBalancer, H3OptimalEndpoint, HandedOffH3Initial,
    bind_h3_optimal_with_router, serve_h3_optimal_endpoint, serve_h3_optimal_endpoint_balanced,
};
pub use server::{
    bind_h3_endpoint, bind_h3_endpoint_with_options, bind_h3_endpoint_with_pqc,
    bind_h3_endpoint_with_router, serve_h3_endpoint,
};
pub use tls::{
    build_quic_server_config, build_quic_server_config_with_options,
    build_quic_server_config_with_pqc, build_quic_server_config_with_router,
};
