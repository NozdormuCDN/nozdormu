#![forbid(unsafe_code)]
//! Upstream connection pooling, load balancing, health probing, passive circuit breaking, and
//! origin SNI / mTLS support for `nozdormu-edge`.

mod body;
mod circuit_breaker;
mod direct_h1;
mod error;
mod h3_pool;
mod lb;
mod manager;
mod mesh_hook;
mod pool;
mod prober;
mod tls;
mod tuning;

pub use body::{BoxBody, EdgeBody, empty_body, full_body};
pub use direct_h1::{
    DEFAULT_MAX_CONN_BODY_BYTES, DEFAULT_MAX_CONNS_PER_ENDPOINT, DirectH1Lease, DirectH1PoolLimits,
    bump_endpoint_gc_epoch, clear_thread_local_h1_pool, current_endpoint_gc_epoch,
    fuzz_direct_h1_response_and_chunks, sweep_dead_local_h1_endpoints,
};
pub use error::UpstreamError;
pub use h3_pool::{DEFAULT_AUTO_H3_COOLDOWN, DEFAULT_AUTO_H3_PROBE_TIMEOUT};
pub use manager::{UpstreamPoolManager, is_mesh_direct_only, with_mesh_direct_only};
pub use mesh_hook::{
    BoxMeshFuture, MeshL4DialOutcome, MeshL4Io, MeshL4Stream, MeshL7DispatchOutcome,
    MeshRelayClient, MeshTerminalL7Handler, MeshUdpFlow, MeshUdpSocket, OriginLegSnapshot,
    infer_l7_route_color,
};
pub use pool::{SendOptions, UpstreamPool, UpstreamResponse};
pub use prober::spawn_health_prober;
pub use tls::OriginDeployment;
pub use tuning::{
    DEFAULT_H2_INITIAL_CONNECTION_WINDOW_BYTES, DEFAULT_H2_INITIAL_STREAM_WINDOW_BYTES,
    DEFAULT_TCP_NOTSENT_LOWAT_BYTES, H2WindowTuning, IngressTransportTuning,
    MAX_UDP_SOCKET_BUF_BYTES, MIN_UDP_SOCKET_BUF_BYTES, TcpTransportTuning, apply_tcp_tuning,
    enable_listener_nodelay, tune_udp_socket_buffers,
};
