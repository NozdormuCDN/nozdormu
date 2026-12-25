#![forbid(unsafe_code)]
//! Upstream connection pooling, load balancing, health probing, passive circuit breaking, and
//! origin SNI / mTLS support for `nozdormu-edge`.

mod body;
mod circuit_breaker;
mod direct_h1;
mod error;
mod lb;
mod manager;
mod pool;
mod prober;

pub use body::{BoxBody, EdgeBody, empty_body, full_body};
pub use direct_h1::{
    DEFAULT_MAX_CONN_BODY_BYTES, DEFAULT_MAX_CONNS_PER_ENDPOINT, DirectH1Lease, DirectH1PoolLimits,
    bump_endpoint_gc_epoch, clear_thread_local_h1_pool, current_endpoint_gc_epoch,
    fuzz_direct_h1_response_and_chunks, sweep_dead_local_h1_endpoints,
};
pub use error::UpstreamError;
pub use manager::UpstreamPoolManager;
pub use pool::{SendOptions, UpstreamPool, UpstreamResponse};
pub use prober::spawn_health_prober;
