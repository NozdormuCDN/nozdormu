#![forbid(unsafe_code)]
//! Upstream connection pooling, load balancing, health probing, passive circuit breaking, and
//! origin SNI / mTLS support for `nozdormu-edge`.

mod body;
mod circuit_breaker;
mod error;
mod lb;
mod manager;
mod pool;
mod prober;

pub use body::{BoxBody, empty_body, full_body};
pub use error::UpstreamError;
pub use manager::UpstreamPoolManager;
pub use pool::{SendOptions, UpstreamPool, UpstreamResponse};
pub use prober::spawn_health_prober;
