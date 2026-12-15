#![forbid(unsafe_code)]
//! Multi-protocol authoritative `DNS` server (`UDP` `SO_REUSEPORT` + sharded `RRL`, `TCP`,
//! `PQC` `DoT`, `PQC` `DoH` `RFC 8484`, and `Prometheus` `/metrics` + `/healthz`).

pub mod admin;
pub mod config;
pub mod doh;
pub mod dot;
pub mod drain;
pub mod error;
pub mod metrics;
pub mod rrl;
pub mod server;
pub mod stream;
pub mod tcp;
pub mod tls;
pub mod udp;

pub use config::{DEFAULT_DOH_MAX_BODY_BYTES, DnsServerConfig};
pub use error::ServerError;
pub use metrics::{ServerMetrics, ServerMetricsSnapshot, render_prometheus_metrics};
pub use rrl::{RRL_SHARDS, RrlConfig, RrlDecision, ShardedRrlLimiter, build_slip_response};
pub use server::{DnsServer, DnsServerHandle, DrainReport};
pub use tls::{
    HotReloadableCertResolver, TlsIdentityConfig, TlsKeySource, build_server_tls_config,
};
