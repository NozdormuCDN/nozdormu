#![forbid(unsafe_code)]
//! Multi-protocol authoritative `DNS` server (`UDP` `SO_REUSEPORT` `recvmmsg`/`sendmmsg` +
//! 4-way `O(1)` sharded `RRL` + `RFC 9018` `DNS` Cookies, `TCP`, `PQC` `DoT`, `PQC` `DoH` `RFC 8484`,
//! and `Prometheus` `/metrics` + `/healthz`).

pub mod admin;
pub mod cache;
pub mod config;
pub mod cookie;
pub mod doh;
pub mod dot;
pub mod drain;
pub mod error;
pub mod forward;
pub mod metrics;
pub mod rrl;
pub mod server;
pub mod stream;
pub mod tcp;
pub mod tls;
pub mod udp;

pub use cache::ShardedForwardCache;
pub use config::{DEFAULT_DOH_MAX_BODY_BYTES, DEFAULT_UDP_SOCKET_BUFFER_BYTES, DnsServerConfig};
pub use cookie::{
    CookieEvaluation, DnsCookieConfig, DnsCookieEngine, compute_rfc9018_server_cookie, siphash24,
};
pub use error::ServerError;
pub use forward::{
    DEFAULT_FORWARD_CACHE_MAX_ENTRIES, DEFAULT_FORWARD_MAX_INFLIGHT, ForwardConfig, ForwardMetrics,
    ForwardMetricsSnapshot, UpstreamForwarder, UpstreamProtocol, UpstreamTarget, parse_resolv_conf,
};
pub use metrics::{ServerMetrics, ServerMetricsSnapshot, render_prometheus_metrics};
pub use rrl::{
    RRL_SHARDS, RrlConfig, RrlDecision, RrlTarget, ShardedRrlLimiter, build_slip_response,
};
pub use server::{DnsServer, DnsServerHandle, DrainReport};
pub use tls::{
    HotReloadableCertResolver, TlsIdentityConfig, TlsKeySource, build_server_tls_config,
};
