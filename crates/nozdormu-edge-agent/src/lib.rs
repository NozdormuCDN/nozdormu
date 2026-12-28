#![forbid(unsafe_code)]
//! Cluster-mode edge agent for `nozdormu-edge`:
//! - Cold join enrollment (`POST /hub/v1/enroll`) with `0o600` key persistence
//! - Outbound post-quantum mTLS HTTP/2 `WatchHub` client (`POST /hub/v1/stream`) with `RenewNodeCert` rotation
//! - Local `ML-KEM-1024` + `HKDF-SHA384` + `AES-256-GCM` (`aws-lc-rs`) `snapshot.enc` + `snapshot.key` offline autonomy
//! - Lock-free Prometheus `/metrics`, bounded JSON-lines Access Log writer, and OCSF batching
//! - Control-plane HTTP-01 fallback client for distributed ACME issuance

mod access_log;
mod admin;
mod agent;
mod applier;
mod config;
mod error;
mod http01_fallback;
mod identity;
mod metrics;
mod snapshot;

pub use access_log::{AccessLogEntry, AccessLogHandle, AccessLogWriter};
pub use admin::{AdminServerHandle, AgentStatus, spawn_admin_server};
pub use agent::{EdgeAgent, EdgeAgentHandle};
pub use applier::{ClusterStateApplier, ForwardExecutionWitness};
pub use config::{
    AccessLogConfig, AccessLogFormat, AccessLogSink, AdminServerConfig, AgentConfig,
    EdgeMeshAgentBridge,
};
pub use error::AgentError;
pub use http01_fallback::HubHttp01FallbackClient;
pub use identity::{NodeIdentity, NodeIdentityStore, enroll_via_https, ensure_node_identity};
pub use metrics::{EdgeTelemetrySink, MetricsRegistry, SiteCounters};
pub use snapshot::{PersistCutpoint, SnapshotCipher};
