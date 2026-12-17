#![forbid(unsafe_code)]
//! Cluster-mode `DNS` agent for `nozdormu-dns`:
//! - Cold join enrollment (`POST /hub/v1/enroll`) with `0o600` credential persistence
//! - Outbound `PQC` `mTLS` `HTTP/2` `WatchHub` client (`POST /hub/v1/dns-stream`) with
//!   `RenewNodeCert` rotation
//! - Offline `ML-KEM-1024` + `HKDF-SHA384` + `AES-256-GCM` (`aws-lc-rs`) `NOZDNSS1` snapshot
//!   persistence (`dns_snapshot.enc` + `NOZKEMK1` `dns_snapshot.key`)

mod agent;
mod applier;
mod config;
mod error;
mod identity;
mod snapshot;

pub use agent::{DnsAgent, DnsAgentHandle, DnsAgentStatus};
pub use applier::DnsStateApplier;
pub use config::DnsAgentConfig;
pub use error::AgentError;
pub use identity::{NodeIdentity, NodeIdentityStore, enroll_via_https, ensure_node_identity};
pub use snapshot::{
    DNS_SNAPSHOT_MAGIC_V1, DNS_SNAPSHOT_MAGIC_V2, DnsSnapshotCipher, KEM_KEY_V1_LEN, KEY_MAGIC_V1,
    PersistCutpoint,
};
