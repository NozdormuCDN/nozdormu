#![forbid(unsafe_code)]
//! `WatchHub` control-plane hub for edge node enrollment, mTLS HTTP/2 configuration sync,
//! distributed ACME challenges, node certificate rotation, and edge telemetry ingestion.

pub mod config;
#[cfg(feature = "embedded-dns")]
pub mod embedded_dns;
pub mod error;
pub mod hub;
pub mod server;

pub use config::{ChallengeQuorumPolicy, HubServerConfig, HubTlsIdentity, WatchHubConfig};
#[cfg(feature = "embedded-dns")]
pub use embedded_dns::{EmbeddedDnsHandle, EmbeddedDnsService, EmbeddedDnsServiceConfig};
pub use error::HubError;
pub use hub::{DnsSyncSink, NodeSiteMetrics, RevisionWatcherHandle, StoredWafAuditEvent, WatchHub};
pub use server::{HubServer, HubServerHandle, HubTls};
