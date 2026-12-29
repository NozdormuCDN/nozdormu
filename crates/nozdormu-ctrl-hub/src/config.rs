//! Explicit configuration types for [`WatchHub`](crate::WatchHub) and [`HubServer`](crate::HubServer).

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

pub use nozdormu_ctrl_pki::ServerIdentity as HubTlsIdentity;

/// Quorum requirement when waiting for edge [`ChallengeAck`](nozdormu_proto::EdgeToCtrlFrame::ChallengeAck)
/// responses from [`WatchHub::broadcast_challenge`](crate::WatchHub::broadcast_challenge).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum ChallengeQuorumPolicy {
    /// Require an `ok: true` ACK from every connected edge node; if `0` nodes are connected,
    /// HTTP-01 falls back to the control-plane responder when enabled, while TLS-ALPN-01 returns
    /// [`crate::HubError::NoConnectedNodes`].
    #[default]
    AllConnectedOrHttp01Fallback,
    /// Require an `ok: true` ACK from every connected edge node, failing if `0` nodes are
    /// connected (even for HTTP-01).
    RequireAllConnected,
    /// Require at least `count` successful edge ACKs (`0` permits zero-node fallback).
    AtLeast(usize),
}

/// Configuration for [`WatchHub`](crate::WatchHub).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WatchHubConfig {
    /// Capacity of each per-node outbound `CtrlToEdgeFrame` channel.
    pub outbound_channel_capacity: usize,
    /// Maximum time to wait for edge challenge ACKs.
    pub challenge_ack_timeout: Duration,
    /// Default quorum policy for [`WatchHub::broadcast_challenge`](crate::WatchHub::broadcast_challenge).
    pub challenge_quorum: ChallengeQuorumPolicy,
    /// Fallback polling interval when the underlying [`CtrlStore`](nozdormu_ctrl_store::CtrlStore)
    /// does not emit revision notifications via `subscribe_revisions`.
    pub revision_poll_interval: Duration,
    /// Maximum number of recent `(NodeId, SiteId)` metrics records retained in memory.
    pub max_metrics_entries: usize,
    /// Maximum number of recent WAF OCSF audit events retained in memory.
    pub max_waf_audit_events: usize,
    /// Maximum enrollment JSON body size in bytes (`POST /hub/v1/enroll`).
    pub max_enroll_body_bytes: usize,
}

impl Default for WatchHubConfig {
    fn default() -> Self {
        Self {
            outbound_channel_capacity: 256,
            challenge_ack_timeout: Duration::from_secs(10),
            challenge_quorum: ChallengeQuorumPolicy::AllConnectedOrHttp01Fallback,
            revision_poll_interval: Duration::from_secs(2),
            max_metrics_entries: 4096,
            max_waf_audit_events: 10_000,
            max_enroll_body_bytes: 64 * 1024,
        }
    }
}

/// Network and TLS listener configuration for [`HubServer`](crate::HubServer).
#[derive(Debug, Clone)]
pub struct HubServerConfig {
    /// Server-TLS address serving `POST /hub/v1/enroll` (without requiring a client cert) and
    /// `GET /.well-known/acme-challenge/<token>`.
    pub enroll_addr: SocketAddr,
    /// Strict mTLS HTTP/2 address serving `POST /hub/v1/stream`.
    pub mtls_addr: SocketAddr,
    /// Optional plaintext HTTP listener serving `GET /.well-known/acme-challenge/<token>`.
    pub http01_addr: Option<SocketAddr>,
    /// Server TLS certificate chain and key used on `enroll_addr` and `mtls_addr`.
    pub tls_identity: HubTlsIdentity,
    /// Optional separate server TLS identity for `mtls_addr` (defaults to `tls_identity`).
    pub mtls_tls_identity: Option<HubTlsIdentity>,
    /// Optional shared `rustls::crypto::CryptoProvider` override (defaults to
    /// [`nozdormu_proto::tls::cluster_mtls_provider`]).
    pub provider: Option<Arc<rustls::crypto::CryptoProvider>>,
}
