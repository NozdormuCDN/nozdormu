//! Explicit configuration types for `nozdormu-dns-agent`.

use std::path::PathBuf;
use std::time::Duration;

use nozdormu_proto::NodeId;

/// Configuration for the cluster-mode [`DnsAgent`](crate::DnsAgent).
#[derive(Clone)]
pub struct DnsAgentConfig {
    /// Unique `DNS` node identifier matching the enrolled certificate `SAN`.
    pub node_id: NodeId,
    #[doc = "Private directory for credential generations and encrypted snapshots."]
    pub state_dir: PathBuf,
    /// Control-plane enrollment endpoint `URL` (e.g. `"https://127.0.0.1:9443"`).
    pub enroll_url: String,
    /// Control-plane `mTLS` `WatchHub` endpoint `URL` (e.g. `"https://127.0.0.1:9444"`).
    pub watch_url: String,
    /// Optional single-use join token for cold enrollment.
    pub join_token: Option<String>,
    /// Optional path to a file containing the single-use join token.
    pub join_token_path: Option<PathBuf>,
    /// Optional inline `PEM` `CA` bundle used to verify `enroll_url`.
    pub ctrl_ca_pem: Option<String>,
    /// Optional file path to a `PEM` `CA` bundle used to verify `enroll_url`.
    pub ctrl_ca_path: Option<PathBuf>,
    /// Optional explicit path for the `ML-KEM-1024` `NOZKEMK1` `dns_snapshot.key`.
    /// Defaults to `<state_dir>/dns_snapshot.key` when `None`.
    pub snapshot_key_path: Option<PathBuf>,
    /// Periodic `Heartbeat` interval.
    pub heartbeat_interval: Duration,
    /// Initial exponential backoff delay when reconnecting to `WatchHub`.
    pub reconnect_base_delay: Duration,
    /// Maximum exponential backoff delay when reconnecting to `WatchHub`.
    pub reconnect_max_delay: Duration,
    /// Capabilities advertised in `DnsToCtrlFrame::Hello`.
    pub capabilities: Vec<String>,
}

impl std::fmt::Debug for DnsAgentConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("DnsAgentConfig")
            .field("node_id", &self.node_id)
            .field("state_dir", &self.state_dir)
            .field("enroll_url", &self.enroll_url)
            .field("watch_url", &self.watch_url)
            .field("has_join_token", &self.join_token.is_some())
            .field("join_token_path", &self.join_token_path)
            .field("snapshot_key_path", &self.snapshot_key_path)
            .field("heartbeat_interval", &self.heartbeat_interval)
            .field("capabilities", &self.capabilities)
            .finish_non_exhaustive()
    }
}

impl DnsAgentConfig {
    #[doc = "Use this agent's principal and stream role for all credential operations."]
    #[must_use]
    pub fn node_client(&self) -> nozdormu_node::Client<'_> {
        nozdormu_node::Client {
            node_id: &self.node_id,
            role: nozdormu_proto::NodeRole::Dns,
            state_dir: &self.state_dir,
            enroll_url: &self.enroll_url,
            watch_url: &self.watch_url,
            join_token: self.join_token.as_deref(),
            join_token_path: self.join_token_path.as_deref(),
            ctrl_ca_pem: self.ctrl_ca_pem.as_deref(),
            ctrl_ca_path: self.ctrl_ca_path.as_deref(),
        }
    }

    /// Creates a [`DnsAgentConfig`] with production-safe defaults.
    #[must_use]
    pub fn new(
        node_id: NodeId,
        state_dir: PathBuf,
        enroll_url: impl Into<String>,
        watch_url: impl Into<String>,
    ) -> Self {
        Self {
            node_id,
            state_dir,
            enroll_url: enroll_url.into(),
            watch_url: watch_url.into(),
            join_token: None,
            join_token_path: None,
            ctrl_ca_pem: None,
            ctrl_ca_path: None,
            snapshot_key_path: None,
            heartbeat_interval: Duration::from_secs(10),
            reconnect_base_delay: Duration::from_millis(500),
            reconnect_max_delay: Duration::from_secs(30),
            capabilities: vec![
                "udp".to_owned(),
                "tcp".to_owned(),
                "dot".to_owned(),
                "doh".to_owned(),
                "dnssec".to_owned(),
                "gslb".to_owned(),
                nozdormu_proto::CAP_MESH_GSLB_V1.to_owned(),
            ],
        }
    }

    /// Returns the resolved `dns_snapshot.key` path.
    #[must_use]
    pub fn resolved_snapshot_key_path(&self) -> PathBuf {
        self.snapshot_key_path
            .clone()
            .unwrap_or_else(|| self.state_dir.join("dns_snapshot.key"))
    }

    /// Returns the resolved `dns_snapshot.enc` path.
    #[must_use]
    pub fn snapshot_enc_path(&self) -> PathBuf {
        self.state_dir.join("dns_snapshot.enc")
    }
}
