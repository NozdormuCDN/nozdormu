//! Explicit configuration types for `nozdormu-edge-agent`.

use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use nozdormu_proto::{MeshNodeTelemetryDto, MeshRosterPayloadV1, NodeId};
use rustls::sign::CertifiedKey;

/// Callback bridge connecting `EdgeAgent` to an optional `nozdormu-mesh-te` runtime without
/// introducing a hard dependency from `nozdormu-edge-agent` to `nozdormu-mesh-te`.
pub trait EdgeMeshAgentBridge: Send + Sync {
    /// Applies a control-plane [`MeshRosterPayloadV1`] received over `WatchHub`.
    fn apply_roster(&self, roster: MeshRosterPayloadV1);

    /// Builds a periodic [`MeshNodeTelemetryDto`] report to push over `WatchHub`.
    fn build_telemetry(&self) -> Option<MeshNodeTelemetryDto>;

    /// Returns a JSON snapshot served by `GET /mesh/status`.
    fn status_json(&self) -> String;
}

/// Configuration for the cluster-mode `EdgeAgent`.
#[derive(Clone)]
pub struct AgentConfig {
    /// Unique edge node identifier matching the enrolled certificate SAN.
    pub node_id: NodeId,
    #[doc = "Private directory for credential generations and encrypted snapshots."]
    pub state_dir: PathBuf,
    /// Control-plane enrollment endpoint URL (e.g. `"https://127.0.0.1:9443"`).
    pub enroll_url: String,
    /// Control-plane mTLS `WatchHub` endpoint URL (e.g. `"https://127.0.0.1:9444"`).
    pub watch_url: String,
    /// Optional HTTP-01 fallback base URL on `nozdormu-ctrl-hub`.
    pub http01_fallback_url: Option<String>,
    /// Optional single-use join token for cold enrollment.
    pub join_token: Option<String>,
    /// Optional path to a file containing the single-use join token.
    pub join_token_path: Option<PathBuf>,
    /// Optional inline PEM CA bundle used to verify `enroll_url` (and `http01_fallback_url`).
    pub ctrl_ca_pem: Option<String>,
    /// Optional file path to a PEM CA bundle used to verify `enroll_url`.
    pub ctrl_ca_path: Option<PathBuf>,
    /// Optional explicit path for the `ML-KEM-1024` `NOZKEMK1` (or legacy 32-byte) `snapshot.key`.
    /// Defaults to `<state_dir>/snapshot.key` when `None`.
    pub snapshot_key_path: Option<PathBuf>,
    /// Periodic `Heartbeat` interval.
    pub heartbeat_interval: Duration,
    /// Periodic `MetricsAggregate` reporting interval.
    pub metrics_interval: Duration,
    /// Periodic flush interval for queued WAF OCSF audit events.
    pub waf_audit_flush_interval: Duration,
    /// Initial exponential backoff delay when reconnecting to `WatchHub`.
    pub reconnect_base_delay: Duration,
    /// Maximum exponential backoff delay when reconnecting to `WatchHub`.
    pub reconnect_max_delay: Duration,
    /// Capabilities advertised in `EdgeToCtrlFrame::Hello`.
    pub capabilities: Vec<String>,
    /// Optional fallback TLS certificate preserved across cluster certificate reloads.
    pub fallback_cert: Option<Arc<CertifiedKey>>,
    /// Optional channel receiving decoded V3 Gateway API IR snapshots and fast endpoint deltas.
    pub gateway_event_tx: Option<tokio::sync::mpsc::Sender<nozdormu_gateway_ir::ProviderEvent>>,
    /// Optional bridge to `nozdormu-mesh-te` for `MeshRosterV1` and telemetry reporting.
    pub mesh_bridge: Option<Arc<dyn EdgeMeshAgentBridge>>,
}

impl std::fmt::Debug for AgentConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AgentConfig")
            .field("node_id", &self.node_id)
            .field("state_dir", &self.state_dir)
            .field("enroll_url", &self.enroll_url)
            .field("watch_url", &self.watch_url)
            .field("http01_fallback_url", &self.http01_fallback_url)
            .field("has_join_token", &self.join_token.is_some())
            .field("join_token_path", &self.join_token_path)
            .field("snapshot_key_path", &self.snapshot_key_path)
            .field("heartbeat_interval", &self.heartbeat_interval)
            .field("metrics_interval", &self.metrics_interval)
            .field("capabilities", &self.capabilities)
            .finish_non_exhaustive()
    }
}

impl AgentConfig {
    #[doc = "Use this agent's principal and stream role for all credential operations."]
    #[must_use]
    pub fn node_client(&self) -> nozdormu_node::Client<'_> {
        nozdormu_node::Client {
            node_id: &self.node_id,
            role: nozdormu_proto::NodeRole::Edge,
            state_dir: &self.state_dir,
            enroll_url: &self.enroll_url,
            watch_url: &self.watch_url,
            join_token: self.join_token.as_deref(),
            join_token_path: self.join_token_path.as_deref(),
            ctrl_ca_pem: self.ctrl_ca_pem.as_deref(),
            ctrl_ca_path: self.ctrl_ca_path.as_deref(),
        }
    }

    /// Creates an [`AgentConfig`] with production-safe defaults.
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
            http01_fallback_url: None,
            join_token: None,
            join_token_path: None,
            ctrl_ca_pem: None,
            ctrl_ca_path: None,
            snapshot_key_path: None,
            heartbeat_interval: Duration::from_secs(10),
            metrics_interval: Duration::from_secs(10),
            waf_audit_flush_interval: Duration::from_millis(500),
            reconnect_base_delay: Duration::from_millis(500),
            reconnect_max_delay: Duration::from_secs(30),
            capabilities: vec!["waf".to_owned(), "l2-cache".to_owned()],
            fallback_cert: None,
            gateway_event_tx: None,
            mesh_bridge: None,
        }
    }

    /// Returns the resolved `snapshot.key` path.
    #[must_use]
    pub fn resolved_snapshot_key_path(&self) -> PathBuf {
        self.snapshot_key_path
            .clone()
            .unwrap_or_else(|| self.state_dir.join("snapshot.key"))
    }

    /// Returns the resolved `snapshot.enc` path.
    #[must_use]
    pub fn snapshot_enc_path(&self) -> PathBuf {
        self.state_dir.join("snapshot.enc")
    }
}

/// Configuration for the Prometheus `/metrics` & `/healthz` admin HTTP listener.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AdminServerConfig {
    /// Socket address to bind for `/metrics` and `/healthz`.
    pub listen_addr: SocketAddr,
}

/// Output sink for structured access logs.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AccessLogSink {
    /// Append access logs to a local file.
    File(PathBuf),
    /// Write access logs to process `stdout` (12-factor Kubernetes log collection).
    Stdout,
}

/// Serialization format for access logs.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum AccessLogFormat {
    /// Structured JSON lines (default).
    #[default]
    Json,
    /// Common Log Format (`CLF`).
    Clf,
}

/// Configuration for the bounded, lock-free access log writer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AccessLogConfig {
    /// Destination file path when `sink` is [`AccessLogSink::File`].
    pub path: PathBuf,
    /// Output sink (`File` or `Stdout`).
    pub sink: AccessLogSink,
    /// Line format (`Json` or `Clf`).
    pub format: AccessLogFormat,
    /// Bounded `mpsc` channel capacity (drops & increments counter when full).
    pub channel_capacity: usize,
    /// Maximum delay before flushing buffered log entries to disk.
    pub flush_interval: Duration,
    /// Maximum batch size drained per write cycle.
    pub batch_size: usize,
}

impl AccessLogConfig {
    /// Creates an [`AccessLogConfig`] with production defaults writing JSON lines to `path`.
    #[must_use]
    pub fn new(path: PathBuf) -> Self {
        Self {
            sink: AccessLogSink::File(path.clone()),
            path,
            format: AccessLogFormat::Json,
            channel_capacity: 8192,
            flush_interval: Duration::from_millis(250),
            batch_size: 256,
        }
    }

    /// Creates an [`AccessLogConfig`] writing logs to `stdout` (zero local disk usage).
    #[must_use]
    pub fn stdout(format: AccessLogFormat) -> Self {
        Self {
            path: PathBuf::new(),
            sink: AccessLogSink::Stdout,
            format,
            channel_capacity: 8192,
            flush_interval: Duration::from_millis(250),
            batch_size: 256,
        }
    }
}
