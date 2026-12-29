//! Explicit TOML configuration schema for `nozdormu-edge` (zero implicit environment reads).

use std::collections::{HashMap, HashSet};
use std::fs;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use nozdormu_edge_agent::{
    AccessLogConfig, AccessLogFormat, AccessLogSink, AdminServerConfig, AgentConfig,
};
use nozdormu_edge_cache::{
    CacheConfig, DEFAULT_CHUNK_SIZE, DEFAULT_REGION_SIZE_BYTES, L2AdmissionPolicy,
};
use nozdormu_edge_h3::{DEFAULT_H3_MAX_WINDOW_BYTES, H3CongestionAlgo, H3TransportOptions};
use nozdormu_edge_proxy::{SiteTable, WafError, WafSpoolConfig, compute_bundle_sha256};
use nozdormu_edge_rules::SiteGovernanceTable;
use nozdormu_edge_tls::{CertRoutingTable, SniCertRouter, certified_key_from_pem_strs};
use nozdormu_gateway_ir::GlobalFeatureGates;
use nozdormu_proto::{
    CachePolicyConfig, CompressionConfig, EdgeOriginMtls, EdgeRuleConfig, EdgeSiteConfig,
    EdgeUpstreamPoolConfig, EdgeUrlAuthConfig, HealthCheckConfig, IpAclConfig, LbPolicy, NodeId,
    RateLimitConfig, SecretText, SiteId, SiteWafBinding, TenantId, UpstreamEndpoint,
    UpstreamPoolId, UrlAuthMode, WafProfileConfig, WafProfileId,
};
use rustls::sign::CertifiedKey;
use serde::{Deserialize, Serialize};

use crate::error::EdgeError;

/// Execution mode for the edge daemon.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum EdgeMode {
    /// Self-contained edge node driven by a local TOML configuration file.
    #[default]
    Standalone,
    /// Control-plane-connected cluster node (`nozdormu-ctrl` / `WatchHub`).
    Cluster,
    /// Pure-gateway hot-reloadable TOML/YAML file-watch mode (Caddy / NGINX / `HAProxy` parity).
    FileWatch,
    /// Embedded Kubernetes Gateway API controller mode (Traefik / Envoy Gateway parity).
    Kubernetes,
}

/// Operating role for `nozdormu-edge` (`D1`: default `native`, or split `front`/`worker`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum EdgeRole {
    /// Monolithic single-process edge proxy (`native`, default).
    #[default]
    Native,
    /// Persistent socket owner (`:80`/`:443`), single-writer lease arbitrator, and H3 CID router.
    Front,
    /// Upgradable worker handling proxy/TLS/WAF/Cache/WatchHub traffic handed over by `Front`.
    Worker,
}

/// Top-level TOML configuration for `nozdormu-edge`.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct EdgeConfig {
    /// Process role (`native`, `front`, or `worker`).
    #[serde(default)]
    pub role: EdgeRole,
    /// IPC socket/lease directory shared between `Front` and `Worker` processes.
    #[serde(default)]
    pub front_ipc_dir: Option<PathBuf>,
    /// Worker incarnation identifier when `role = "worker"`.
    #[serde(default)]
    pub worker_incarnation: Option<u64>,
    /// Number of H3 CID router shards in `Front` (`>= 4`).
    #[serde(default = "default_front_shards")]
    pub front_shards: usize,
    /// Operating mode (`standalone` or `cluster`).
    #[serde(default)]
    pub mode: EdgeMode,
    /// Tokio worker thread count (`None` defaults to host available parallelism).
    #[serde(default)]
    pub workers: Option<usize>,
    /// Graceful drain timeout in seconds after shutdown signal.
    #[serde(default = "default_drain_timeout_secs")]
    pub drain_timeout_secs: u64,
    /// Enable `SO_REUSEPORT` on TCP listeners.
    #[serde(default = "default_true")]
    pub reuse_port: bool,
    /// Number of `SO_REUSEPORT` accept sockets per configured listener address (`0` auto-sizes
    /// to `workers` or host `available_parallelism()`).
    #[serde(default = "default_listeners_per_addr")]
    pub listeners_per_addr: usize,
    /// Tracing log filter level (`info`, `debug`, `warn`, `error`).
    #[serde(default = "default_log_level")]
    pub log_level: String,
    /// Network listener bind addresses.
    #[serde(default)]
    pub listeners: ListenersConfig,
    /// Optional UDP HTTP/3 listener bind addresses (e.g. `["0.0.0.0:8443"]`).
    #[serde(default)]
    pub h3_listen_addrs: Vec<SocketAddr>,
    /// When `true`, restrict QUIC HTTP/3 TLS key exchange strictly to post-quantum `ML-KEM` groups.
    #[serde(default)]
    pub h3_pqc_strict: bool,
    /// HTTP/3 QUIC congestion control algorithm (`prob`, `bbr`, `cubic`, or `new-reno`).
    #[serde(default)]
    pub h3_congestion: H3CongestionAlgo,
    /// Maximum HTTP/3 QUIC congestion/send window in bytes (default: 32 MiB).
    #[serde(default = "default_h3_max_window_bytes")]
    pub h3_max_window_bytes: u64,
    /// `TCP_NOTSENT_LOWAT` threshold in bytes for HTTP/1.1 & HTTP/2 ingress (`0` disables).
    #[serde(default = "default_tcp_notsent_lowat_bytes")]
    pub tcp_notsent_lowat_bytes: u32,
    /// Optional kernel `TCP_CONGESTION` algorithm on Linux (e.g. `"sscp_prob"`, `"bbr"`).
    #[serde(default)]
    pub tcp_congestion: Option<String>,
    /// Initial HTTP/2 per-stream flow-control window in bytes (default: 2 MiB).
    #[serde(default = "default_h2_initial_stream_window_bytes")]
    pub h2_initial_stream_window_bytes: u32,
    /// Initial HTTP/2 connection-level flow-control window in bytes (default: 8 MiB).
    #[serde(default = "default_h2_initial_connection_window_bytes")]
    pub h2_initial_connection_window_bytes: u32,
    /// TLS certificates and fallback certificate configuration.
    #[serde(default)]
    pub tls: TlsConfig,
    /// Global 3-tier feature gates (`[features]`: WAF, L1, L2 `NVMe`, Origin Shield, Auto-TLS).
    #[serde(default = "GlobalFeatureGates::cdn_defaults")]
    pub features: GlobalFeatureGates,
    /// Multi-tier edge cache engine configuration (`[cache]`).
    #[serde(default)]
    pub cache: StandaloneCacheConfig,
    /// 3-tier adaptive WAF Phase 2 request-body spooling configuration (`[waf_spool]`).
    #[serde(default)]
    pub waf_spool: WafSpoolConfig,
    /// Standalone upstream pool definitions.
    #[serde(default)]
    pub upstreams: Vec<StandaloneUpstreamConfig>,
    /// Standalone CDN site definitions.
    #[serde(default)]
    pub sites: Vec<StandaloneSiteConfig>,
    /// Standalone shared WAF rule profile bundles (`[[waf_profiles]]`).
    #[serde(default)]
    pub waf_profiles: Vec<StandaloneWafProfileConfig>,
    /// Optional per-site Stage 3 governance overlays (`[[site_governance]]`, keyed by `site_id`).
    #[serde(default)]
    pub site_governance: Vec<StandaloneSiteGovernanceConfig>,
    /// Cluster control-plane connection and enrollment settings (`[cluster]`).
    #[serde(default)]
    pub cluster: Option<ClusterConfig>,
    /// Admin HTTP listener settings (`[admin]`, exposes `/metrics` and `/healthz`).
    #[serde(default)]
    pub admin: AdminConfig,
    /// Structured JSON-line access log settings (`[access_log]`).
    #[serde(default)]
    pub access_log: EdgeAccessLogConfig,
    /// Path to a TOML/YAML gateway definition file or directory for `--mode file-watch`.
    #[serde(default)]
    pub gateway_file: Option<PathBuf>,
    /// Enable Unix `SIGHUP` hot-reload trigger in `file-watch` mode.
    #[serde(default = "default_true")]
    pub enable_sighup_reload: bool,
    /// Kubernetes Gateway API controller settings (`[kubernetes]`).
    #[serde(default)]
    pub kubernetes: Option<KubernetesConfig>,
    /// Cross-continent directional mesh routing settings (`[mesh]`).
    #[serde(default)]
    pub mesh: MeshConfig,
}

/// Cross-continent directional mesh routing configuration (`[mesh]`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MeshConfig {
    /// Enables P2P UDP probes, CSPF solver, and `windlord` mTLS QUIC L7/L4 relay.
    #[serde(default)]
    pub enabled: bool,
    /// Optional explicit mesh `PoP` node identifier (defaults to `[cluster].node_id` or `"edge-local"`).
    #[serde(default)]
    pub node_id: Option<String>,
    /// Optional geographic region tag (e.g. `"ap-northeast"`).
    #[serde(default)]
    pub region: Option<String>,
    /// Execution mode (`off`, `observe`, `simulate`, `enforce`).
    #[serde(default)]
    pub mode: nozdormu_proto::MeshExecutionMode,
    /// Maximum intermediate relay hops (`0..=3`, default `2`).
    #[serde(default = "default_mesh_max_relay_hops")]
    pub max_relay_hops: u8,
    /// Local UDP bind address for authenticated P2P probes/LSAs.
    #[serde(default)]
    pub probe_bind_addr: Option<SocketAddr>,
    /// Advertised UDP probe/LSA address pushed to `WatchHub` (defaults to actual bound addr).
    #[serde(default)]
    pub probe_advertise_addr: Option<SocketAddr>,
    /// Local UDP bind address for mTLS QUIC relay traffic.
    #[serde(default)]
    pub relay_bind_addr: Option<SocketAddr>,
    /// Advertised UDP QUIC relay address pushed to `WatchHub` (defaults to actual bound addr).
    #[serde(default)]
    pub relay_advertise_addr: Option<SocketAddr>,
    /// Optional hex-encoded 32-byte cluster secret for standalone mode.
    #[serde(default)]
    pub cluster_secret_hex: Option<SecretText>,
    /// Optional inline PEM cluster CA for mTLS QUIC relay.
    #[serde(default)]
    pub ca_pem: Option<String>,
    /// Optional inline PEM node cert chain for mTLS QUIC relay.
    #[serde(default)]
    pub cert_pem: Option<String>,
    /// Optional inline PEM node private key for mTLS QUIC relay.
    #[serde(default)]
    pub key_pem: Option<SecretText>,
    /// Optional file path to mesh CA PEM.
    #[serde(default)]
    pub ca_path: Option<PathBuf>,
    /// Optional file path to mesh node cert PEM.
    #[serde(default)]
    pub cert_path: Option<PathBuf>,
    /// Optional file path to mesh node key PEM.
    #[serde(default)]
    pub key_path: Option<PathBuf>,
    /// Optional TLS server name verified on outbound mesh QUIC connections.
    #[serde(default)]
    pub server_name: Option<String>,
    /// Restrict mesh QUIC TLS 1.3 key exchange strictly to post-quantum `ML-KEM` groups.
    #[serde(default)]
    pub pqc_strict: bool,
    /// Optional static peer roster entries (standalone/hybrid bootstrap).
    #[serde(default)]
    pub peers: Vec<nozdormu_proto::MeshPeerEndpointDto>,
}

impl MeshConfig {
    pub(crate) fn identity(
        &self,
        cluster_node: Option<&str>,
    ) -> Result<(NodeId, Option<nozdormu_mesh_te::MeshRelayTlsConfig>), EdgeError> {
        let node = NodeId::new(
            self.node_id
                .as_deref()
                .or(cluster_node)
                .unwrap_or("edge-local"),
        );
        if !node.is_valid() || cluster_node.is_some_and(|expected| node.as_str() != expected) {
            return Err(EdgeError::Config(
                "mesh.node_id must identify the local Edge node".into(),
            ));
        }
        if self.ca_pem.is_none()
            && self.ca_path.is_none()
            && self.cert_pem.is_none()
            && self.cert_path.is_none()
            && self.key_pem.is_none()
            && self.key_path.is_none()
        {
            if cluster_node.is_some()
                && self
                    .server_name
                    .as_deref()
                    .is_some_and(|name| name != nozdormu_node::MESH_SERVER_NAME)
            {
                return Err(EdgeError::Config(format!(
                    "managed mesh uses {}",
                    nozdormu_node::MESH_SERVER_NAME
                )));
            }
            return Ok((node, None));
        }
        let tls = nozdormu_mesh_te::MeshRelayTlsConfig {
            ca_pem: load_pem_field(
                self.ca_pem.as_deref(),
                self.ca_path.as_deref(),
                "mesh",
                "ca",
            )?,
            cert_pem: load_pem_field(
                self.cert_pem.as_deref(),
                self.cert_path.as_deref(),
                "mesh",
                "cert",
            )?,
            key_pem: zeroize::Zeroizing::new(load_pem_field(
                self.key_pem.as_ref().map(SecretText::expose_secret),
                self.key_path.as_deref(),
                "mesh",
                "key",
            )?),
            server_name: self.server_name.clone(),
            pqc_strict: self.pqc_strict,
        };
        Ok((node, Some(tls)))
    }
}

impl Default for MeshConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            node_id: None,
            region: None,
            mode: nozdormu_proto::MeshExecutionMode::Off,
            max_relay_hops: default_mesh_max_relay_hops(),
            probe_bind_addr: None,
            probe_advertise_addr: None,
            relay_bind_addr: None,
            relay_advertise_addr: None,
            cluster_secret_hex: None,
            ca_pem: None,
            cert_pem: None,
            key_pem: None,
            ca_path: None,
            cert_path: None,
            key_path: None,
            server_name: None,
            pqc_strict: false,
            peers: Vec::new(),
        }
    }
}

const fn default_mesh_max_relay_hops() -> u8 {
    2
}

pub use nozdormu_gateway_k8s::KubeProviderConfig as KubernetesConfig;

pub(crate) enum KubernetesSource {
    Api(Box<KubernetesConfig>),
    Watch(Box<AgentConfig>),
}

const fn default_h3_max_window_bytes() -> u64 {
    DEFAULT_H3_MAX_WINDOW_BYTES
}

const fn default_tcp_notsent_lowat_bytes() -> u32 {
    nozdormu_edge_upstream::DEFAULT_TCP_NOTSENT_LOWAT_BYTES
}

const fn default_h2_initial_stream_window_bytes() -> u32 {
    nozdormu_edge_upstream::DEFAULT_H2_INITIAL_STREAM_WINDOW_BYTES
}

const fn default_h2_initial_connection_window_bytes() -> u32 {
    nozdormu_edge_upstream::DEFAULT_H2_INITIAL_CONNECTION_WINDOW_BYTES
}

/// Cluster-mode control-plane connection and identity configuration (`[cluster]`).
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct ClusterConfig {
    /// Edge node identifier matching the enrolled certificate SAN.
    pub node_id: String,
    #[doc = "Private directory for credential generations and encrypted snapshots."]
    pub state_dir: PathBuf,
    /// Control-plane enrollment endpoint URL (e.g. `"https://127.0.0.1:9443"`).
    pub enroll_url: String,
    /// Control-plane mTLS `WatchHub` endpoint URL (e.g. `"https://127.0.0.1:9444"`).
    pub watch_url: String,
    /// Optional HTTP-01 fallback endpoint URL on `nozdormu-ctrl-hub`.
    #[serde(default)]
    pub http01_fallback_url: Option<String>,
    /// Optional single-use join token for cold node enrollment.
    #[serde(default)]
    pub join_token: Option<String>,
    /// Optional path to a file containing the single-use join token.
    #[serde(default)]
    pub join_token_path: Option<PathBuf>,
    /// Optional inline PEM CA bundle used to verify `enroll_url` and `http01_fallback_url`.
    #[serde(default)]
    pub ctrl_ca_pem: Option<String>,
    /// Optional file path to a PEM CA bundle used to verify `enroll_url` and `http01_fallback_url`.
    #[serde(default)]
    pub ctrl_ca_path: Option<PathBuf>,
    /// Optional explicit path for the local `AES-256-GCM` `snapshot.key`.
    #[serde(default)]
    pub snapshot_key_path: Option<PathBuf>,
    /// Periodic `Heartbeat` interval in milliseconds.
    #[serde(default = "default_heartbeat_interval_ms")]
    pub heartbeat_interval_ms: u64,
    /// Periodic `MetricsAggregate` interval in milliseconds.
    #[serde(default = "default_metrics_interval_ms")]
    pub metrics_interval_ms: u64,
    /// Periodic flush interval for WAF OCSF audit batches in milliseconds.
    #[serde(default = "default_waf_audit_flush_interval_ms")]
    pub waf_audit_flush_interval_ms: u64,
    /// Initial exponential backoff delay in milliseconds when reconnecting to `WatchHub`.
    #[serde(default = "default_reconnect_base_delay_ms")]
    pub reconnect_base_delay_ms: u64,
    /// Maximum exponential backoff delay in milliseconds when reconnecting to `WatchHub`.
    #[serde(default = "default_reconnect_max_delay_ms")]
    pub reconnect_max_delay_ms: u64,
}

impl ClusterConfig {
    /// Validates cluster settings and converts to [`AgentConfig`].
    ///
    /// # Errors
    ///
    /// Returns [`EdgeError::Config`] if required fields are empty.
    pub fn to_agent_config(
        &self,
        fallback_cert: Option<Arc<CertifiedKey>>,
    ) -> Result<AgentConfig, EdgeError> {
        if self.node_id.trim().is_empty() {
            return Err(EdgeError::Config(
                "`cluster.node_id` must not be empty".to_owned(),
            ));
        }
        if self.state_dir.as_os_str().is_empty() {
            return Err(EdgeError::Config(
                "`cluster.state_dir` must not be empty".to_owned(),
            ));
        }
        if self.enroll_url.trim().is_empty() {
            return Err(EdgeError::Config(
                "`cluster.enroll_url` must not be empty".to_owned(),
            ));
        }
        if self.watch_url.trim().is_empty() {
            return Err(EdgeError::Config(
                "`cluster.watch_url` must not be empty".to_owned(),
            ));
        }
        let mut agent = AgentConfig::new(
            NodeId::new(self.node_id.trim()),
            self.state_dir.clone(),
            self.enroll_url.trim(),
            self.watch_url.trim(),
        );
        agent
            .http01_fallback_url
            .clone_from(&self.http01_fallback_url);
        agent.join_token.clone_from(&self.join_token);
        agent.join_token_path.clone_from(&self.join_token_path);
        agent.ctrl_ca_pem.clone_from(&self.ctrl_ca_pem);
        agent.ctrl_ca_path.clone_from(&self.ctrl_ca_path);
        agent.snapshot_key_path.clone_from(&self.snapshot_key_path);
        agent.heartbeat_interval =
            std::time::Duration::from_millis(self.heartbeat_interval_ms.max(100));
        agent.metrics_interval =
            std::time::Duration::from_millis(self.metrics_interval_ms.max(100));
        agent.waf_audit_flush_interval =
            std::time::Duration::from_millis(self.waf_audit_flush_interval_ms.max(50));
        agent.reconnect_base_delay =
            std::time::Duration::from_millis(self.reconnect_base_delay_ms.max(50));
        agent.reconnect_max_delay =
            std::time::Duration::from_millis(self.reconnect_max_delay_ms.max(100));
        agent.fallback_cert = fallback_cert;
        Ok(agent)
    }

    /// Resolves `ctrl_ca_pem` from inline PEM or `ctrl_ca_path` if configured.
    ///
    /// # Errors
    ///
    /// Returns [`EdgeError::IoPath`] if `ctrl_ca_path` is configured and cannot be read.
    pub fn resolve_ctrl_ca_pem(&self) -> Result<Option<String>, EdgeError> {
        if let Some(pem) = &self.ctrl_ca_pem {
            return Ok(Some(pem.clone()));
        }
        if let Some(path) = &self.ctrl_ca_path {
            let content = fs::read_to_string(path).map_err(|source| EdgeError::IoPath {
                path: path.clone(),
                source,
            })?;
            return Ok(Some(content));
        }
        let cluster_ca_file = self.state_dir.join("identity/current/roots.pem");
        if cluster_ca_file.is_file() {
            let content =
                fs::read_to_string(&cluster_ca_file).map_err(|source| EdgeError::IoPath {
                    path: cluster_ca_file,
                    source,
                })?;
            return Ok(Some(content));
        }
        Ok(None)
    }
}

/// Admin HTTP server configuration (`[admin]`, Prometheus `/metrics` and `/healthz`).
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct AdminConfig {
    /// Optional bind address for the admin listener (e.g. `"127.0.0.1:9100"`).
    #[serde(default)]
    pub listen_addr: Option<SocketAddr>,
}

impl AdminConfig {
    /// Converts to [`AdminServerConfig`] when `listen_addr` is configured.
    #[must_use]
    pub fn to_admin_server_config(&self) -> Option<AdminServerConfig> {
        self.listen_addr
            .map(|listen_addr| AdminServerConfig { listen_addr })
    }
}

/// Structured access log configuration (`[access_log]`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EdgeAccessLogConfig {
    /// Enables bounded non-blocking access logging.
    #[serde(default)]
    pub enabled: bool,
    /// Destination file path for access logs (ignored when `sink = "stdout"`).
    #[serde(default)]
    pub path: Option<PathBuf>,
    /// Output sink: `"file"` (default) or `"stdout"`.
    #[serde(default)]
    pub sink: Option<String>,
    /// Format: `"json"` (default) or `"clf"`.
    #[serde(default)]
    pub format: Option<String>,
    /// Bounded `mpsc` channel capacity.
    #[serde(default = "default_access_log_capacity")]
    pub channel_capacity: usize,
    /// Maximum flush interval in milliseconds.
    #[serde(default = "default_access_log_flush_ms")]
    pub flush_interval_ms: u64,
    /// Maximum batch size drained per write cycle.
    #[serde(default = "default_access_log_batch_size")]
    pub batch_size: usize,
}

impl Default for EdgeAccessLogConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            path: None,
            sink: None,
            format: None,
            channel_capacity: default_access_log_capacity(),
            flush_interval_ms: default_access_log_flush_ms(),
            batch_size: default_access_log_batch_size(),
        }
    }
}

impl EdgeAccessLogConfig {
    /// Converts to [`AccessLogConfig`] when enabled.
    ///
    /// # Errors
    ///
    /// Returns [`EdgeError::Config`] if `enabled` is `true` with `file` sink and no `path`, or if
    /// `sink`/`format` is unknown.
    pub fn to_access_log_config(&self) -> Result<Option<AccessLogConfig>, EdgeError> {
        if !self.enabled {
            return Ok(None);
        }
        let format = match self
            .format
            .as_deref()
            .map(str::to_ascii_lowercase)
            .as_deref()
        {
            None | Some("json") => AccessLogFormat::Json,
            Some("clf") => AccessLogFormat::Clf,
            Some(other) => {
                return Err(EdgeError::Config(format!(
                    "unsupported `access_log.format`: `{other}` (expected `json` or `clf`)"
                )));
            }
        };
        let sink_name = self
            .sink
            .as_deref()
            .map_or_else(|| "file".to_owned(), str::to_ascii_lowercase);
        let (sink, path) = match sink_name.as_str() {
            "stdout" => (AccessLogSink::Stdout, PathBuf::new()),
            "file" => {
                let Some(path) = &self.path else {
                    return Err(EdgeError::Config(
                        "`access_log.path` must be set when `access_log.enabled = true` and sink is `file`".to_owned(),
                    ));
                };
                (AccessLogSink::File(path.clone()), path.clone())
            }
            other => {
                return Err(EdgeError::Config(format!(
                    "unsupported `access_log.sink`: `{other}` (expected `file` or `stdout`)"
                )));
            }
        };
        Ok(Some(AccessLogConfig {
            path,
            sink,
            format,
            channel_capacity: self.channel_capacity.max(1),
            flush_interval: std::time::Duration::from_millis(self.flush_interval_ms.max(10)),
            batch_size: self.batch_size.max(1),
        }))
    }
}

/// Network listener bind addresses.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct ListenersConfig {
    /// Plain HTTP listener addresses (e.g. `["0.0.0.0:8080"]`).
    #[serde(default)]
    pub http: Vec<SocketAddr>,
    /// HTTPS TLS listener addresses (e.g. `["0.0.0.0:8443"]`).
    #[serde(default)]
    pub https: Vec<SocketAddr>,
}

/// TLS certificate configuration for standalone mode.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct TlsConfig {
    #[doc = "Automatic HTTPS for authorized standalone site names."]
    #[serde(default)]
    pub auto_tls: Option<nozdormu_gateway_ir::AutoTlsSpec>,
    /// When `true`, restrict TCP HTTPS TLS key exchange strictly to post-quantum `ML-KEM` groups.
    #[serde(default)]
    pub pqc_strict: bool,
    /// Optional fallback certificate served when no SNI/IP match exists.
    #[serde(default)]
    pub fallback_cert: Option<PemCertConfig>,
    /// Optional additional fallback certificates (e.g., dual `ML-DSA` + `ECDSA` fallback certs).
    #[serde(default)]
    pub fallback_certs: Vec<PemCertConfig>,
    /// Named SNI / wildcard / IP certificate bundles (multiple certs on the same subject coexist
    /// across signature families such as `ML-DSA` and `ECDSA`).
    #[serde(default)]
    pub certificates: Vec<StandaloneCertConfig>,
}

/// Inline PEM or file-path reference for a certificate + private key pair.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PemCertConfig {
    /// Inline certificate chain PEM.
    #[serde(default)]
    pub cert_pem: Option<String>,
    /// Path to certificate chain PEM file.
    #[serde(default)]
    pub cert_path: Option<PathBuf>,
    /// Inline private key PEM.
    #[serde(default)]
    pub key_pem: Option<String>,
    /// Path to private key PEM file.
    #[serde(default)]
    pub key_path: Option<PathBuf>,
}

/// Standalone certificate entry with subject patterns (`example.com`, `*.example.com`, `127.0.0.1`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StandaloneCertConfig {
    /// Logical certificate identifier.
    pub id: String,
    /// Hostnames, wildcards, or IP addresses covered by this certificate.
    pub subjects: Vec<String>,
    /// Inline certificate chain PEM.
    #[serde(default)]
    pub cert_pem: Option<String>,
    /// Path to certificate chain PEM file.
    #[serde(default)]
    pub cert_path: Option<PathBuf>,
    /// Inline private key PEM.
    #[serde(default)]
    pub key_pem: Option<String>,
    /// Path to private key PEM file.
    #[serde(default)]
    pub key_path: Option<PathBuf>,
}

/// Load-balancing policy name in TOML configuration.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum StandaloneLbPolicy {
    /// Power-of-two-choices with EWMA latency tracking.
    #[default]
    P2cEwma,
    /// Consistent Ketama ring hashing.
    KetamaHash,
}

impl From<StandaloneLbPolicy> for LbPolicy {
    fn from(value: StandaloneLbPolicy) -> Self {
        match value {
            StandaloneLbPolicy::P2cEwma => Self::P2cEwma,
            StandaloneLbPolicy::KetamaHash => Self::KetamaHash,
        }
    }
}

/// Upstream pool endpoint entry in TOML.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UpstreamEndpointConfig {
    /// Socket address (`host:port` or `ip:port`).
    pub addr: String,
    /// Relative scheduling weight (`>= 1`).
    #[serde(default = "default_weight")]
    pub weight: u32,
    /// Connect to upstream via TLS.
    #[serde(default)]
    pub tls: bool,
}

/// Active health check settings in TOML.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StandaloneHealthCheckConfig {
    /// Enable active HTTP health probing.
    #[serde(default = "default_true")]
    pub enabled: bool,
    /// Probe HTTP path.
    #[serde(default = "default_health_path")]
    pub path: String,
    /// Probe interval in seconds.
    #[serde(default = "default_interval_secs")]
    pub interval_secs: u64,
    /// Probe timeout in seconds.
    #[serde(default = "default_timeout_secs")]
    pub timeout_secs: u64,
    /// Consecutive failures before marking unhealthy.
    #[serde(default = "default_unhealthy_threshold")]
    pub unhealthy_threshold: u32,
    /// Consecutive successes before marking healthy.
    #[serde(default = "default_healthy_threshold")]
    pub healthy_threshold: u32,
    /// Expected HTTP status codes (defaults to `[200]`).
    #[serde(default = "default_expected_statuses")]
    pub expected_statuses: Vec<u16>,
}

impl Default for StandaloneHealthCheckConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            path: default_health_path(),
            interval_secs: default_interval_secs(),
            timeout_secs: default_timeout_secs(),
            unhealthy_threshold: default_unhealthy_threshold(),
            healthy_threshold: default_healthy_threshold(),
            expected_statuses: default_expected_statuses(),
        }
    }
}

/// Origin mTLS client identity and optional custom CA bundle in TOML.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StandaloneOriginMtlsConfig {
    /// Inline client certificate chain PEM.
    #[serde(default)]
    pub client_cert_pem: Option<String>,
    /// Path to client certificate chain PEM file.
    #[serde(default)]
    pub client_cert_path: Option<PathBuf>,
    /// Inline client private key PEM.
    #[serde(default)]
    pub client_key_pem: Option<String>,
    /// Path to client private key PEM file.
    #[serde(default)]
    pub client_key_path: Option<PathBuf>,
    /// Inline custom origin CA PEM.
    #[serde(default)]
    pub ca_pem: Option<String>,
    /// Path to custom origin CA PEM file.
    #[serde(default)]
    pub ca_path: Option<PathBuf>,
}

/// Standalone upstream pool configuration.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StandaloneUpstreamConfig {
    /// Pool identifier referenced by sites.
    pub id: String,
    /// Upstream backend endpoints.
    pub endpoints: Vec<UpstreamEndpointConfig>,
    /// Load-balancing algorithm.
    #[serde(default)]
    pub lb_policy: StandaloneLbPolicy,
    /// Active health check settings.
    #[serde(default)]
    pub health_check: StandaloneHealthCheckConfig,
    /// Optional TLS SNI override sent to upstream.
    #[serde(default)]
    pub origin_sni: Option<String>,
    /// Optional origin client mTLS credentials.
    #[serde(default)]
    pub origin_mtls: Option<StandaloneOriginMtlsConfig>,
    /// When `true`, restrict outbound upstream TLS key exchange strictly to post-quantum `ML-KEM` groups.
    #[serde(default)]
    pub pqc_strict: bool,
}

/// Multi-tier edge cache configuration (`[cache]`) with production-safe defaults.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StandaloneCacheConfig {
    /// Master switch enabling the edge cache engine.
    #[serde(default = "default_true")]
    pub enabled: bool,
    /// Optional filesystem directory for L2 `NVMe` region volumes and per-shard checkpoints.
    #[serde(default)]
    pub cache_dir: Option<PathBuf>,
    /// Maximum L1 `S3-FIFO` memory budget in bytes.
    #[serde(default = "default_l1_max_bytes")]
    pub l1_max_bytes: usize,
    /// Maximum L1 `S3-FIFO` entry count.
    #[serde(default = "default_l1_max_entries")]
    pub l1_max_entries: usize,
    /// Number of cache shards across L1, L2, predictor, and lock tables.
    #[serde(default = "default_cache_shards")]
    pub shards: usize,
    /// Chunk size in bytes (defaults to `1 MiB`).
    #[serde(default = "default_chunk_size")]
    pub chunk_size: usize,
    /// L2 `NVMe` region file size in bytes (defaults to `16 MiB`; `16..=64 MiB` recommended).
    #[serde(default = "default_l2_region_size_bytes")]
    pub l2_region_size_bytes: usize,
    /// L2 `NVMe` total disk quota in bytes.
    #[serde(default = "default_l2_max_total_bytes")]
    pub l2_max_total_bytes: u64,
    /// L2 sequential write buffer flush threshold in bytes.
    #[serde(default = "default_l2_write_buffer_bytes")]
    pub l2_write_buffer_bytes: usize,
    /// Always admit cacheable chunks into L2 `NVMe` rather than gating behind `S3-FIFO` promotion.
    #[serde(default)]
    pub l2_admit_always: bool,
    /// Default TTL in seconds for `UncacheablePredictor` entries.
    #[serde(default = "default_uncacheable_ttl_secs")]
    pub uncacheable_ttl_secs: u64,
    /// Bounded capacity of the background `PrefetchQueue`.
    #[serde(default = "default_prefetch_queue_capacity")]
    pub prefetch_queue_capacity: usize,
    /// Maximum concurrent background prefetch fetches.
    #[serde(default = "default_prefetch_concurrency")]
    pub prefetch_concurrency: usize,
    /// When `true`, fresh L1 cache hits on `GET`/`HEAD` requests bypass WAF Phase 1..4.
    #[serde(default)]
    pub skip_waf_on_cache_hit: bool,
}

impl Default for StandaloneCacheConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            cache_dir: None,
            l1_max_bytes: default_l1_max_bytes(),
            l1_max_entries: default_l1_max_entries(),
            shards: default_cache_shards(),
            chunk_size: default_chunk_size(),
            l2_region_size_bytes: default_l2_region_size_bytes(),
            l2_max_total_bytes: default_l2_max_total_bytes(),
            l2_write_buffer_bytes: default_l2_write_buffer_bytes(),
            l2_admit_always: false,
            uncacheable_ttl_secs: default_uncacheable_ttl_secs(),
            prefetch_queue_capacity: default_prefetch_queue_capacity(),
            prefetch_concurrency: default_prefetch_concurrency(),
            skip_waf_on_cache_hit: false,
        }
    }
}

impl StandaloneCacheConfig {
    /// Translates this TOML configuration into [`CacheConfig`].
    #[must_use]
    pub fn to_cache_config(&self) -> CacheConfig {
        CacheConfig {
            enabled: self.enabled,
            cache_dir: self.cache_dir.clone(),
            l1_max_bytes: self.l1_max_bytes,
            l1_max_entries: self.l1_max_entries,
            shards: self.shards,
            chunk_size: self.chunk_size,
            l2_region_size_bytes: self.l2_region_size_bytes,
            l2_max_total_bytes: self.l2_max_total_bytes,
            l2_write_buffer_bytes: self.l2_write_buffer_bytes,
            l2_admission: if self.l2_admit_always {
                L2AdmissionPolicy::Always
            } else {
                L2AdmissionPolicy::S3FifoFilter
            },
            uncacheable_ttl_secs: self.uncacheable_ttl_secs,
            prefetch_queue_capacity: self.prefetch_queue_capacity,
            prefetch_concurrency: self.prefetch_concurrency,
            enforce_l2_epoch_proof: false,
        }
    }
}

/// Per-site caching policy in standalone TOML configuration.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StandaloneSiteCachePolicy {
    /// Enable caching for this site.
    #[serde(default = "default_true")]
    pub enabled: bool,
    /// Default fresh TTL in seconds when origin omits explicit cache directives.
    #[serde(default = "default_site_ttl_secs")]
    pub default_ttl_secs: u64,
    /// `stale-while-revalidate` window in seconds.
    #[serde(default)]
    pub swr_secs: u64,
    /// `stale-if-error` window in seconds.
    #[serde(default)]
    pub sie_secs: u64,
    /// Partition variants by origin `Vary` response header.
    #[serde(default = "default_true")]
    pub respect_vary: bool,
    /// Additional request header names participating in cache variance.
    #[serde(default)]
    pub vary_headers: Vec<String>,
    /// Cookie names whose presence bypasses cache lookup and storage.
    #[serde(default)]
    pub bypass_cookies: Vec<String>,
    /// Maximum cacheable object payload size in bytes.
    #[serde(default = "default_max_object_bytes")]
    pub max_object_bytes: u64,
}

impl Default for StandaloneSiteCachePolicy {
    fn default() -> Self {
        Self {
            enabled: true,
            default_ttl_secs: default_site_ttl_secs(),
            swr_secs: 0,
            sie_secs: 0,
            respect_vary: true,
            vary_headers: Vec::new(),
            bypass_cookies: Vec::new(),
            max_object_bytes: default_max_object_bytes(),
        }
    }
}

impl From<StandaloneSiteCachePolicy> for CachePolicyConfig {
    fn from(value: StandaloneSiteCachePolicy) -> Self {
        Self {
            enabled: value.enabled,
            default_ttl_secs: value.default_ttl_secs,
            swr_secs: value.swr_secs,
            sie_secs: value.sie_secs,
            respect_vary: value.respect_vary,
            vary_headers: value.vary_headers,
            bypass_cookies: value.bypass_cookies,
            max_object_bytes: value.max_object_bytes,
        }
    }
}

/// Standalone WAF virtual-filesystem entry inside [`StandaloneWafProfileConfig`].
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct StandaloneWafFile {
    /// Virtual path inside the WAF engine virtual filesystem (e.g. `"/waf/rules.conf"`).
    pub path: String,
    /// Inline `SecLang`/data file contents.
    #[serde(default)]
    pub content: Option<String>,
    /// Optional local filesystem path to load contents from.
    #[serde(default)]
    pub file_path: Option<PathBuf>,
}

/// Standalone shared WAF profile configuration (`[[waf_profiles]]`).
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct StandaloneWafProfileConfig {
    /// Profile identifier referenced by [`SiteWafBinding`].
    pub id: String,
    /// Optional explicit SHA-256 digest override for cross-profile deduplication.
    #[serde(default)]
    pub content_sha256: Option<[u8; 32]>,
    /// Convenience inline `SecLang` directives string (mounted at `"/waf.conf"`).
    #[serde(default)]
    pub directives: Option<String>,
    /// Virtual filesystem `.conf` / `.data` files passed to the registered WAF engine.
    #[serde(default)]
    pub files: Vec<StandaloneWafFile>,
    /// When `true`, appends `SecResponseBodyAccess Off` to skip Phase 4 response body buffering.
    #[serde(default)]
    pub inbound_only: bool,
    /// Optional request body inspection window in bytes (`ProcessPartial` streaming past limit).
    #[serde(default)]
    pub request_body_inspect_limit: Option<usize>,
}

/// Standalone URL Auth configuration (`[site_governance.url_auth]`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StandaloneUrlAuthConfig {
    /// Signing key identifier.
    pub secret_id: String,
    /// Plaintext HMAC-SHA256 signing secret.
    pub secret: String,
    /// Maximum allowed token lifetime in seconds (`0` disables window cap).
    #[serde(default)]
    pub ttl_secs: u64,
    /// Query parameter carrying the signature.
    pub param_name: String,
    /// Signature encoding format.
    #[serde(default)]
    pub sign_mode: UrlAuthMode,
}

/// Per-site Stage 3 governance overlay (`[[site_governance]]`, keyed by `site_id`).
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct StandaloneSiteGovernanceConfig {
    /// Target site identifier matching [`StandaloneSiteConfig::id`].
    pub site_id: String,
    /// IPv4/IPv6 CIDR allow/deny rules.
    #[serde(default)]
    pub acl: IpAclConfig,
    /// Optional 64-shard atomic GCRA rate limiting configuration.
    #[serde(default)]
    pub rate_limit: Option<RateLimitConfig>,
    /// Optional HMAC-SHA256 URL Auth anti-hotlinking configuration.
    #[serde(default)]
    pub url_auth: Option<StandaloneUrlAuthConfig>,
    /// Ordered `dredge`/`dredge-chimera` edge rules.
    #[serde(default)]
    pub rules: Vec<EdgeRuleConfig>,
    /// Pure-Rust Gzip/Brotli compression configuration.
    #[serde(default)]
    pub compression: CompressionConfig,
    /// Per-site WAF profile reference and runtime rule exemptions.
    #[serde(default)]
    pub waf: SiteWafBinding,
}

/// Standalone CDN site configuration.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct StandaloneSiteConfig {
    /// Site identifier.
    pub id: String,
    /// Matched hostnames (`example.com`, `*.example.com`, or `*` for default fallback).
    pub hosts: Vec<String>,
    /// Primary upstream pool ID.
    pub upstream_pool: String,
    /// Optional mid-tier Origin Shield pool ID.
    #[serde(default)]
    pub origin_shield: Option<String>,
    /// Advertise HTTP/3 via `Alt-Svc`.
    #[serde(default)]
    pub h3_alt_svc: bool,
    /// Optional per-site cache policy (disabled by default when omitted).
    #[serde(default)]
    pub cache_policy: Option<StandaloneSiteCachePolicy>,
}

impl EdgeConfig {
    /// Returns the effective `SO_REUSEPORT` accept shard count per listener address.
    ///
    /// When `listeners_per_addr` is `0`, this automatically matches `workers` (if set) or the
    /// host's `std::thread::available_parallelism()`.
    #[must_use]
    pub fn effective_listeners_per_addr(&self) -> usize {
        if self.listeners_per_addr == 0 {
            self.workers
                .unwrap_or_else(|| {
                    std::thread::available_parallelism().map_or(1, std::num::NonZeroUsize::get)
                })
                .max(1)
        } else {
            self.listeners_per_addr
        }
    }

    /// Loads and parses an [`EdgeConfig`] from a TOML file on disk.
    ///
    /// # Errors
    ///
    /// Returns [`EdgeError`] if reading or parsing fails.
    pub fn from_toml_file(path: &Path) -> Result<Self, EdgeError> {
        let content = fs::read_to_string(path).map_err(|source| EdgeError::IoPath {
            path: path.to_path_buf(),
            source,
        })?;
        Self::from_toml_str(&content)
    }

    /// Parses an [`EdgeConfig`] from a TOML string.
    ///
    /// # Errors
    ///
    /// Returns [`EdgeError::Toml`] on syntax errors.
    pub fn from_toml_str(raw: &str) -> Result<Self, EdgeError> {
        #[derive(Deserialize)]
        struct ExtraListenersSection {
            #[serde(default)]
            listeners: Option<ExtraH3Listeners>,
            features: Option<GlobalFeatureGates>,
        }
        #[derive(Deserialize)]
        struct ExtraH3Listeners {
            #[serde(default)]
            h3: Vec<SocketAddr>,
        }

        let mut cfg: Self = toml::from_str(raw)?;
        let extra = toml::from_str::<ExtraListenersSection>(raw)?;
        if extra.features.is_none() && cfg.mode != EdgeMode::Cluster {
            cfg.features.auto_tls = nozdormu_gateway_ir::GlobalFeatureMode::OnDemand;
        }
        if cfg.h3_listen_addrs.is_empty()
            && let Some(listeners) = extra.listeners
            && !listeners.h3.is_empty()
        {
            cfg.h3_listen_addrs = listeners.h3;
        }
        Ok(cfg)
    }

    /// Returns compiled [`H3TransportOptions`] for QUIC/HTTP/3 listeners.
    #[must_use]
    pub const fn h3_transport_options(&self) -> H3TransportOptions {
        let max_window_bytes = if self.h3_max_window_bytes == 0 {
            DEFAULT_H3_MAX_WINDOW_BYTES
        } else {
            self.h3_max_window_bytes
        };
        H3TransportOptions {
            congestion: self.h3_congestion,
            max_window_bytes,
        }
    }

    /// Returns compiled [`nozdormu_edge_upstream::IngressTransportTuning`] for TCP/HTTP2 ingress listeners.
    #[must_use]
    pub fn ingress_transport_tuning(&self) -> nozdormu_edge_upstream::IngressTransportTuning {
        let raw_h2 = nozdormu_edge_upstream::H2WindowTuning {
            adaptive_window: true,
            initial_stream_window_bytes: self.h2_initial_stream_window_bytes,
            initial_connection_window_bytes: self.h2_initial_connection_window_bytes,
        };
        nozdormu_edge_upstream::IngressTransportTuning {
            tcp: nozdormu_edge_upstream::TcpTransportTuning {
                notsent_lowat_bytes: self.tcp_notsent_lowat_bytes,
                congestion: self
                    .tcp_congestion
                    .as_deref()
                    .filter(|s| !s.is_empty())
                    .map(Arc::from),
            },
            h2: nozdormu_edge_upstream::H2WindowTuning {
                adaptive_window: true,
                initial_stream_window_bytes: raw_h2.effective_stream_window(),
                initial_connection_window_bytes: raw_h2.effective_connection_window(),
            },
        }
    }

    /// Validates configuration semantics for `--check` in either `standalone` or `cluster` mode.
    ///
    /// # Errors
    ///
    /// Returns [`EdgeError`] if configuration validation fails.
    pub fn validate_check(&self) -> Result<Option<nozdormu_gateway_ir::AutoTlsSpec>, EdgeError> {
        self.validate_check_with_extensions(&crate::extensions::EdgeExtensions::default())
    }

    /// Validates this configuration (including fail-closed WAF availability and profile
    /// compilation against `extensions.waf_engine()`) without binding listeners.
    ///
    /// # Errors
    ///
    /// Returns [`EdgeError`] when validation fails or WAF is requested without an available
    /// [`WafEngine`](nozdormu_edge_proxy::WafEngine).
    pub fn validate_check_with_extensions(
        &self,
        extensions: &crate::extensions::EdgeExtensions,
    ) -> Result<Option<nozdormu_gateway_ir::AutoTlsSpec>, EdgeError> {
        if self.h3_max_window_bytes < 65_536
            || self.h3_max_window_bytes > nozdormu_edge_h3::MAX_H3_MAX_WINDOW_BYTES
        {
            return Err(EdgeError::Config(format!(
                "`h3_max_window_bytes` must be within [65536, {}] bytes",
                nozdormu_edge_h3::MAX_H3_MAX_WINDOW_BYTES
            )));
        }
        if self.mesh.enabled && matches!(self.mode, EdgeMode::Cluster | EdgeMode::Standalone) {
            let cluster = self
                .cluster
                .as_ref()
                .filter(|_| self.mode == EdgeMode::Cluster);
            let (node, tls) = self
                .mesh
                .identity(cluster.map(|cluster| cluster.node_id.trim()))?;
            if let Some(tls) = tls {
                tls.validate(&node)?;
            }
        }
        match self.mode {
            EdgeMode::Standalone => {
                let compiled = self.validate_and_compile()?;
                nozdormu_edge_upstream::UpstreamPoolManager::from_configs(
                    &compiled.upstream_configs,
                )?;
                let sites_list = compiled.site_table.all_sites();
                let need_waf = self.features.waf.allows_activation()
                    && (!compiled.waf_profiles.is_empty()
                        || sites_list.iter().any(|s| {
                            s.waf.mode != nozdormu_proto::WafMode::Off && s.waf.profile_id.is_some()
                        }));
                if need_waf {
                    let engine = extensions.waf_engine();
                    if !engine.is_available() {
                        return Err(EdgeError::Waf(WafError::EngineUnavailable(
                            "standalone configuration enables WAF or defines `[[waf_profiles]]`"
                                .to_owned(),
                        )));
                    }
                    let store = engine.create_store()?;
                    store.reload_profiles_sync(&compiled.waf_profiles)?;
                }
                Ok(compiled.auto_tls)
            }
            EdgeMode::Cluster => {
                let _ = self.validate_cluster()?;
                Ok(None)
            }
            EdgeMode::FileWatch => {
                self.tls.managed_router()?;
                let path = self.gateway_file.as_ref().ok_or_else(|| {
                    EdgeError::Config(
                        "`file-watch` mode requires `gateway_file` (or `--gateway-file`)"
                            .to_owned(),
                    )
                })?;
                let mut opts = nozdormu_gateway_file::FileWatchOptions::new(path);
                opts.allow_automatic_https = self.features.auto_tls.allows_activation();
                let snapshot =
                    nozdormu_gateway_file::FileWatchProvider::new(opts).load_initial()?;
                if snapshot.any_waf_active() {
                    let engine = extensions.waf_engine();
                    if !engine.is_available() {
                        return Err(EdgeError::Waf(WafError::EngineUnavailable(
                            "file-watch gateway configuration enables WAF".to_owned(),
                        )));
                    }
                    let store = engine.create_store()?;
                    store.reload_profiles_sync(&snapshot.waf_profiles)?;
                }
                Ok(snapshot.auto_tls)
            }
            EdgeMode::Kubernetes => {
                self.tls.managed_router()?;
                self.validate_kubernetes()?;
                Ok(None)
            }
        }
    }

    pub(crate) fn validate_kubernetes(&self) -> Result<KubernetesSource, EdgeError> {
        match (&self.kubernetes, &self.cluster) {
            (Some(api), None) => {
                let mut api = api.clone();
                api.global_features.clone_from(&self.features);
                api.validate()?;
                Ok(KubernetesSource::Api(Box::new(api)))
            }
            (None, Some(cluster)) => {
                let agent = cluster.to_agent_config(None)?;
                if !agent.node_id.is_valid() {
                    return Err(EdgeError::Config("invalid WatchHub node ID".into()));
                }
                for url in [&agent.watch_url, &agent.enroll_url] {
                    nozdormu_node::ParsedEndpoint::secure(url)?.server_name()?;
                }
                Ok(KubernetesSource::Watch(Box::new(agent)))
            }
            _ => Err(EdgeError::Config(
                "Kubernetes mode requires either [kubernetes] for the API or [cluster] for WatchHub".into(),
            )),
        }
    }

    #[doc = "Compile the cluster agent and the locally owned listener defaults."]
    #[doc = "# Errors"]
    #[doc = "Rejects invalid cluster, fallback identity and access log settings."]
    pub fn validate_cluster(&self) -> Result<(AgentConfig, Arc<SniCertRouter>), EdgeError> {
        let cluster = self.cluster.as_ref().ok_or_else(|| {
            EdgeError::Config(
                "cluster mode requires a `[cluster]` configuration section".to_owned(),
            )
        })?;
        let agent_cfg = cluster.to_agent_config(None)?;
        let _ = self.access_log.to_access_log_config()?;
        Ok((agent_cfg, self.tls.managed_router()?))
    }

    /// Validates configuration semantics and translates TOML structures into edge-plane DTOs.
    ///
    /// # Errors
    ///
    /// Returns [`EdgeError`] if listeners, certificates, upstream pools, or site references are
    /// invalid.
    pub fn validate_and_compile(&self) -> Result<CompiledStandaloneConfig, EdgeError> {
        if self.mode != EdgeMode::Standalone {
            return Err(EdgeError::Config(
                "non-standalone modes require `EdgeRuntime::start_async`; use `--mode standalone` for synchronous standalone compile"
                    .to_owned(),
            ));
        }

        let (pool_ids, upstream_configs) = compile_upstreams(&self.upstreams)?;
        let site_configs = compile_sites(&self.sites, &self.site_governance, &pool_ids)?;
        let waf_profiles = compile_waf_profiles(&self.waf_profiles)?;
        let governance_table = SiteGovernanceTable::new();
        governance_table.reload_from_sites(&site_configs)?;
        let cert_table = self.tls.standalone_table()?;
        let mut auto_tls = self
            .tls
            .auto_tls
            .clone()
            .filter(|cfg| cfg.enabled && self.features.auto_tls.allows_activation());
        if let Some(spec) = &mut auto_tls {
            spec.compile_local(
                self.listeners.http.first().copied(),
                self.listeners.https.first().copied(),
                site_configs.iter().flat_map(|site| &site.hosts),
                self.tls.certificates.iter().flat_map(|cert| &cert.subjects),
            )
            .map_err(|err| EdgeError::Config(err.to_string()))?;
        }
        let site_table = SiteTable::from_sites(&site_configs);

        Ok(CompiledStandaloneConfig {
            auto_tls: auto_tls.filter(|cfg| cfg.enabled),
            upstream_configs,
            site_table,
            cert_table,
            governance_table,
            waf_profiles,
        })
    }
}

fn compile_upstreams(
    pools: &[StandaloneUpstreamConfig],
) -> Result<(HashSet<String>, Vec<EdgeUpstreamPoolConfig>), EdgeError> {
    let mut pool_ids = HashSet::with_capacity(pools.len());
    let mut upstream_configs = Vec::with_capacity(pools.len());

    for pool in pools {
        if pool.id.trim().is_empty() {
            return Err(EdgeError::Config(
                "upstream pool `id` cannot be empty".to_owned(),
            ));
        }
        if !pool_ids.insert(pool.id.clone()) {
            return Err(EdgeError::Config(format!(
                "duplicate upstream pool id `{}`",
                pool.id
            )));
        }
        if pool.endpoints.is_empty() {
            return Err(EdgeError::Config(format!(
                "upstream pool `{}` must have at least one endpoint",
                pool.id
            )));
        }

        let origin_mtls = pool
            .origin_mtls
            .as_ref()
            .map(load_origin_mtls)
            .transpose()?;

        upstream_configs.push(EdgeUpstreamPoolConfig {
            id: UpstreamPoolId::new(pool.id.clone()),
            endpoints: pool
                .endpoints
                .iter()
                .map(|ep| UpstreamEndpoint {
                    addr: ep.addr.clone(),
                    weight: ep.weight.max(1),
                    tls: ep.tls,
                })
                .collect(),
            lb_policy: pool.lb_policy.into(),
            health_check: HealthCheckConfig {
                enabled: pool.health_check.enabled,
                path: pool.health_check.path.clone(),
                interval_secs: pool.health_check.interval_secs,
                timeout_secs: pool.health_check.timeout_secs,
                unhealthy_threshold: pool.health_check.unhealthy_threshold,
                healthy_threshold: pool.health_check.healthy_threshold,
                expected_statuses: pool.health_check.expected_statuses.clone(),
            },
            origin_sni: pool.origin_sni.clone(),
            origin_mtls,
            pqc_strict: pool.pqc_strict,
        });
    }

    Ok((pool_ids, upstream_configs))
}

fn compile_sites(
    sites: &[StandaloneSiteConfig],
    governance: &[StandaloneSiteGovernanceConfig],
    pool_ids: &HashSet<String>,
) -> Result<Vec<EdgeSiteConfig>, EdgeError> {
    let known_site_ids: HashSet<&str> = sites.iter().map(|s| s.id.as_str()).collect();
    let mut gov_by_site: HashMap<&str, &StandaloneSiteGovernanceConfig> =
        HashMap::with_capacity(governance.len());
    for entry in governance {
        if !known_site_ids.contains(entry.site_id.as_str()) {
            return Err(EdgeError::Config(format!(
                "site_governance references unknown site_id `{}`",
                entry.site_id
            )));
        }
        if gov_by_site.insert(entry.site_id.as_str(), entry).is_some() {
            return Err(EdgeError::Config(format!(
                "duplicate site_governance entry for site_id `{}`",
                entry.site_id
            )));
        }
    }

    let mut site_configs = Vec::with_capacity(sites.len());
    for site in sites {
        if site.id.trim().is_empty() {
            return Err(EdgeError::Config("site `id` cannot be empty".to_owned()));
        }
        if !pool_ids.contains(&site.upstream_pool) {
            return Err(EdgeError::Config(format!(
                "site `{}` references unknown upstream_pool `{}`",
                site.id, site.upstream_pool
            )));
        }
        if let Some(shield) = &site.origin_shield
            && !pool_ids.contains(shield)
        {
            return Err(EdgeError::Config(format!(
                "site `{}` references unknown origin_shield `{shield}`",
                site.id
            )));
        }

        let gov = gov_by_site.get(site.id.as_str()).copied();
        let url_auth = gov.and_then(|g| {
            g.url_auth.as_ref().map(|ua| EdgeUrlAuthConfig {
                secret_id: ua.secret_id.clone(),
                secret: SecretText::new(ua.secret.clone()),
                ttl_secs: ua.ttl_secs,
                param_name: ua.param_name.clone(),
                sign_mode: ua.sign_mode,
            })
        });

        site_configs.push(EdgeSiteConfig {
            automatic_https: std::collections::BTreeMap::new(),
            id: SiteId::new(site.id.clone()),
            tenant_id: TenantId::new("standalone"),
            hosts: site.hosts.clone(),
            upstream_pool: UpstreamPoolId::new(site.upstream_pool.clone()),
            origin_shield: site
                .origin_shield
                .as_ref()
                .map(|s| UpstreamPoolId::new(s.clone())),
            cache_policy: site.cache_policy.clone().map_or_else(
                || CachePolicyConfig {
                    enabled: false,
                    ..Default::default()
                },
                Into::into,
            ),
            rules: gov.map_or_else(Vec::new, |g| g.rules.clone()),
            acl: gov.map_or_else(IpAclConfig::default, |g| g.acl.clone()),
            rate_limit: gov.and_then(|g| g.rate_limit.clone()),
            url_auth,
            compression: gov.map_or_else(CompressionConfig::default, |g| g.compression.clone()),
            waf: gov.map_or_else(SiteWafBinding::default, |g| g.waf.clone()),
            h3_alt_svc: site.h3_alt_svc,
        });
    }
    Ok(site_configs)
}

fn compile_waf_profiles(
    profiles: &[StandaloneWafProfileConfig],
) -> Result<Vec<WafProfileConfig>, EdgeError> {
    let mut seen = HashSet::with_capacity(profiles.len());
    let mut out = Vec::with_capacity(profiles.len());
    for profile in profiles {
        if profile.id.trim().is_empty() {
            return Err(EdgeError::Config(
                "waf_profile `id` cannot be empty".to_owned(),
            ));
        }
        if !seen.insert(profile.id.as_str()) {
            return Err(EdgeError::Config(format!(
                "duplicate waf_profile id `{}`",
                profile.id
            )));
        }

        let mut bundle = Vec::new();
        if let Some(inline) = &profile.directives {
            bundle.push(("/waf.conf".to_owned(), inline.as_bytes().to_vec()));
        }
        for file in &profile.files {
            let bytes = match (&file.content, &file.file_path) {
                (Some(s), _) => s.as_bytes().to_vec(),
                (None, Some(path)) => fs::read(path).map_err(|source| EdgeError::IoPath {
                    path: path.clone(),
                    source,
                })?,
                (None, None) => {
                    return Err(EdgeError::Config(format!(
                        "waf_profile `{}` file `{}` requires `content` or `file_path`",
                        profile.id, file.path
                    )));
                }
            };
            bundle.push((file.path.clone(), bytes));
        }

        if profile.inbound_only || profile.request_body_inspect_limit.is_some() {
            let mut tuning = String::new();
            if profile.inbound_only {
                tuning.push_str("SecResponseBodyAccess Off\n");
            }
            if let Some(limit) = profile.request_body_inspect_limit {
                use std::fmt::Write as _;
                let _ = writeln!(tuning, "SecRequestBodyLimit {limit}");
                let _ = writeln!(tuning, "SecRequestBodyInMemoryLimit {limit}");
                tuning.push_str("SecRequestBodyLimitAction ProcessPartial\n");
            }
            bundle.push(("/__nozdormu_tuning.conf".to_owned(), tuning.into_bytes()));
        }

        let sha = profile
            .content_sha256
            .unwrap_or_else(|| compute_bundle_sha256(&bundle));
        out.push(WafProfileConfig {
            id: WafProfileId::new(profile.id.clone()),
            tenant_id: None,
            content_sha256: sha,
            directives_bundle: bundle,
        });
    }
    Ok(out)
}

/// Validated, ready-to-activate standalone runtime artifacts.
#[derive(Debug)]
pub struct CompiledStandaloneConfig {
    #[doc = "Validated local automation owner."]
    pub auto_tls: Option<nozdormu_gateway_ir::AutoTlsSpec>,
    /// Compiled upstream pool configs.
    pub upstream_configs: Vec<EdgeUpstreamPoolConfig>,
    /// Compiled host-to-site routing table.
    pub site_table: SiteTable,
    /// Compiled TLS SNI / wildcard / IP routing table.
    pub cert_table: CertRoutingTable,
    /// Pre-compiled per-site governance table.
    pub governance_table: SiteGovernanceTable,
    /// Shared WAF profile bundles ready to compile into a [`WafStore`](nozdormu_edge_proxy::WafStore).
    pub waf_profiles: Vec<WafProfileConfig>,
}

impl TlsConfig {
    pub(crate) fn fallback_pairs(&self) -> impl Iterator<Item = &PemCertConfig> {
        self.fallback_cert.iter().chain(&self.fallback_certs)
    }

    pub(crate) fn fallback_keys(&self) -> Result<Vec<Arc<CertifiedKey>>, EdgeError> {
        self.fallback_pairs()
            .enumerate()
            .map(|(index, pair)| {
                let label = format!("fallback certificate {index}");
                let chain = load_pem_field(
                    pair.cert_pem.as_deref(),
                    pair.cert_path.as_deref(),
                    &label,
                    "cert",
                )?;
                let key = load_pem_field(
                    pair.key_pem.as_deref(),
                    pair.key_path.as_deref(),
                    &label,
                    "key",
                )?;
                Ok(certified_key_from_pem_strs(&chain, &key)?)
            })
            .collect()
    }

    pub(crate) fn managed_router(&self) -> Result<Arc<SniCertRouter>, EdgeError> {
        let router = SniCertRouter::new();
        router.set_fallback_certs(self.fallback_keys()?)?;
        Ok(Arc::new(router))
    }

    pub(crate) fn standalone_table(&self) -> Result<CertRoutingTable, EdgeError> {
        let mut table = CertRoutingTable::new().with_fallback_certs(self.fallback_keys()?)?;
        for cert_cfg in &self.certificates {
            let chain = load_pem_field(
                cert_cfg.cert_pem.as_deref(),
                cert_cfg.cert_path.as_deref(),
                &cert_cfg.id,
                "cert",
            )?;
            let key = load_pem_field(
                cert_cfg.key_pem.as_deref(),
                cert_cfg.key_path.as_deref(),
                &cert_cfg.id,
                "key",
            )?;
            table = table.with_pem(&cert_cfg.subjects, &chain, &key)?;
        }
        Ok(table)
    }
}

pub(crate) fn load_origin_mtls(
    mtls: &StandaloneOriginMtlsConfig,
) -> Result<EdgeOriginMtls, EdgeError> {
    let ca_pem = match (&mtls.ca_pem, &mtls.ca_path) {
        (Some(pem), _) => Some(pem.clone()),
        (None, Some(path)) => {
            Some(
                fs::read_to_string(path).map_err(|source| EdgeError::IoPath {
                    path: path.clone(),
                    source,
                })?,
            )
        }
        (None, None) => None,
    };

    if mtls.client_cert_pem.is_none()
        && mtls.client_cert_path.is_none()
        && mtls.client_key_pem.is_none()
        && mtls.client_key_path.is_none()
    {
        return ca_pem.map(EdgeOriginMtls::ServerAuth).ok_or_else(|| {
            EdgeError::Config(
                "origin_mtls needs a server CA or a client certificate and key".into(),
            )
        });
    }
    let client_cert_pem = load_pem_field(
        mtls.client_cert_pem.as_deref(),
        mtls.client_cert_path.as_deref(),
        "origin_mtls",
        "client_cert",
    )?;
    let client_key_pem = load_pem_field(
        mtls.client_key_pem.as_deref(),
        mtls.client_key_path.as_deref(),
        "origin_mtls",
        "client_key",
    )?;
    Ok(EdgeOriginMtls::Mutual {
        client_cert_pem,
        client_key_pem: SecretText::new(client_key_pem),
        ca_pem,
    })
}

fn load_pem_field(
    inline: Option<&str>,
    path: Option<&Path>,
    label: &str,
    field: &str,
) -> Result<String, EdgeError> {
    if let Some(pem) = inline {
        return Ok(pem.to_owned());
    }
    if let Some(p) = path {
        return fs::read_to_string(p).map_err(|source| EdgeError::IoPath {
            path: p.to_path_buf(),
            source,
        });
    }
    Err(EdgeError::Config(format!(
        "certificate `{label}` is missing `{field}_pem` or `{field}_path`"
    )))
}

const fn default_drain_timeout_secs() -> u64 {
    15
}

const fn default_true() -> bool {
    true
}

const fn default_listeners_per_addr() -> usize {
    1
}

fn default_log_level() -> String {
    "info".to_owned()
}

const fn default_weight() -> u32 {
    1
}

fn default_health_path() -> String {
    "/healthz".to_owned()
}

const fn default_interval_secs() -> u64 {
    10
}

const fn default_timeout_secs() -> u64 {
    3
}

const fn default_unhealthy_threshold() -> u32 {
    3
}

const fn default_healthy_threshold() -> u32 {
    2
}

fn default_expected_statuses() -> Vec<u16> {
    vec![200]
}

const fn default_l1_max_bytes() -> usize {
    256 * 1024 * 1024
}

const fn default_l1_max_entries() -> usize {
    65_536
}

const fn default_cache_shards() -> usize {
    16
}

const fn default_front_shards() -> usize {
    4
}

const fn default_chunk_size() -> usize {
    DEFAULT_CHUNK_SIZE
}

const fn default_l2_region_size_bytes() -> usize {
    DEFAULT_REGION_SIZE_BYTES
}

const fn default_l2_max_total_bytes() -> u64 {
    1024 * 1024 * 1024
}

const fn default_l2_write_buffer_bytes() -> usize {
    256 * 1024
}

const fn default_uncacheable_ttl_secs() -> u64 {
    30
}

const fn default_prefetch_queue_capacity() -> usize {
    1024
}

const fn default_prefetch_concurrency() -> usize {
    4
}

const fn default_site_ttl_secs() -> u64 {
    60
}

const fn default_max_object_bytes() -> u64 {
    64 * 1024 * 1024
}

const fn default_heartbeat_interval_ms() -> u64 {
    10_000
}

const fn default_metrics_interval_ms() -> u64 {
    10_000
}

const fn default_waf_audit_flush_interval_ms() -> u64 {
    500
}

const fn default_reconnect_base_delay_ms() -> u64 {
    500
}

const fn default_reconnect_max_delay_ms() -> u64 {
    30_000
}

const fn default_access_log_capacity() -> usize {
    8192
}

const fn default_access_log_flush_ms() -> u64 {
    250
}

const fn default_access_log_batch_size() -> usize {
    256
}
