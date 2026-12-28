//! Errors produced by `nozdormu-edge` configuration, socket binding, and runtime startup.

use std::path::PathBuf;

use thiserror::Error;

/// Error returned by `nozdormu-edge`.
#[derive(Debug, Error)]
pub enum EdgeError {
    /// Failed to read a configuration or certificate file.
    #[error("I/O error at {path}: {source}")]
    IoPath {
        /// File path involved.
        path: PathBuf,
        /// Underlying I/O error.
        source: std::io::Error,
    },

    /// General I/O or socket binding error.
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),

    /// Failed to parse TOML configuration.
    #[error("invalid TOML configuration: {0}")]
    Toml(#[from] toml::de::Error),

    /// Semantic configuration validation failure.
    #[error("invalid configuration: {0}")]
    Config(String),

    /// TLS configuration or certificate validation error.
    #[error("TLS error: {0}")]
    Tls(#[from] nozdormu_edge_tls::TlsError),

    /// HTTP/3 QUIC ingress initialization error.
    #[error("HTTP/3 error: {0}")]
    H3(#[from] nozdormu_edge_h3::H3Error),

    /// Upstream pool initialization error.
    #[error("upstream error: {0}")]
    Upstream(#[from] nozdormu_edge_upstream::UpstreamError),

    /// Cache engine initialization or checkpoint error.
    #[error("cache error: {0}")]
    Cache(#[from] nozdormu_edge_cache::CacheError),

    /// Edge rules, CIDR ACL, or URL Auth compilation error.
    #[error("rules error: {0}")]
    Rules(#[from] nozdormu_edge_rules::RulesError),

    /// WAF profile compilation error.
    #[error("WAF error: {0}")]
    Waf(#[from] nozdormu_edge_waf::WafError),

    /// Cluster agent, enrollment, snapshot, or telemetry error.
    #[error("cluster agent error: {0}")]
    Agent(#[from] nozdormu_edge_agent::AgentError),

    /// L4 proxying or dynamic listener reconciliation error.
    #[error("L4 gateway error: {0}")]
    L4(#[from] nozdormu_gateway_l4::L4Error),

    /// Local TOML/YAML gateway file provider error.
    #[error("gateway file provider error: {0}")]
    FileProvider(#[from] nozdormu_gateway_file::FileProviderError),

    /// Embedded Auto-TLS (`lers-core`) error.
    #[error("Auto-TLS error: {0}")]
    Acme(#[from] nozdormu_edge_acme::AcmeSubsystemError),

    /// Kubernetes API client error.
    #[error("kubernetes client error: {0}")]
    KubeClient(#[from] nozdormu_k8s_client::KubeError),

    /// Kubernetes Gateway API controller error.
    #[error("kubernetes gateway error: {0}")]
    K8s(#[from] nozdormu_gateway_k8s::K8sGatewayError),

    /// Cross-continent directional mesh routing error.
    #[error("mesh routing error: {0}")]
    Mesh(#[from] nozdormu_mesh_te::MeshError),
}
