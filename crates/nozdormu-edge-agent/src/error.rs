//! Errors produced by `nozdormu-edge-agent`.

use std::path::PathBuf;

use thiserror::Error;

/// Error returned by `nozdormu-edge-agent` operations.
#[derive(Debug, Error)]
pub enum AgentError {
    #[doc = "A previous WatchHub schema requires an authoritative snapshot."]
    #[error("the authenticated snapshot uses a different WatchHub schema")]
    SnapshotSchema,

    /// Invalid agent configuration.
    #[error("invalid agent configuration: {0}")]
    Config(String),

    /// Filesystem I/O error with associated path.
    #[error("I/O error at {path}: {source}")]
    IoPath {
        /// File path involved.
        path: PathBuf,
        /// Underlying I/O error.
        source: std::io::Error,
    },

    /// General I/O error.
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),

    /// CSPRNG or AEAD cryptographic failure.
    #[error("cryptographic error: {0}")]
    Crypto(String),

    /// TLS configuration or handshake failure.
    #[error("TLS error: {0}")]
    Tls(String),

    /// HTTP client/server or URL parsing error.
    #[error("HTTP error: {0}")]
    Http(String),

    /// Node enrollment rejected by control plane.
    #[error("enrollment failed with HTTP {status}: {message}")]
    EnrollmentRejected {
        /// HTTP status code returned by `/hub/v1/enroll`.
        status: u16,
        /// Diagnostic body returned by the hub.
        message: String,
    },

    /// Cold join attempted without existing credentials or a join token.
    #[error("missing join token and no persisted node identity found in state_dir")]
    MissingJoinToken,

    /// JSON serialization or deserialization error.
    #[error("JSON error: {0}")]
    Json(#[from] serde_json::Error),

    /// `postcard` binary serialization or framing error.
    #[error("wire protocol error: {0}")]
    Proto(#[from] nozdormu_proto::ProtoError),

    /// `postcard` snapshot encoding/decoding error.
    #[error("snapshot codec error: {0}")]
    Postcard(#[from] postcard::Error),

    /// TLS certificate routing or ACME challenge error.
    #[error("edge TLS error: {0}")]
    EdgeTls(#[from] nozdormu_edge_tls::TlsError),

    /// Upstream pool compilation error.
    #[error("edge upstream error: {0}")]
    EdgeUpstream(#[from] nozdormu_edge_upstream::UpstreamError),

    /// Governance rules compilation error.
    #[error("edge rules error: {0}")]
    EdgeRules(#[from] nozdormu_edge_rules::RulesError),

    /// WAF compilation error.
    #[error("edge WAF error: {0}")]
    EdgeWaf(#[from] nozdormu_edge_waf::WafError),

    /// Cache engine error.
    #[error("edge cache error: {0}")]
    EdgeCache(#[from] nozdormu_edge_cache::CacheError),
}
