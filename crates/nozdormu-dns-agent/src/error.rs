//! Errors returned by `nozdormu-dns-agent`.

use std::path::PathBuf;

use thiserror::Error;

/// Error returned by `nozdormu-dns-agent` operations.
#[derive(Debug, Error)]
pub enum AgentError {
    /// Invalid agent configuration.
    #[error("invalid DNS agent configuration: {0}")]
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

    /// `CSPRNG`, `ML-KEM-1024`, `HKDF-SHA384`, or `AES-256-GCM` cryptographic failure.
    #[error("cryptographic error: {0}")]
    Crypto(String),

    /// `TLS` configuration or handshake failure.
    #[error("TLS error: {0}")]
    Tls(String),

    /// `HTTP` client or stream protocol error.
    #[error("HTTP error: {0}")]
    Http(String),

    /// Node enrollment rejected by control plane.
    #[error("enrollment failed with HTTP {status}: {message}")]
    EnrollmentRejected {
        /// `HTTP` status code returned by `/hub/v1/enroll`.
        status: u16,
        /// Diagnostic body returned by the hub.
        message: String,
    },

    /// Cold join attempted without existing credentials or a join token.
    #[error("missing join token and no persisted node identity found in state_dir")]
    MissingJoinToken,

    /// Revision gap or continuity failure requiring full snapshot resynchronization.
    #[error("DNS delta continuity mismatch: {0}")]
    DeltaContinuity(String),

    /// `JSON` serialization or deserialization error.
    #[error("JSON error: {0}")]
    Json(#[from] serde_json::Error),

    /// `postcard` binary framing error.
    #[error("wire protocol error: {0}")]
    Proto(#[from] nozdormu_proto::ProtoError),

    /// `postcard` snapshot codec error.
    #[error("snapshot codec error: {0}")]
    Postcard(#[from] postcard::Error),

    /// `GSLB` / authoritative engine state application error.
    #[error("GSLB engine error: {0}")]
    Gslb(#[from] nozdormu_dns_gslb::GslbError),

    /// `GeoIP` engine error.
    #[error("GeoIP error: {0}")]
    Geo(#[from] nozdormu_dns_geo::GeoError),
}
