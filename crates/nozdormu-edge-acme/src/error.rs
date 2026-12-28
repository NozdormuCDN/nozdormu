//! Errors produced by `nozdormu-edge-acme`.

use thiserror::Error;

/// Error returned by [`AutoTlsSubsystem`](crate::AutoTlsSubsystem) activation, store loading, or
/// ACME client configuration.
#[derive(Debug, Error)]
pub enum AcmeSubsystemError {
    #[doc = "Local certificate lifecycle failure."]
    #[error(transparent)]
    Lifecycle(#[from] zilliax::Error),
    /// Invalid `AutoTlsSpec` configuration.
    #[error("invalid Auto-TLS config: {0}")]
    Config(String),

    /// Invalid ACME directory URL or contact URL.
    #[error("invalid URL `{raw}`: {reason}")]
    Url {
        /// Original URL string.
        raw: String,
        /// Parser error message.
        reason: String,
    },

    /// Invalid domain / IP subject identifier.
    #[error("invalid ACME subject `{subject}`: {reason}")]
    Subject {
        /// Raw subject string.
        subject: String,
        /// Validation error message.
        reason: String,
    },

    /// Failed to initialize HTTP transport for `lers-core`.
    #[error("ACME HTTP transport error: {0}")]
    Http(#[from] lers::http::HttpError),

    /// Storage error while reading cached certs or accounts.
    #[error("ACME storage error: {0}")]
    Storage(#[from] lers::storage::StorageError),

    /// TLS certificate parsing error.
    #[error("TLS certificate error: {0}")]
    Tls(#[from] nozdormu_edge_tls::TlsError),
}
