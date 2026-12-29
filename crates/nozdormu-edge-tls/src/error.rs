//! Errors produced by `nozdormu-edge-tls`.

use thiserror::Error;

/// Error returned when loading certificates, building TLS configs, or managing ACME challenges.
#[derive(Debug, Error)]
pub enum TlsError {
    #[doc = "Certificate validation failed."]
    #[error(transparent)]
    Certificate(#[from] zilliax::Error),
    /// Failed to build a `rustls` server configuration.
    #[error("rustls configuration error: {0}")]
    Rustls(#[from] rustls::Error),

    /// Failed to build a downstream client mTLS certificate verifier.
    #[error("client mTLS verifier error: {0}")]
    ClientVerifier(String),

    /// TLS accept or I/O error.
    #[error("TLS handshake I/O error: {0}")]
    Io(#[from] std::io::Error),
}
