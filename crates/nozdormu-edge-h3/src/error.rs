//! Error types for the HTTP/3 QUIC ingress crate.

use thiserror::Error;

/// Errors returned by `nozdormu-edge-h3` server setup or runtime operations.
#[derive(Debug, Error)]
pub enum H3Error {
    /// Failed to construct the `rustls` TLS 1.3 configuration.
    #[error("TLS configuration error: {0}")]
    Tls(#[from] rustls::Error),

    /// Failed to wrap the `rustls::ServerConfig` into a `quinn` QUIC TLS config.
    #[error("QUIC TLS configuration error: {0}")]
    QuicTls(#[from] quinn::crypto::rustls::NoInitialCipherSuite),

    /// Underlying UDP socket or QUIC endpoint I/O failure.
    #[error("UDP/QUIC I/O error: {0}")]
    Io(#[from] std::io::Error),
}
