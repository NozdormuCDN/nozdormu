//! Error types for the `nozdormu-mesh-te` directional mesh routing and QUIC relay crate.

use thiserror::Error;

/// Errors emitted by `nozdormu-mesh-te` crypto, framing, probing, CSPF, or relay subsystems.
#[derive(Debug, Error)]
pub enum MeshError {
    #[doc = "Invalid relay certificate, key, trust anchor or node principal."]
    #[error(transparent)]
    Credential(#[from] zilliax::Error),
    #[doc = "TLS provider or path validation error."]
    #[error(transparent)]
    Tls(#[from] rustls::Error),
    /// Cryptographic key derivation or HMAC failure.
    #[error("mesh crypto error: {0}")]
    Crypto(String),
    /// Malformed or unauthenticated wire frame.
    #[error("mesh wire frame error: {0}")]
    Wire(String),
    /// Configuration or address resolution error.
    #[error("mesh config error: {0}")]
    Config(String),
    /// Underlying socket or QUIC I/O error.
    #[error("mesh I/O error: {0}")]
    Io(#[from] std::io::Error),
    /// QUIC connection or stream error.
    #[error("mesh QUIC error: {0}")]
    Quic(String),
    /// Loop detected or relay hop budget exhausted.
    #[error("mesh relay loop/budget rejected: {0}")]
    LoopRejected(String),
}
