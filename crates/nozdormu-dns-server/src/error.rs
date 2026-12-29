//! Error types returned by [`crate::DnsServer`] setup, `TLS` loading, and listener binding.

use thiserror::Error;

/// Errors returned while configuring, loading `TLS` material for, or starting [`crate::DnsServer`].
#[derive(Debug, Error)]
pub enum ServerError {
    /// Invalid server, listener, or rate-limiter configuration.
    #[error("configuration error: {0}")]
    Config(String),

    /// Operating system socket or file I/O failure.
    #[error("I/O error during {context}: {source}")]
    Io {
        /// Human-readable operation description.
        context: &'static str,
        /// Underlying OS I/O error.
        #[source]
        source: std::io::Error,
    },

    /// `TLS` certificate, private key, or `CryptoProvider` initialization failure.
    #[error("TLS error: {0}")]
    Tls(String),
    #[doc = "Rejected certificate binding or deployment evidence."]
    #[error("TLS identity: {0}")]
    Certificate(#[from] zilliax::Error),
}
