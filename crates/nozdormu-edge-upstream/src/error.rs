//! Errors returned by `nozdormu-edge-upstream`.

use nozdormu_proto::UpstreamPoolId;
use thiserror::Error;

/// Error produced when selecting an endpoint, connecting to origin, or forwarding a request.
#[derive(Debug, Error)]
pub enum UpstreamError {
    /// Requested upstream pool identifier does not exist.
    #[error("unknown upstream pool `{0}`")]
    PoolNotFound(UpstreamPoolId),

    /// All endpoints in the pool are unhealthy or have open circuit breakers.
    #[error("no healthy upstream endpoints available in pool `{0}`")]
    NoHealthyEndpoints(UpstreamPoolId),

    /// Endpoint address or SNI configuration is invalid.
    #[error("invalid upstream endpoint `{addr}`: {reason}")]
    InvalidEndpoint {
        /// Endpoint address string.
        addr: String,
        /// Validation failure reason.
        reason: &'static str,
    },

    /// Origin TLS or mTLS configuration could not be constructed.
    #[error("upstream TLS configuration error: {0}")]
    TlsConfig(String),

    /// TCP or TLS connection to upstream failed.
    #[error("upstream connection error: {0}")]
    Connect(#[from] std::io::Error),

    /// HTTP protocol error on upstream connection.
    #[error("upstream HTTP error: {0}")]
    Hyper(#[from] hyper::Error),

    /// HTTP/1.1 framing or header error on direct upstream transport.
    #[error("upstream HTTP/1.1 protocol error: {0}")]
    Protocol(String),

    /// Failed to construct an HTTP request or response.
    #[error("HTTP message build error: {0}")]
    Http(#[from] http::Error),

    /// Upstream connect, handshake, or health probe timed out.
    #[error("upstream operation timed out")]
    Timeout,
}

impl From<zilliax::Error> for UpstreamError {
    fn from(error: zilliax::Error) -> Self {
        Self::TlsConfig(error.to_string())
    }
}
