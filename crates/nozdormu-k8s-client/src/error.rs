//! Errors returned by `nozdormu-k8s-client`.

use thiserror::Error;

/// Error returned by Kubernetes API operations, authentication, TLS setup, or watch streaming.
#[derive(Debug, Error)]
pub enum KubeError {
    /// Invalid client configuration or kubeconfig.
    #[error("kubernetes client config error: {0}")]
    Config(String),

    /// Failed to load or reload credentials (`ServiceAccount` token or client cert).
    #[error("kubernetes auth error: {0}")]
    Auth(String),

    /// TLS configuration or handshake failure.
    #[error("kubernetes TLS error: {0}")]
    Tls(String),

    /// HTTP transport or protocol error.
    #[error("kubernetes HTTP error: {0}")]
    Http(String),

    /// Structured non-2xx Kubernetes API Status response.
    #[error("kubernetes API error {status} ({reason}): {message}")]
    ApiStatus {
        /// HTTP status code.
        status: u16,
        /// Kubernetes status reason (e.g. `"NotFound"`, `"Conflict"`, `"Expired"`).
        reason: String,
        /// Human-readable error message.
        message: String,
    },

    /// `410 Gone` / `Expired` watch resource version; caller must perform a full relist.
    #[error("kubernetes watch resourceVersion expired (410 Gone)")]
    Gone410,

    /// JSON serialization/deserialization error.
    #[error("kubernetes JSON error: {0}")]
    Json(#[from] serde_json::Error),

    /// Watch stream ended cleanly or unexpectedly.
    #[error("kubernetes watch stream closed")]
    WatchClosed,

    /// Filesystem or network I/O error.
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
}

impl KubeError {
    /// Returns `true` if this error signals an expired `resourceVersion` (`410 Gone`).
    #[must_use]
    pub fn is_gone_410(&self) -> bool {
        matches!(self, Self::Gone410)
            || matches!(self, Self::ApiStatus { status: 410, .. })
            || matches!(self, Self::ApiStatus { reason, .. } if reason == "Expired")
    }

    /// Returns `true` if the target resource or CRD endpoint returned `404 Not Found`.
    #[must_use]
    pub const fn is_not_found(&self) -> bool {
        matches!(self, Self::ApiStatus { status: 404, .. })
    }

    /// Returns `true` if optimistic concurrency rejected the write (`409 Conflict`).
    #[must_use]
    pub const fn is_conflict(&self) -> bool {
        matches!(self, Self::ApiStatus { status: 409, .. })
    }
}
