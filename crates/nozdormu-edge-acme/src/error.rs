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
}
