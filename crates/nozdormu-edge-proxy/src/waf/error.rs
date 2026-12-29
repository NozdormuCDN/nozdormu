//! Error types for the pluggable WAF SPI.

use thiserror::Error;

/// Errors produced when validating, compiling, or running a [`WafEngine`](crate::waf::WafEngine).
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum WafError {
    /// Returned fail-closed when WAF activation or profile compilation is requested without an
    /// embedded [`WafEngine`](crate::waf::WafEngine).
    #[error(
        "WAF engine is unavailable in this build ({0}); embed a `WafEngine` implementation (e.g. `nozdormu-pro`)"
    )]
    EngineUnavailable(String),

    /// Failed to compile a [`WafProfileConfig`](nozdormu_proto::WafProfileConfig) bundle.
    #[error("failed to compile WAF profile `{profile_id}`: {reason}")]
    Compile {
        /// Profile identifier.
        profile_id: String,
        /// Underlying rule compiler error.
        reason: String,
    },

    /// Background compilation task panicked or was cancelled.
    #[error("background WAF compile task failed for `{profile_id}`: {reason}")]
    TaskJoin {
        /// Profile identifier.
        profile_id: String,
        /// Task join failure description.
        reason: String,
    },

    /// Request or response body inspection error from the active engine.
    #[error("WAF body inspection error: {0}")]
    Body(String),
}
