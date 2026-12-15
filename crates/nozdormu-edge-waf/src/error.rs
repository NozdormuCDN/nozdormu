//! Error types for `nozdormu-edge-waf`.

use thiserror::Error;

/// Errors produced when compiling WAF directive bundles or inspecting request/response bodies.
#[derive(Debug, Error)]
pub enum WafError {
    /// Failed to compile a [`WafProfileConfig`](nozdormu_proto::WafProfileConfig) bundle.
    #[error("failed to compile WAF profile `{profile_id}`: {reason}")]
    Compile {
        /// Profile identifier.
        profile_id: String,
        /// Underlying `SecLang` / compiler error.
        reason: String,
    },

    /// Background `spawn_blocking` compilation task panicked or was cancelled.
    #[error("background WAF compile task failed for `{profile_id}`: {reason}")]
    TaskJoin {
        /// Profile identifier.
        profile_id: String,
        /// Task join failure description.
        reason: String,
    },

    /// Request or response body inspection error from `zephrys`.
    #[error("WAF body inspection error: {0}")]
    Body(#[from] zephrys::BodyError),
}
