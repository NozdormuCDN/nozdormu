//! Error types for `nozdormu-edge-rules`.

use thiserror::Error;

/// Errors produced when compiling site governance rules, CIDR ACLs, or URL Auth settings.
#[derive(Debug, Error)]
pub enum RulesError {
    /// Invalid IPv4 or IPv6 CIDR string in [`IpAclConfig`](nozdormu_proto::IpAclConfig).
    #[error("invalid CIDR `{cidr}`: {reason}")]
    InvalidCidr {
        /// Original CIDR string.
        cidr: String,
        /// Reason parsing failed.
        reason: String,
    },

    /// Failed to compile `dredge` or `dredge-chimera` rule pattern(s).
    #[error("failed to compile edge rule {rule_id} (`{pattern}`): {reason}")]
    RuleCompile {
        /// Rule identifier.
        rule_id: u32,
        /// Regex expression.
        pattern: String,
        /// Underlying compiler error.
        reason: String,
    },

    /// Invalid HTTP header name or value in a rule action.
    #[error("invalid header `{name}` in rule {rule_id}: {reason}")]
    InvalidHeader {
        /// Rule identifier.
        rule_id: u32,
        /// Header name.
        name: String,
        /// Parse error description.
        reason: String,
    },
}
