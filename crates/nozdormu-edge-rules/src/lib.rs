#![forbid(unsafe_code)]
//! Pre-upstream traffic governance and `dredge`/`dredge-chimera` rule engine for `nozdormu-edge`.
//!
//! Provides:
//! - [`IpCidrAcl`]: IPv4/IPv6 CIDR binary radix trie ACL with longest-prefix precedence.
//! - [`GcraRateLimiter`]: 64-shard atomic GCRA rate limiter with bounded per-shard key capacity.
//! - [`UrlAuthVerifier`]: Constant-time HMAC-SHA256 signed URL anti-hotlinking verifier.
//! - [`EdgeRuleEngine`]: Multi-pattern `dredge` + `dredge-chimera` rewrite/redirect/header/cache rules.
//! - [`canonicalize_request_accept_encoding`]: `Accept-Encoding` normalization (`br` > `gzip` > `identity`).
//! - [`SiteGovernanceTable`]: Lock-free `ArcSwap` governance registry per [`SiteId`](nozdormu_proto::SiteId).

pub mod acl;
pub mod encoding;
pub mod error;
pub mod rate_limit;
pub mod rules;
pub mod table;
pub mod url_auth;

pub use acl::{AclAction, IpCidrAcl};
pub use encoding::{
    AcceptedEncodings, CanonicalEncoding, canonicalize_accept_encoding_str,
    canonicalize_request_accept_encoding, parse_accept_encoding, parse_accept_encoding_str,
};
pub use error::RulesError;
pub use rate_limit::{
    DEFAULT_SHARD_CAPACITY, GcraRateLimiter, RATE_LIMIT_SHARDS, RateLimitDecision,
};
pub use rules::{EdgeRuleEngine, RuleEvalOutcome, dredge_scan_block};
pub use table::{CompiledSiteGovernance, SiteGovernanceTable};
pub use url_auth::{UrlAuthDecision, UrlAuthVerifier, build_signed_path, sign_url_token};
