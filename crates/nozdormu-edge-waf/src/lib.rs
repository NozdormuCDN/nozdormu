#![forbid(unsafe_code)]
//! Content-hashed shared `zephrys` WAF profile pool, per-site runtime exemption overlay, and
//! 5-phase zero-copy streaming orchestration for `nozdormu-edge`.

pub mod audit;
pub mod builtin;
pub mod error;
pub mod orchestrator;
pub mod pool;
pub mod subsystem;

pub use audit::{
    ChannelWafAuditSink, MemoryWafAuditSink, NoopWafAuditSink, WafAuditSink, noop_audit_sink,
};
pub use builtin::{
    BUILTIN_FAST_SEMANTIC_ALIAS, BUILTIN_FAST_SEMANTIC_PROFILE_ID, BUILTIN_SEMANTIC_ALIAS,
    BUILTIN_SEMANTIC_PROFILE_ID, get_builtin_profile, is_builtin_profile,
};
pub use error::WafError;
pub use orchestrator::{
    InboundWafHandle, WafConnInfo, WafInterruption, WafInterruptionAction, WafTransaction,
    apply_site_overlay,
};
pub use pool::{WafProfilePool, compute_bundle_sha256};
pub use subsystem::{DEFAULT_WAF_GRACE_PERIOD, WafSubsystem};
