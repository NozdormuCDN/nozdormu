#![forbid(unsafe_code)]
//! Content-hashed shared `zephrys` WAF profile pool, per-site runtime exemption overlay, and
//! 5-phase zero-copy streaming orchestration for `nozdormu-edge`.

pub mod audit;
pub mod error;
pub mod orchestrator;
pub mod pool;

pub use audit::{
    ChannelWafAuditSink, MemoryWafAuditSink, NoopWafAuditSink, WafAuditSink, noop_audit_sink,
};
pub use error::WafError;
pub use orchestrator::{
    WafConnInfo, WafInterruption, WafInterruptionAction, WafTransaction, apply_site_overlay,
};
pub use pool::{WafProfilePool, compute_bundle_sha256};
