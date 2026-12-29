//! Pluggable, Pingora-style 5-phase WAF SPI, audit sinks, lazy lifecycle wrapper, and
//! deterministic mock engine for open-source tests.
//!
//! `nozdormu` ships without any proprietary WAF engine dependency. Downstream distributions
//! (e.g. `nozdormu-pro`) implement [`WafEngine`], [`WafProfileStore`], [`StagedWafStore`],
//! [`InboundWafFastHandle`], and [`WafSession`] and inject the engine at runtime via
//! `EdgeExtensions`.

mod audit;
mod error;
pub mod mock;
mod spi;
mod subsystem;

pub use audit::{
    ChannelWafAuditSink, MemoryWafAuditSink, NoopWafAuditSink, WafAuditSink, noop_audit_sink,
};
pub use error::WafError;
pub use spi::{
    InboundWafFastHandle, StagedWafStore, UnsupportedWafEngine, WafConnInfo, WafEngine,
    WafInterruption, WafInterruptionAction, WafProfileStore, WafSession, WafStore,
    compute_bundle_sha256,
};
pub use subsystem::{DEFAULT_WAF_GRACE_PERIOD, WafSubsystem};
