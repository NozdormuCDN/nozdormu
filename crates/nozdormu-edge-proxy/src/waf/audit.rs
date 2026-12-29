//! Bounded, non-blocking OCSF (`class_uid: 4002`) WAF audit sink implementations.

use std::collections::VecDeque;
use std::sync::Arc;

use nozdormu_proto::SiteId;
use parking_lot::Mutex;
use tokio::sync::mpsc;

/// Sink receiving formatted OCSF (`class_uid: 4002`) JSON audit records from Phase 5 logging.
pub trait WafAuditSink: Send + Sync + std::fmt::Debug {
    /// Returns `false` when the sink discards all records, allowing callers to skip Phase 5
    /// snapshot and JSON serialization entirely.
    fn is_enabled(&self) -> bool {
        true
    }

    /// Pushes a single OCSF JSON line (must be non-blocking and bounded).
    fn push_ocsf(&self, site_id: &SiteId, ocsf_json: Vec<u8>);
}

/// Default no-op [`WafAuditSink`] used when WAF audit collection is not attached.
#[derive(Debug, Default)]
pub struct NoopWafAuditSink;

impl WafAuditSink for NoopWafAuditSink {
    fn is_enabled(&self) -> bool {
        false
    }

    fn push_ocsf(&self, _site_id: &SiteId, _ocsf_json: Vec<u8>) {}
}

/// Bounded, non-blocking `tokio::sync::mpsc` channel sink (`try_send`) for forwarding OCSF events
/// to `nozdormu-edge-agent` or local audit writers without stalling request workers.
#[derive(Debug, Clone)]
pub struct ChannelWafAuditSink {
    tx: mpsc::Sender<(SiteId, Vec<u8>)>,
}

impl ChannelWafAuditSink {
    /// Creates a bounded [`ChannelWafAuditSink`] and its paired receiver.
    #[must_use]
    pub fn bounded(capacity: usize) -> (Self, mpsc::Receiver<(SiteId, Vec<u8>)>) {
        let (tx, rx) = mpsc::channel(capacity.max(1));
        (Self { tx }, rx)
    }

    /// Wraps an existing bounded `mpsc::Sender`.
    #[must_use]
    pub fn from_sender(tx: mpsc::Sender<(SiteId, Vec<u8>)>) -> Self {
        Self { tx }
    }
}

impl WafAuditSink for ChannelWafAuditSink {
    fn push_ocsf(&self, site_id: &SiteId, ocsf_json: Vec<u8>) {
        if let Err(err) = self.tx.try_send((site_id.clone(), ocsf_json)) {
            tracing::debug!(site = %site_id, error = %err, "dropping WAF OCSF event: audit channel full or closed");
        }
    }
}

/// Bounded in-memory ring sink useful for tests and diagnostics.
#[derive(Debug)]
pub struct MemoryWafAuditSink {
    max_entries: usize,
    events: Mutex<VecDeque<(SiteId, Vec<u8>)>>,
}

impl Default for MemoryWafAuditSink {
    fn default() -> Self {
        Self::new(1024)
    }
}

impl MemoryWafAuditSink {
    /// Creates a new [`MemoryWafAuditSink`] retaining at most `max_entries` recent OCSF records.
    #[must_use]
    pub fn new(max_entries: usize) -> Self {
        let cap = max_entries.max(1);
        Self {
            max_entries: cap,
            events: Mutex::new(VecDeque::with_capacity(cap.min(256))),
        }
    }

    /// Returns a snapshot of all retained `(SiteId, ocsf_json)` entries.
    #[must_use]
    pub fn snapshot(&self) -> Vec<(SiteId, Vec<u8>)> {
        self.events.lock().iter().cloned().collect()
    }

    /// Returns the number of currently retained OCSF events.
    #[must_use]
    pub fn len(&self) -> usize {
        self.events.lock().len()
    }

    /// Returns `true` when no events have been recorded.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.events.lock().is_empty()
    }
}

impl WafAuditSink for MemoryWafAuditSink {
    fn push_ocsf(&self, site_id: &SiteId, ocsf_json: Vec<u8>) {
        let mut guard = self.events.lock();
        while guard.len() >= self.max_entries {
            guard.pop_front();
        }
        guard.push_back((site_id.clone(), ocsf_json));
    }
}

/// Returns a shared [`NoopWafAuditSink`].
#[must_use]
pub fn noop_audit_sink() -> Arc<dyn WafAuditSink> {
    static NOOP: std::sync::LazyLock<Arc<dyn WafAuditSink>> =
        std::sync::LazyLock::new(|| Arc::new(NoopWafAuditSink));
    Arc::clone(&NOOP)
}
