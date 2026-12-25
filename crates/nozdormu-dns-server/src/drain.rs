//! In-flight connection tracking and graceful drain coordination.

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::time::Duration;

use tokio::sync::Notify;

/// Tracks active in-flight connections/requests across protocol listeners for graceful draining.
#[derive(Debug, Default)]
pub(crate) struct DrainTracker {
    active: AtomicUsize,
    draining: AtomicBool,
    zero_notify: Notify,
}

impl DrainTracker {
    pub(crate) fn new() -> Arc<Self> {
        Arc::new(Self::default())
    }

    pub(crate) fn mark_draining(&self) {
        self.draining.store(true, Ordering::Release);
    }

    pub(crate) fn is_draining(&self) -> bool {
        self.draining.load(Ordering::Acquire)
    }

    pub(crate) fn enter(self: &Arc<Self>) -> DrainGuard {
        self.active.fetch_add(1, Ordering::AcqRel);
        DrainGuard {
            tracker: Arc::clone(self),
        }
    }

    pub(crate) fn active_count(&self) -> usize {
        self.active.load(Ordering::Acquire)
    }

    pub(crate) async fn wait_drained(&self, timeout: Duration) -> bool {
        if self.active.load(Ordering::Acquire) == 0 {
            return true;
        }
        let deadline = tokio::time::Instant::now() + timeout;
        loop {
            let notified = self.zero_notify.notified();
            if self.active.load(Ordering::Acquire) == 0 {
                return true;
            }
            let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
            if remaining.is_zero() {
                return self.active.load(Ordering::Acquire) == 0;
            }
            if tokio::time::timeout(remaining, notified).await.is_err() {
                return self.active.load(Ordering::Acquire) == 0;
            }
        }
    }
}

/// RAII guard decrementing [`DrainTracker::active`] on drop.
#[derive(Debug)]
pub(crate) struct DrainGuard {
    tracker: Arc<DrainTracker>,
}

impl Drop for DrainGuard {
    fn drop(&mut self) {
        if self.tracker.active.fetch_sub(1, Ordering::AcqRel) == 1 {
            self.tracker.zero_notify.notify_waiters();
        }
    }
}
