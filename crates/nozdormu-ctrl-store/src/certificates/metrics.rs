use std::sync::Mutex;
use std::sync::atomic::{AtomicU64, Ordering};

use serde::{Deserialize, Serialize};

use super::CertificateLifecycle;

#[doc = "Committed issuance and rollout counters for a single binding."]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct CertificateActivity {
    #[doc = "Accepted ACME orders with a saved issuer URL."]
    pub orders: u64,
    #[doc = "Successful claims of scheduled work."]
    pub claims: u64,
    #[doc = "Total milliseconds from scheduled availability to claim."]
    pub queue_delay_ms: u64,
    #[doc = "Claims resuming a pending operation or following a failure."]
    pub retries: u64,
    #[doc = "Deployments with a fresh observation from the last outstanding recipient."]
    pub deliveries: u64,
    #[doc = "Total milliseconds from publication to the final observation."]
    pub delivery_lag_ms: u64,
}

impl CertificateLifecycle {
    pub(super) fn measure(&mut self, old: Option<&Self>, now: u64) {
        let state = &self.state;
        let prior = old.map(|record| &record.state);
        if prior.map_or_else(|| state.pending.is_some(), |s| state.epoch > s.epoch) {
            self.activity.claims += 1;
            self.activity.retries +=
                u64::from(prior.is_some_and(|s| s.pending.is_some() || s.failures > 0));
            if let Some(start) = self.queued_at_ms {
                self.activity.queue_delay_ms = self
                    .activity
                    .queue_delay_ms
                    .saturating_add(now.saturating_sub(start));
            }
        }
        if state.next_action != prior.and_then(|s| s.next_action)
            || prior.is_some_and(|s| !s.intent.same_issuance(&state.intent))
        {
            self.queued_at_ms = state.next_action.map(|at| {
                u64::try_from(at)
                    .unwrap_or_default()
                    .saturating_mul(1000)
                    .max(now)
            });
        }
        if state.order_url().is_some() && prior.and_then(|s| s.order_url()).is_none() {
            self.activity.orders += 1;
        }
        if prior.is_none_or(|s| s.deployment != state.deployment) {
            self.published_at_ms = (state.serving().is_some()
                && state.pending_targets().next().is_some())
            .then_some(now);
        } else if let Some(start) = self.published_at_ms
            && state.pending_targets().next().is_none()
        {
            self.published_at_ms = None;
            self.activity.deliveries += 1;
            self.activity.delivery_lag_ms = self
                .activity
                .delivery_lag_ms
                .saturating_add(now.saturating_sub(start));
        }
    }
}

#[doc = "Fixed observation keys without certificate, tenant or recipient labels."]
pub type CertificateSamples = [(&'static str, u64); 7];

#[derive(Debug, Default)]
pub(crate) struct CertificateMetrics {
    totals: Mutex<CertificateActivity>,
    stale_writes: AtomicU64,
}

impl CertificateMetrics {
    pub(super) fn stale_write(&self) {
        self.stale_writes.fetch_add(1, Ordering::Relaxed);
    }

    pub(crate) fn committed(&self, before: CertificateActivity, after: CertificateActivity) {
        if before == after {
            return;
        }
        let mut totals = self
            .totals
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        totals.orders = totals.orders.saturating_add(after.orders - before.orders);
        totals.claims = totals.claims.saturating_add(after.claims - before.claims);
        totals.retries = totals
            .retries
            .saturating_add(after.retries - before.retries);
        totals.queue_delay_ms = totals
            .queue_delay_ms
            .saturating_add(after.queue_delay_ms - before.queue_delay_ms);
        totals.deliveries = totals
            .deliveries
            .saturating_add(after.deliveries - before.deliveries);
        totals.delivery_lag_ms = totals
            .delivery_lag_ms
            .saturating_add(after.delivery_lag_ms - before.delivery_lag_ms);
    }

    pub(crate) fn snapshot(&self) -> CertificateSamples {
        let totals = self
            .totals
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        [
            ("certificate_orders_total", totals.orders),
            ("certificate_retries_total", totals.retries),
            ("certificate_claims_total", totals.claims),
            ("certificate_queue_delay_ms_total", totals.queue_delay_ms),
            ("certificate_deliveries_total", totals.deliveries),
            ("certificate_delivery_lag_ms_total", totals.delivery_lag_ms),
            (
                "certificate_stale_writes_total",
                self.stale_writes.load(Ordering::Relaxed),
            ),
        ]
    }
}
