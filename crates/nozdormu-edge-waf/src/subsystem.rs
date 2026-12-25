//! Lazy runtime lifecycle wrapper around [`WafProfilePool`] with anti-flap grace period.

use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

use arc_swap::ArcSwapOption;
use nozdormu_proto::WafProfileConfig;
use parking_lot::Mutex;
use tokio::sync::Mutex as AsyncMutex;

use crate::error::WafError;
use crate::pool::WafProfilePool;

/// Default anti-flap grace window before dropping compiled WAF profiles after all routes disable WAF.
pub const DEFAULT_WAF_GRACE_PERIOD: Duration = Duration::from_secs(60);

/// Lazy, lock-free handle managing the shared [`WafProfilePool`].
///
/// When dormant (`None`), zero compiled `zephrys` engines or scratch pools are retained in RAM.
pub struct WafSubsystem {
    active: ArcSwapOption<WafProfilePool>,
    epoch: AtomicU64,
    grace_period: Duration,
    dormant_since: Mutex<Option<Instant>>,
    lifecycle_lock: AsyncMutex<()>,
}

impl std::fmt::Debug for WafSubsystem {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("WafSubsystem")
            .field("active", &self.is_active())
            .field("grace_period", &self.grace_period)
            .finish_non_exhaustive()
    }
}

impl WafSubsystem {
    /// Creates a dormant [`WafSubsystem`] using [`DEFAULT_WAF_GRACE_PERIOD`].
    #[must_use]
    pub fn dormant() -> Self {
        Self::dormant_with_grace(DEFAULT_WAF_GRACE_PERIOD)
    }

    /// Creates a dormant [`WafSubsystem`] with a custom anti-flap teardown grace window.
    #[must_use]
    pub fn dormant_with_grace(grace_period: Duration) -> Self {
        Self {
            active: ArcSwapOption::empty(),
            epoch: AtomicU64::new(0),
            grace_period,
            dormant_since: Mutex::new(None),
            lifecycle_lock: AsyncMutex::new(()),
        }
    }

    /// Wraps an already-populated [`WafProfilePool`] as an active [`WafSubsystem`].
    #[must_use]
    pub fn from_pool(pool: Arc<WafProfilePool>) -> Self {
        Self {
            active: ArcSwapOption::from(Some(pool)),
            epoch: AtomicU64::new(0),
            grace_period: DEFAULT_WAF_GRACE_PERIOD,
            dormant_since: Mutex::new(None),
            lifecycle_lock: AsyncMutex::new(()),
        }
    }

    /// Returns a cloned handle to the active [`WafProfilePool`], or `None` when dormant.
    #[must_use]
    pub fn current(&self) -> Option<Arc<WafProfilePool>> {
        self.active.load_full()
    }

    /// Returns `true` when the WAF subsystem currently holds an active [`WafProfilePool`].
    #[must_use]
    pub fn is_active(&self) -> bool {
        self.active.load().is_some()
    }

    /// Combined monotonic epoch bumped on activation, profile publish, or deactivation.
    #[must_use]
    pub fn epoch(&self) -> u64 {
        let base = self.epoch.load(Ordering::Acquire);
        let pool_epoch = self.active.load().as_ref().map_or(0, |p| p.epoch());
        base.wrapping_add(pool_epoch)
    }

    /// Reconciles the WAF subsystem according to whether any active route requires WAF.
    ///
    /// When `want_active` transitions to `false`, the subsystem holds compiled profiles during
    /// `grace_period` to avoid thrashing on rapid config flips; once elapsed, it releases the
    /// pool so RSS drops back to pure-proxy baseline.
    ///
    /// # Errors
    ///
    /// Returns [`WafError`] if compiling any WAF profile fails.
    pub async fn reconcile(
        &self,
        want_active: bool,
        profiles: Vec<WafProfileConfig>,
    ) -> Result<(), WafError> {
        let _guard = self.lifecycle_lock.lock().await;
        if want_active {
            *self.dormant_since.lock() = None;
            if let Some(existing) = self.active.load_full() {
                let staged = existing.staged_copy();
                staged.reload_profiles(profiles).await?;
                existing.publish(staged);
            } else {
                let fresh = WafProfilePool::new();
                fresh.reload_profiles(profiles).await?;
                self.active.store(Some(Arc::new(fresh)));
            }
            self.epoch.fetch_add(1, Ordering::Release);
            return Ok(());
        }

        if self.active.load().is_none() {
            return Ok(());
        }
        let should_drop = {
            let mut since = self.dormant_since.lock();
            if self.grace_period.is_zero() {
                *since = None;
                true
            } else if let Some(ts) = *since {
                if ts.elapsed() >= self.grace_period {
                    *since = None;
                    true
                } else {
                    false
                }
            } else {
                *since = Some(Instant::now());
                false
            }
        };
        if should_drop && let Some(old_pool) = self.active.swap(None) {
            let bump = old_pool.epoch().saturating_add(1);
            self.epoch.fetch_add(bump, Ordering::Release);
        }
        Ok(())
    }

    /// Immediately deactivates the WAF subsystem and drops all compiled profiles without waiting
    /// for the anti-flap grace window.
    pub fn force_deactivate(&self) {
        *self.dormant_since.lock() = None;
        if let Some(old_pool) = self.active.swap(None) {
            let bump = old_pool.epoch().saturating_add(1);
            self.epoch.fetch_add(bump, Ordering::Release);
        }
    }

    /// Returns the deadline at which an active anti-flap grace window expires and the compiled
    /// [`WafProfilePool`] can be reclaimed, or `None` when active or already dormant.
    #[must_use]
    pub fn next_grace_deadline(&self) -> Option<Instant> {
        if self.active.load().is_none() {
            return None;
        }
        (*self.dormant_since.lock()).map(|ts| ts + self.grace_period)
    }

    /// Reclaims the compiled [`WafProfilePool`] if the anti-flap grace window has expired.
    ///
    /// Returns `true` when the pool was actually released, or `false` if still active,
    /// reactivated concurrently, or already dormant.
    pub async fn reclaim_if_grace_expired(&self) -> bool {
        let _guard = self.lifecycle_lock.lock().await;
        if self.active.load().is_none() {
            return false;
        }
        let should_drop = {
            let mut since = self.dormant_since.lock();
            if let Some(ts) = *since
                && ts.elapsed() >= self.grace_period
            {
                *since = None;
                true
            } else {
                false
            }
        };
        if should_drop && let Some(old_pool) = self.active.swap(None) {
            let bump = old_pool.epoch().saturating_add(1);
            self.epoch.fetch_add(bump, Ordering::Release);
            return true;
        }
        false
    }
}

#[cfg(test)]
mod tests {
    use nozdormu_proto::WafProfileId;

    use super::*;
    use crate::pool::compute_bundle_sha256;

    fn sample_profile(id: &str) -> WafProfileConfig {
        let bundle = vec![(
            "/waf.conf".to_owned(),
            b"SecRuleEngine On\nSecResponseBodyAccess Off\n".to_vec(),
        )];
        WafProfileConfig {
            id: WafProfileId::new(id),
            tenant_id: None,
            content_sha256: compute_bundle_sha256(&bundle),
            directives_bundle: bundle,
        }
    }

    #[tokio::test]
    async fn dormant_lazy_activate_grace_hold_and_force_deactivate() {
        let sub = WafSubsystem::dormant_with_grace(Duration::from_secs(60));
        assert!(!sub.is_active());
        assert!(sub.current().is_none());

        let e0 = sub.epoch();
        sub.reconcile(true, vec![sample_profile("p1")])
            .await
            .expect("activate");
        assert!(sub.is_active());
        assert!(sub.epoch() > e0);
        assert!(
            sub.current()
                .expect("pool")
                .get(&WafProfileId::new("p1"))
                .is_some()
        );

        // First disable request starts grace window and retains pool.
        sub.reconcile(false, Vec::new()).await.expect("grace start");
        assert!(sub.is_active());

        // Force deactivate drops pool immediately and bumps epoch.
        let e1 = sub.epoch();
        sub.force_deactivate();
        assert!(!sub.is_active());
        assert!(sub.current().is_none());
        assert!(sub.epoch() > e1);
    }

    #[tokio::test]
    async fn zero_grace_period_deactivates_immediately() {
        let sub = WafSubsystem::dormant_with_grace(Duration::ZERO);
        sub.reconcile(true, vec![sample_profile("p1")])
            .await
            .expect("activate");
        assert!(sub.is_active());
        sub.reconcile(false, Vec::new()).await.expect("deactivate");
        assert!(!sub.is_active());
    }

    #[tokio::test]
    async fn timed_grace_reclaim_drops_pool_after_deadline_and_cancels_on_reactivation() {
        let sub = WafSubsystem::dormant_with_grace(Duration::from_millis(60));
        assert!(sub.next_grace_deadline().is_none());

        sub.reconcile(true, vec![sample_profile("p1")])
            .await
            .expect("activate");
        assert!(sub.next_grace_deadline().is_none());

        // Start grace window; reclaiming immediately must be a no-op.
        sub.reconcile(false, Vec::new()).await.expect("grace start");
        assert!(sub.next_grace_deadline().is_some());
        assert!(!sub.reclaim_if_grace_expired().await);
        assert!(sub.is_active());

        // Reactivating cancels the pending grace deadline.
        sub.reconcile(true, vec![sample_profile("p1")])
            .await
            .expect("reactivate");
        assert!(sub.next_grace_deadline().is_none());
        assert!(sub.is_active());

        // Start grace window again and wait until deadline passes.
        sub.reconcile(false, Vec::new())
            .await
            .expect("grace restart");
        let deadline = sub.next_grace_deadline().expect("deadline set");
        let e_before = sub.epoch();
        tokio::time::sleep_until(tokio::time::Instant::from_std(deadline)).await;
        assert!(sub.reclaim_if_grace_expired().await);
        assert!(!sub.is_active());
        assert!(sub.current().is_none());
        assert!(sub.next_grace_deadline().is_none());
        assert!(sub.epoch() > e_before);
    }
}
