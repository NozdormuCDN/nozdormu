//! Lazy runtime lifecycle wrapper around [`WafStore`] with anti-flap grace period.

use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

use arc_swap::ArcSwapOption;
use nozdormu_proto::WafProfileConfig;
use parking_lot::Mutex;
use tokio::sync::Mutex as AsyncMutex;

use crate::waf::error::WafError;
use crate::waf::spi::{UnsupportedWafEngine, WafEngine, WafStore};

/// Default anti-flap grace window before tearing down an inactive [`WafStore`].
pub const DEFAULT_WAF_GRACE_PERIOD: Duration = Duration::from_secs(60);

/// Lazy, lock-free handle managing the active [`WafStore`].
///
/// When no route enables WAF, the store remains `None` (zero compiled rule memory overhead).
/// Once a route requires WAF, [`WafSubsystem::reconcile`] asks the injected [`WafEngine`] to
/// materialize and populate a store, failing closed with [`WafError::EngineUnavailable`] if no
/// engine is registered.
pub struct WafSubsystem {
    engine: Arc<dyn WafEngine>,
    active: ArcSwapOption<WafStore>,
    grace_period: Duration,
    epoch: AtomicU64,
    dormant_since: Mutex<Option<Instant>>,
    lifecycle_lock: AsyncMutex<()>,
}

impl std::fmt::Debug for WafSubsystem {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("WafSubsystem")
            .field("engine", &self.engine.name())
            .field("active", &self.active.load().is_some())
            .field("grace_period", &self.grace_period)
            .finish_non_exhaustive()
    }
}

impl WafSubsystem {
    /// Creates a dormant [`WafSubsystem`] backed by [`UnsupportedWafEngine`] using
    /// [`DEFAULT_WAF_GRACE_PERIOD`].
    #[must_use]
    pub fn dormant() -> Self {
        Self::with_engine_and_grace(Arc::new(UnsupportedWafEngine), DEFAULT_WAF_GRACE_PERIOD)
    }

    /// Creates a dormant [`WafSubsystem`] backed by `engine` using [`DEFAULT_WAF_GRACE_PERIOD`].
    #[must_use]
    pub fn dormant_with_engine(engine: Arc<dyn WafEngine>) -> Self {
        Self::with_engine_and_grace(engine, DEFAULT_WAF_GRACE_PERIOD)
    }

    /// Creates a dormant [`WafSubsystem`] backed by [`UnsupportedWafEngine`] with a custom
    /// anti-flap teardown grace window.
    #[must_use]
    pub fn dormant_with_grace(grace_period: Duration) -> Self {
        Self::with_engine_and_grace(Arc::new(UnsupportedWafEngine), grace_period)
    }

    /// Creates a dormant [`WafSubsystem`] backed by `engine` with a custom grace window.
    #[must_use]
    pub fn with_engine_and_grace(engine: Arc<dyn WafEngine>, grace_period: Duration) -> Self {
        Self {
            engine,
            active: ArcSwapOption::empty(),
            grace_period,
            epoch: AtomicU64::new(0),
            dormant_since: Mutex::new(None),
            lifecycle_lock: AsyncMutex::new(()),
        }
    }

    /// Wraps an already-populated [`WafStore`] as an active [`WafSubsystem`] (or remains dormant
    /// when `store` is unavailable, such as [`WafStore::unsupported`]).
    #[must_use]
    pub fn from_store(store: WafStore) -> Self {
        Self::from_engine_and_store(Arc::new(UnsupportedWafEngine), store)
    }

    /// Wraps an already-populated [`WafStore`] together with its owning [`WafEngine`].
    ///
    /// When `store.is_available()` is `false` (for example, [`WafStore::unsupported`] in default
    /// open-source Cluster mode), the subsystem stays dormant (`is_active() == false`, epoch `0`)
    /// so telemetry gauges and pure-passthrough routing remain accurate.
    #[must_use]
    pub fn from_engine_and_store(engine: Arc<dyn WafEngine>, store: WafStore) -> Self {
        let available = store.is_available();
        Self {
            engine,
            active: if available {
                ArcSwapOption::new(Some(Arc::new(store)))
            } else {
                ArcSwapOption::empty()
            },
            grace_period: DEFAULT_WAF_GRACE_PERIOD,
            epoch: AtomicU64::new(u64::from(available)),
            dormant_since: Mutex::new(None),
            lifecycle_lock: AsyncMutex::new(()),
        }
    }

    /// Returns the injected [`WafEngine`] name.
    #[must_use]
    pub fn engine_name(&self) -> &'static str {
        self.engine.name()
    }

    /// Returns `true` when either the injected [`WafEngine`] or the active [`WafStore`] is
    /// available for WAF execution.
    #[must_use]
    pub fn is_engine_available(&self) -> bool {
        self.engine.is_available()
            || self
                .active
                .load()
                .as_ref()
                .is_some_and(|s| s.is_available())
    }

    /// Returns a cloned handle to the active [`WafStore`], or `None` when dormant.
    #[must_use]
    pub fn current(&self) -> Option<WafStore> {
        self.active.load_full().map(|arc| (*arc).clone())
    }

    /// Returns `true` when the WAF subsystem currently holds an active [`WafStore`].
    #[must_use]
    pub fn is_active(&self) -> bool {
        self.active.load().is_some()
    }

    /// Combined monotonic epoch bumped on activation, profile publish, or deactivation.
    #[must_use]
    pub fn epoch(&self) -> u64 {
        let base = self.epoch.load(Ordering::Acquire);
        let store_epoch = self.active.load().as_ref().map_or(0, |s| s.epoch());
        base.wrapping_add(store_epoch)
    }

    /// Reconciles the WAF subsystem according to whether any active route requires WAF.
    ///
    /// When `want_active` transitions to `false`, the subsystem holds compiled profiles during
    /// `grace_period` to avoid thrashing on rapid config flips; once elapsed, it releases the
    /// store so memory drops back to pure-proxy baseline.
    ///
    /// # Errors
    ///
    /// Returns [`WafError::EngineUnavailable`] if `want_active` is `true` and no [`WafEngine`] is
    /// registered, or [`WafError::Compile`] if compiling any profile fails.
    pub async fn reconcile(
        &self,
        want_active: bool,
        profiles: Vec<WafProfileConfig>,
    ) -> Result<(), WafError> {
        let _guard = self.lifecycle_lock.lock().await;
        if want_active {
            if !self.is_engine_available() {
                return Err(WafError::EngineUnavailable(
                    "cannot activate WAF without a registered WafEngine".to_owned(),
                ));
            }
            *self.dormant_since.lock() = None;
            if let Some(existing) = self.active.load_full() {
                existing.reload_profiles(profiles).await?;
            } else {
                let fresh = self.engine.create_store()?;
                if !fresh.is_available() {
                    return Err(WafError::EngineUnavailable(
                        "registered WafEngine returned an unavailable store".to_owned(),
                    ));
                }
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
        if should_drop && let Some(old_store) = self.active.swap(None) {
            let bump = old_store.epoch().saturating_add(1);
            self.epoch.fetch_add(bump, Ordering::Release);
        }
        Ok(())
    }

    /// Immediately deactivates the WAF subsystem and drops all compiled profiles without waiting
    /// for the anti-flap grace window.
    pub fn force_deactivate(&self) {
        *self.dormant_since.lock() = None;
        if let Some(old_store) = self.active.swap(None) {
            let bump = old_store.epoch().saturating_add(1);
            self.epoch.fetch_add(bump, Ordering::Release);
        }
    }

    /// Returns the deadline at which an active anti-flap grace window expires and the compiled
    /// [`WafStore`] can be reclaimed, or `None` when active or already dormant.
    #[must_use]
    pub fn next_grace_deadline(&self) -> Option<Instant> {
        if self.active.load().is_none() {
            return None;
        }
        (*self.dormant_since.lock()).map(|ts| ts + self.grace_period)
    }

    /// Reclaims the compiled [`WafStore`] if the anti-flap grace window has expired.
    ///
    /// Returns `true` when the store was actually released, or `false` if still active,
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
        if should_drop && let Some(old_store) = self.active.swap(None) {
            let bump = old_store.epoch().saturating_add(1);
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
    use crate::waf::mock::MockWafEngine;
    use crate::waf::spi::compute_bundle_sha256;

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
    async fn dormant_without_engine_fails_closed() {
        let sub = WafSubsystem::dormant();
        assert!(!sub.is_active());
        assert!(!sub.is_engine_available());
        assert!(matches!(
            sub.reconcile(true, Vec::new()).await,
            Err(WafError::EngineUnavailable(_))
        ));
        assert!(matches!(
            sub.reconcile(true, vec![sample_profile("p1")]).await,
            Err(WafError::EngineUnavailable(_))
        ));
        assert!(!sub.is_active());
    }

    #[tokio::test]
    async fn dormant_lazy_activate_grace_hold_and_force_deactivate() {
        let sub =
            WafSubsystem::with_engine_and_grace(Arc::new(MockWafEngine), Duration::from_secs(60));
        assert!(!sub.is_active());
        assert!(sub.current().is_none());

        let e0 = sub.epoch();
        sub.reconcile(true, vec![sample_profile("p1")])
            .await
            .unwrap_or_else(|_| unreachable!());
        assert!(sub.is_active());
        assert!(sub.epoch() > e0);
        assert!(
            sub.current()
                .is_some_and(|s| s.has_profile(&WafProfileId::new("p1")))
        );

        // First disable request starts grace window and retains store.
        sub.reconcile(false, Vec::new())
            .await
            .unwrap_or_else(|_| unreachable!());
        assert!(sub.is_active());

        // Force deactivate drops store immediately and bumps epoch.
        let e1 = sub.epoch();
        sub.force_deactivate();
        assert!(!sub.is_active());
        assert!(sub.current().is_none());
        assert!(sub.epoch() > e1);
    }

    #[tokio::test]
    async fn zero_grace_period_deactivates_immediately() {
        let sub = WafSubsystem::with_engine_and_grace(Arc::new(MockWafEngine), Duration::ZERO);
        sub.reconcile(true, vec![sample_profile("p1")])
            .await
            .unwrap_or_else(|_| unreachable!());
        assert!(sub.is_active());
        sub.reconcile(false, Vec::new())
            .await
            .unwrap_or_else(|_| unreachable!());
        assert!(!sub.is_active());
    }

    #[tokio::test]
    async fn timed_grace_reclaim_drops_store_after_deadline_and_cancels_on_reactivation() {
        let sub =
            WafSubsystem::with_engine_and_grace(Arc::new(MockWafEngine), Duration::from_millis(60));
        assert!(sub.next_grace_deadline().is_none());

        sub.reconcile(true, vec![sample_profile("p1")])
            .await
            .unwrap_or_else(|_| unreachable!());
        assert!(sub.next_grace_deadline().is_none());

        sub.reconcile(false, Vec::new())
            .await
            .unwrap_or_else(|_| unreachable!());
        assert!(sub.next_grace_deadline().is_some());
        assert!(!sub.reclaim_if_grace_expired().await);
        assert!(sub.is_active());

        sub.reconcile(true, vec![sample_profile("p1")])
            .await
            .unwrap_or_else(|_| unreachable!());
        assert!(sub.next_grace_deadline().is_none());
        assert!(sub.is_active());

        sub.reconcile(false, Vec::new())
            .await
            .unwrap_or_else(|_| unreachable!());
        if let Some(deadline) = sub.next_grace_deadline() {
            let e_before = sub.epoch();
            tokio::time::sleep_until(tokio::time::Instant::from_std(deadline)).await;
            assert!(sub.reclaim_if_grace_expired().await);
            assert!(!sub.is_active());
            assert!(sub.current().is_none());
            assert!(sub.next_grace_deadline().is_none());
            assert!(sub.epoch() > e_before);
        } else {
            unreachable!("grace deadline must be set");
        }
    }
}
