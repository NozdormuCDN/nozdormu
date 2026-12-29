use crate::error::AcmeSubsystemError;
use arc_swap::ArcSwapOption;
use nozdormu_edge_tls::{ServingListeners, SniCertRouter, TlsIngressState};
use nozdormu_gateway_ir::{AutoTlsSpec, GlobalFeatureMode};
use std::sync::Arc;
use tokio::sync::Mutex;

struct LocalOwner {
    path: std::path::PathBuf,
    listener: (Option<std::net::SocketAddr>, std::net::SocketAddr),
    router: Arc<SniCertRouter>,
    owner: Mutex<Option<zilliax::gateway::Automation>>,
}

#[doc = "Local automatic HTTPS owner, created after listener admission."]
pub struct AutoTlsSubsystem {
    local: ArcSwapOption<LocalOwner>,
    lifecycle_lock: Mutex<()>,
}

impl std::fmt::Debug for AutoTlsSubsystem {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AutoTlsSubsystem")
            .field("active", &self.is_active())
            .finish_non_exhaustive()
    }
}

impl Default for AutoTlsSubsystem {
    fn default() -> Self {
        Self::dormant()
    }
}

impl AutoTlsSubsystem {
    /// Creates a dormant [`AutoTlsSubsystem`] with zero background tasks or allocations.
    #[must_use]
    pub fn dormant() -> Self {
        Self {
            local: ArcSwapOption::empty(),
            lifecycle_lock: Mutex::new(()),
        }
    }

    /// Returns `true` when the background Auto-TLS renewal loop is active.
    #[must_use]
    pub fn is_active(&self) -> bool {
        self.local.load().is_some()
    }

    #[doc = "Number of active local identities."]
    #[must_use]
    pub fn loaded_cert_count(&self) -> usize {
        self.local
            .load()
            .as_ref()
            .and_then(|owner| owner.router.automatic_https())
            .map_or(0, |view| view.active_count())
    }

    #[doc = "Start a validated local plan after listener admission.

# Errors
Returns the storage or lifecycle error if ownership cannot be acquired."]
    pub fn start_local(
        spec: &AutoTlsSpec,
        tls_state: &TlsIngressState,
        listeners: ServingListeners,
    ) -> Result<Self, AcmeSubsystemError> {
        let manager = Self::dormant();
        manager.open(spec, tls_state, listeners)?;
        Ok(manager)
    }

    fn open(
        &self,
        spec: &AutoTlsSpec,
        tls_state: &TlsIngressState,
        listeners: ServingListeners,
    ) -> Result<(), AcmeSubsystemError> {
        let plan = spec
            .local
            .as_deref()
            .ok_or_else(|| AcmeSubsystemError::Config("expected local bindings".into()))?;
        let path = spec
            .storage_dir
            .as_ref()
            .ok_or_else(|| AcmeSubsystemError::Config("missing state directory".into()))?;
        let store = zilliax::Store::open(path)?;
        let owner = plan.clone().start_with_listeners(
            store,
            listeners,
            Arc::clone(tls_state.crypto_provider()),
        )?;
        let router = tls_state.sni_router().clone();
        router.set_automatic_https(Some(owner.view()));
        self.local.store(Some(Arc::new(LocalOwner {
            path: path.clone(),
            listener: (plan.http, plan.https),
            router,
            owner: Mutex::new(Some(owner)),
        })));
        Ok(())
    }

    #[doc = "Check invariants before applying any part of a file revision.

# Errors
A live owner requires the same local state and probe listeners."]
    pub fn preflight(&self, spec: Option<&AutoTlsSpec>) -> Result<(), AcmeSubsystemError> {
        if let Some(current) = self.local.load().as_ref()
            && let Some(spec) = spec.filter(|s| s.enabled)
            && let Some(plan) = spec.local.as_deref()
            && (Some(&current.path) != spec.storage_dir.as_ref()
                || current.listener != (plan.http, plan.https))
        {
            return Err(AcmeSubsystemError::Config(
                "state directory or automatic listener change requires restart".into(),
            ));
        }
        Ok(())
    }

    #[doc = "Reconcile an accepted file with its local certificate owner.

# Errors
Returns the storage or lifecycle error on rejection."]
    pub async fn reconcile_fs(
        &self,
        spec: Option<&AutoTlsSpec>,
        global_mode: GlobalFeatureMode,
        tls_state: Arc<TlsIngressState>,
        listeners: ServingListeners,
    ) -> Result<bool, AcmeSubsystemError> {
        let _guard = self.lifecycle_lock.lock().await;
        let Some(spec) = spec
            .filter(|cfg| global_mode.allows_activation() && cfg.enabled && cfg.local.is_some())
        else {
            self.deactivate_locked().await;
            return Ok(false);
        };
        self.preflight(Some(spec))?;
        if let Some(current) = self.local.load_full() {
            let mut locked = current.owner.lock().await;
            if let Some(owner) = locked.as_mut()
                && owner.is_running()
                && let Some(plan) = spec.local.as_deref()
            {
                owner.reload(plan.clone()).await?;
                return Ok(true);
            }
        }
        self.open(spec, &tls_state, listeners)?;
        Ok(true)
    }

    /// Stops any active background Auto-TLS renewal task and returns to the dormant state.
    pub async fn deactivate(&self) {
        let _guard = self.lifecycle_lock.lock().await;
        self.deactivate_locked().await;
    }

    /// Alias for [`Self::deactivate`] called during graceful runtime shutdown.
    pub async fn shutdown(&self) {
        self.deactivate().await;
    }

    async fn deactivate_locked(&self) {
        if let Some(local) = self.local.swap(None) {
            local.router.set_automatic_https(None);
            if let Some(owner) = local.owner.lock().await.take() {
                owner.shutdown().await;
            }
        }
    }
}
