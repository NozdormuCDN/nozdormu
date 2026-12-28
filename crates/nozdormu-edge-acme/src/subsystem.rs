//! Lazy [`AutoTlsSubsystem`] embedding `lers-core` with pluggable [`AutoTlsStore`] backends
//! (`FsStore` for pure-gateway mode, `KubeSecretLersStore` for opt-in K8s mode).

use std::collections::HashMap;
use std::sync::Arc;
use std::time::Duration;

use arc_swap::ArcSwapOption;
use lers::core::{
    AcmeClient, CertificateSpec, CheckOutcome, Issuer, ManagedCertificate, NewAccountOptions,
    RenewalPolicy, Renewer, RetryPolicy, SolverSet, TermsOfService,
};
use lers::crypto::{AcmeSigner, KeyAlgorithm, PrivateKeyMaterial};
use lers::http::{HttpTransport, ReqwestTransport, TransportOptions};
use lers::proto::SubjectId;
use lers::storage::{
    AccountId, AccountStore, CertName, CertStore, CertificateBundle, RenewalStateStore,
    StoredAccount,
};
use nozdormu_edge_tls::{
    ServingListeners, SniCertRouter, TlsIngressState, certified_key_from_pem_strs,
};
use nozdormu_gateway_ir::{AutoTlsSpec, GlobalFeatureMode};
use parking_lot::Mutex;
use rustls::sign::CertifiedKey;
use secrecy::ExposeSecret as _;
use tokio::sync::{Mutex as AsyncMutex, watch};
use url::Url;

use crate::error::AcmeSubsystemError;

const DEFAULT_RECHECK_INTERVAL: Duration = Duration::from_secs(3600);
const MIN_RETRY_INTERVAL: Duration = Duration::from_secs(30);

/// Combined storage contract satisfied by `FsStore`, `MemoryStore`, and Phase 3's
/// `KubeSecretLersStore`.
pub trait AutoTlsStore:
    AccountStore + CertStore + RenewalStateStore + Clone + Send + Sync + 'static
{
}

impl<T> AutoTlsStore for T where
    T: AccountStore + CertStore + RenewalStateStore + Clone + Send + Sync + 'static
{
}

struct LocalOwner {
    path: std::path::PathBuf,
    listener: (Option<std::net::SocketAddr>, std::net::SocketAddr),
    router: Arc<SniCertRouter>,
    owner: AsyncMutex<Option<zilliax::gateway::Automation>>,
}

struct ActiveAutoTls {
    spec: AutoTlsSpec,
    shutdown_tx: watch::Sender<bool>,
    task: AsyncMutex<Option<std::thread::JoinHandle<()>>>,
}

type CertOverlayMap = HashMap<String, (Vec<String>, Arc<CertifiedKey>)>;

/// Lazy, lock-free Auto-TLS manager wrapping `lers-core`.
///
/// When dormant (`None`), zero background renewal tasks, account keys, storage locks, or network
/// clients exist.
pub struct AutoTlsSubsystem {
    local: ArcSwapOption<LocalOwner>,
    active: ArcSwapOption<ActiveAutoTls>,
    overlay_certs: Arc<Mutex<CertOverlayMap>>,
    lifecycle_lock: AsyncMutex<()>,
}

impl std::fmt::Debug for AutoTlsSubsystem {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AutoTlsSubsystem")
            .field("active", &self.is_active())
            .field("overlay_count", &self.overlay_certs.lock().len())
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
            active: ArcSwapOption::empty(),
            local: ArcSwapOption::empty(),
            overlay_certs: Arc::new(Mutex::new(HashMap::new())),
            lifecycle_lock: AsyncMutex::new(()),
        }
    }

    /// Returns `true` when the background Auto-TLS renewal loop is active.
    #[must_use]
    pub fn is_active(&self) -> bool {
        self.local.load().is_some() || self.active.load().is_some()
    }

    /// Returns the number of certificates currently cached in the live Auto-TLS overlay.
    #[must_use]
    pub fn loaded_cert_count(&self) -> usize {
        self.local
            .load()
            .as_ref()
            .and_then(|owner| owner.router.automatic_https())
            .map_or_else(
                || self.overlay_certs.lock().len(),
                |view| view.active_count(),
            )
    }

    /// Re-applies all active Auto-TLS certificates on top of `sni_router` (call after static
    /// certificate table reloads so live ACME certs are never wiped).
    pub fn reapply_overlay(&self, sni_router: &SniCertRouter) {
        let entries: Vec<(Vec<String>, Arc<CertifiedKey>)> =
            self.overlay_certs.lock().values().cloned().collect();
        for (subjects, cert) in entries {
            sni_router.upsert_subject_certs(&subjects, &cert);
        }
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
            owner: AsyncMutex::new(Some(owner)),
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

    #[doc = "Activate Kubernetes certificate storage.

# Errors
Returns storage and transport failures."]
    pub async fn reconcile_with_default_transport<S: AutoTlsStore>(
        &self,
        spec: Option<&AutoTlsSpec>,
        global_mode: GlobalFeatureMode,
        tls_state: Arc<TlsIngressState>,
        store: S,
    ) -> Result<bool, AcmeSubsystemError> {
        let Some(_cfg) =
            spec.filter(|s| global_mode.allows_activation() && s.enabled && !s.domains.is_empty())
        else {
            self.deactivate().await;
            return Ok(false);
        };
        let transport = ReqwestTransport::new(&TransportOptions::default())?;
        self.reconcile_with_store(spec, global_mode, tls_state, store, transport)
            .await
    }

    /// Reconciles Auto-TLS with any pluggable [`AutoTlsStore`] (`FsStore`, `MemoryStore`, or
    /// `KubeSecretLersStore`) and [`HttpTransport`].
    ///
    /// Immediately loads any already-persisted certificates from `store` into `tls_state` so
    /// restarts serve HTTPS without waiting for CA roundtrips.
    ///
    /// # Errors
    ///
    /// Returns [`AcmeSubsystemError`] if `spec` is invalid or loading cached certificates fails.
    pub async fn reconcile_with_store<S, T>(
        &self,
        spec: Option<&AutoTlsSpec>,
        global_mode: GlobalFeatureMode,
        tls_state: Arc<TlsIngressState>,
        store: S,
        transport: T,
    ) -> Result<bool, AcmeSubsystemError>
    where
        S: AutoTlsStore,
        T: HttpTransport + Clone + 'static,
    {
        let _guard = self.lifecycle_lock.lock().await;
        let Some(cfg) =
            spec.filter(|s| global_mode.allows_activation() && s.enabled && !s.domains.is_empty())
        else {
            self.deactivate_locked().await;
            return Ok(false);
        };

        if let Some(current) = self.active.load_full()
            && current.spec == *cfg
        {
            return Ok(true);
        }

        // Validate subjects and URL eagerly before swapping active loop.
        let directory_url =
            Url::parse(cfg.directory_url.trim()).map_err(|err| AcmeSubsystemError::Url {
                raw: cfg.directory_url.clone(),
                reason: err.to_string(),
            })?;
        let mut subjects = Vec::with_capacity(cfg.domains.len());
        for domain in &cfg.domains {
            let sid = SubjectId::try_new(domain).map_err(|err| AcmeSubsystemError::Subject {
                subject: domain.clone(),
                reason: err.to_string(),
            })?;
            subjects.push(sid);
        }
        let mut contacts = Vec::with_capacity(cfg.contact_emails.len());
        for email in &cfg.contact_emails {
            let raw = if email.contains(':') {
                email.clone()
            } else {
                format!("mailto:{email}")
            };
            let url = Url::parse(&raw).map_err(|err| AcmeSubsystemError::Url {
                raw,
                reason: err.to_string(),
            })?;
            contacts.push(url);
        }

        // Stop any previous renewal task first.
        self.deactivate_locked().await;

        // Pre-load already-stored certificates so restarts serve HTTPS immediately.
        let cert_name = CertName::from_subject(&subjects[0]);
        if let Some(bundle) = store.load_certificate(&cert_name).await? {
            install_bundle(&bundle, tls_state.sni_router(), &self.overlay_certs)?;
        }

        let (shutdown_tx, shutdown_rx) = watch::channel(false);
        let overlay = Arc::clone(&self.overlay_certs);
        let tls_bg = Arc::clone(&tls_state);
        let use_ml_dsa = cfg.use_ml_dsa;
        let domain_strings = cfg.domains.clone();

        let thread_handle = std::thread::Builder::new()
            .name("nozdormu-acme".to_owned())
            .spawn(move || {
                let Ok(rt) = tokio::runtime::Builder::new_current_thread()
                    .enable_all()
                    .build()
                else {
                    tracing::error!("failed to build Auto-TLS runtime thread");
                    return;
                };
                rt.block_on(run_auto_tls_loop(
                    store,
                    transport,
                    directory_url,
                    contacts,
                    subjects,
                    domain_strings,
                    use_ml_dsa,
                    tls_bg,
                    overlay,
                    shutdown_rx,
                ));
            })
            .map_err(|err| {
                AcmeSubsystemError::Config(format!("failed to spawn Auto-TLS thread: {err}"))
            })?;

        self.active.store(Some(Arc::new(ActiveAutoTls {
            spec: cfg.clone(),
            shutdown_tx,
            task: AsyncMutex::new(Some(thread_handle)),
        })));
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
        let Some(prev) = self.active.swap(None) else {
            return;
        };
        let _ = prev.shutdown_tx.send(true);
        if let Some(handle) = prev.task.lock().await.take() {
            let _ = tokio::task::spawn_blocking(move || {
                let _ = handle.join();
            })
            .await;
        }
    }
}

fn install_bundle(
    bundle: &CertificateBundle,
    sni_router: &SniCertRouter,
    overlay: &Mutex<CertOverlayMap>,
) -> Result<(), AcmeSubsystemError> {
    let ck =
        certified_key_from_pem_strs(bundle.chain_pem(), bundle.private_key_pem().expose_secret())?;
    let subjects: Vec<String> = bundle
        .metadata()
        .subjects
        .iter()
        .map(ToString::to_string)
        .collect();
    if !subjects.is_empty() {
        sni_router.upsert_subject_certs(&subjects, &ck);
        overlay
            .lock()
            .insert(bundle.name().as_str().to_owned(), (subjects, ck));
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
async fn run_auto_tls_loop<S, T>(
    store: S,
    transport: T,
    directory_url: Url,
    contacts: Vec<Url>,
    subjects: Vec<SubjectId>,
    domain_strings: Vec<String>,
    use_ml_dsa: bool,
    tls_state: Arc<TlsIngressState>,
    overlay: Arc<Mutex<CertOverlayMap>>,
    mut shutdown: watch::Receiver<bool>,
) where
    S: AutoTlsStore,
    T: HttpTransport + Clone + 'static,
{
    let Ok(account_id) = AccountId::try_new("nozdormu-edge-acme") else {
        return;
    };

    let client = loop {
        if *shutdown.borrow() {
            return;
        }
        match connect_and_bind_account(
            &store,
            transport.clone(),
            &account_id,
            directory_url.clone(),
            &contacts,
        )
        .await
        {
            Ok(c) => break c,
            Err(err) => {
                tracing::warn!(error = %err, "Auto-TLS ACME account bootstrap failed; retrying");
                tokio::select! {
                    () = tokio::time::sleep(MIN_RETRY_INTERVAL) => {}
                    changed = shutdown.changed() => {
                        if changed.is_err() || *shutdown.borrow() {
                            return;
                        }
                    }
                }
            }
        }
    };

    let (http01, tls_alpn01) = tls_state.build_acme_solvers();
    let solvers = SolverSet::new().with_solver(http01).with_solver(tls_alpn01);
    let issuer = Issuer::new(client, solvers);

    let key_alg = if use_ml_dsa {
        KeyAlgorithm::MlDsa65
    } else {
        KeyAlgorithm::EcP256
    };
    let mut spec = CertificateSpec::new(subjects[0].clone()).key_algorithm(key_alg);
    if subjects.len() > 1 {
        spec = spec.subjects(subjects.iter().skip(1).cloned());
    }
    let cert_name = CertName::from_subject(&subjects[0]);
    let mut managed = ManagedCertificate::new(cert_name, spec, issuer);
    let renewer = Renewer::new(store, RenewalPolicy::default());

    loop {
        if *shutdown.borrow() {
            break;
        }
        let tls_deploy = Arc::clone(&tls_state);
        let overlay_deploy = Arc::clone(&overlay);
        let domains_log = domain_strings.clone();
        let checked = renewer
            .check(
                &mut managed,
                async move |bundle: &CertificateBundle| {
                    install_bundle(bundle, tls_deploy.sni_router(), &overlay_deploy)?;
                    tracing::info!(
                        cert = bundle.name().as_str(),
                        domains = ?domains_log,
                        "Auto-TLS certificate hot-reloaded into SNI router"
                    );
                    Ok(())
                },
                async |event: &lers::core::RenewalEvent<'_>| {
                    tracing::debug!(?event, "Auto-TLS renewal event");
                },
            )
            .await;

        let sleep_dur = match checked.outcome {
            CheckOutcome::Renewed { .. } | CheckOutcome::Scheduled { .. } => {
                DEFAULT_RECHECK_INTERVAL
            }
            CheckOutcome::BackingOff { .. } | CheckOutcome::Failed { .. } | _ => MIN_RETRY_INTERVAL,
        };
        tokio::select! {
            () = tokio::time::sleep(sleep_dur) => {}
            changed = shutdown.changed() => {
                if changed.is_err() || *shutdown.borrow() {
                    break;
                }
            }
        }
    }
}

async fn connect_and_bind_account<S, T>(
    store: &S,
    transport: T,
    account_id: &AccountId,
    directory_url: Url,
    contacts: &[Url],
) -> Result<AcmeClient<lers::core::AccountBound, T>, String>
where
    S: AutoTlsStore,
    T: HttpTransport,
{
    let unregistered = AcmeClient::connect(transport, &directory_url, RetryPolicy::default())
        .await
        .map_err(|err| err.to_string())?;

    if let Some(saved) = store
        .load_account(account_id)
        .await
        .map_err(|err| err.to_string())?
    {
        let key = PrivateKeyMaterial::from_pkcs8_pem(&saved.private_key_pem)
            .map_err(|err| err.to_string())?;
        let signer = AcmeSigner::new(key).map_err(|err| err.to_string())?;
        return unregistered
            .restore_account(signer, saved.account_url)
            .await
            .map_err(|err| err.to_string());
    }

    let key = PrivateKeyMaterial::generate(KeyAlgorithm::EcP256).map_err(|err| err.to_string())?;
    let key_pem = key.to_pkcs8_pem();
    let signer = AcmeSigner::new(key).map_err(|err| err.to_string())?;
    let opts = NewAccountOptions {
        contact: contacts.to_vec(),
        terms_of_service: TermsOfService::Agreed,
        external_account: None,
    };
    let bound = unregistered
        .register_account(signer, &opts)
        .await
        .map_err(|err| err.to_string())?;
    let stored = StoredAccount {
        directory: directory_url.clone(),
        account_url: bound.account_url().clone(),
        contact: contacts.to_vec(),
        private_key_pem: key_pem,
        pending_private_key_pem: None,
        created_at: lers_core_now_utc(),
    };
    store
        .save_account(account_id, &stored)
        .await
        .map_err(|err| err.to_string())?;
    Ok(bound)
}

fn lers_core_now_utc() -> time::OffsetDateTime {
    time::OffsetDateTime::now_utc()
}
