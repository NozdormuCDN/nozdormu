//! [`AcmeManager`] orchestrating ACME issuance, custom certificate validation, encrypted
//! control-plane persistence, and background ARI / expiry renewals.

use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::Arc;
use std::time::Duration;

use lers::core::{
    AccountBound, AcmeClient, CertificateSpec, CheckOutcome, HttpTransport, IssueOptions,
    IssueRequest, Issuer, ManagedCertificate, NewAccountOptions, RenewalPolicy, Renewer,
    RetryPolicy, SolverSet, TermsOfService, TransportOptions,
};
use lers::crypto::{AcmeSigner, CryptoError, KeyAlgorithm, PrivateKeyMaterial};
use lers::dns::ZoneLocator;
use lers::proto::{ChallengeType, SubjectId};
use lers::solver::{CleanupReaper, Dns01Solver, ReaperOptions};
use lers::storage::{
    AccountId, AccountStore as _, CertName, CertStore as _, CertificateBundle, RenewalFailure,
    StoredAccount,
};
use nozdormu_ctrl_hub::WatchHub;
use nozdormu_ctrl_store::{
    CtrlLersStore, SecretAad, bytes_to_hex, random_bytes, sha256_bytes, sha256_hex,
};
use nozdormu_proto::{CertId, CertSource, CertificateBundleDto, Revision, SecretText, TenantId};
use rustls::crypto::aws_lc_rs;
use rustls::sign::CertifiedKey;
use rustls_pki_types::pem::PemObject as _;
use rustls_pki_types::{CertificateDer, PrivateKeyDer};
use secrecy::ExposeSecret;
use time::OffsetDateTime;
use tokio::sync::{Mutex, RwLock, watch};
use tokio::task::JoinHandle;
use tracing::{info, warn};
use url::Url;
use x509_parser::extensions::GeneralName;
use x509_parser::public_key::PublicKey;

use crate::error::AcmeError;
use crate::solvers::{ClusterHttp01Solver, ClusterTlsAlpn01Solver, SelfHostedDns01Solver};
use crate::transport::PqcReqwestTransport;

/// Explicit configuration for [`AcmeManager`] (zero environment variable reads).
#[derive(Clone, Debug)]
pub struct AcmeManagerConfig {
    /// Contact URLs registered with ACME accounts (e.g. `mailto:ops@example.com`).
    pub contact_urls: Vec<Url>,
    /// Whether ACME Terms of Service are agreed to automatically during account registration.
    pub terms_of_service: TermsOfService,
    /// HTTP transport settings (including explicit `TrustAnchors` for local or private CAs).
    pub transport_options: TransportOptions,
    /// ACME retry policy.
    pub retry_policy: RetryPolicy,
    /// ACME order issuance timeouts and polling intervals.
    pub issue_options: IssueOptions,
    /// ARI / expiry renewal policy.
    pub renewal_policy: RenewalPolicy,
    /// Background challenge cleanup reaper options.
    pub reaper_options: ReaperOptions,
    /// Key algorithm generated for newly issued certificates (legacy field; overridden by
    /// `default_cert_key_algorithm` when set).
    pub key_algorithm: KeyAlgorithm,
    /// Optional default certificate key algorithm override (`None` falls back to `key_algorithm`).
    pub default_cert_key_algorithm: Option<KeyAlgorithm>,
    /// Default ACME account key algorithm (defaults to `KeyAlgorithm::EcP256` for RFC 8555 /
    /// legacy account ID compatibility).
    pub default_account_key_algorithm: KeyAlgorithm,
    /// When `true`, restrict outbound ACME HTTPS transport strictly to post-quantum key exchange.
    pub pqc_strict: bool,
    /// Challenge lease TTL advertised to edge nodes in seconds.
    pub challenge_ttl_secs: u64,
    /// Interval between background ARI / expiry renewal checks.
    pub renewal_check_interval: Duration,
}

impl Default for AcmeManagerConfig {
    fn default() -> Self {
        Self {
            contact_urls: Vec::new(),
            terms_of_service: TermsOfService::Agreed,
            transport_options: TransportOptions::default(),
            retry_policy: RetryPolicy::default(),
            issue_options: IssueOptions::default(),
            renewal_policy: RenewalPolicy::default(),
            reaper_options: ReaperOptions::default(),
            key_algorithm: KeyAlgorithm::CERTIFICATE_DEFAULT,
            default_cert_key_algorithm: None,
            default_account_key_algorithm: KeyAlgorithm::ACCOUNT_DEFAULT,
            pqc_strict: false,
            challenge_ttl_secs: 300,
            renewal_check_interval: Duration::from_secs(300),
        }
    }
}

/// Outcome returned after issuing an ACME certificate or uploading a custom PEM bundle.
#[derive(Debug, Clone)]
pub struct IssuedCertRecord {
    /// Persisted control-plane certificate DTO (private key AEAD-sealed at rest).
    pub certificate: CertificateBundleDto,
    /// Store revision committed by upserting the certificate.
    pub revision: Revision,
    /// Logical `lers::storage::CertName` when managed via ACME (`None` for custom uploads).
    pub cert_name: Option<CertName>,
}

/// Per-certificate report emitted by [`AcmeManager::check_renewals`].
#[derive(Debug)]
pub struct RenewalCheckReport {
    /// Control-plane certificate identifier.
    pub cert_id: CertId,
    /// Owning tenant identifier.
    pub tenant_id: TenantId,
    /// Outcome produced by `lers::core::Renewer::check`.
    pub outcome: CheckOutcome,
    /// Recommended next check timestamp.
    pub next_check: OffsetDateTime,
}

/// Handle controlling the background ARI / expiry renewal loop.
#[derive(Debug)]
pub struct RenewalLoopHandle {
    shutdown_tx: watch::Sender<bool>,
    task: Option<JoinHandle<()>>,
}

impl RenewalLoopHandle {
    /// Signals the background renewal loop to exit and awaits its completion.
    pub async fn shutdown(mut self) {
        let _ = self.shutdown_tx.send(true);
        if let Some(task) = self.task.take() {
            let _ = task.await;
        }
    }
}

impl Drop for RenewalLoopHandle {
    fn drop(&mut self) {
        let _ = self.shutdown_tx.send(true);
    }
}

struct ManagedCertEntry<T: HttpTransport> {
    tenant_id: TenantId,
    cert_id: CertId,
    subjects: Vec<String>,
    managed: ManagedCertificate<T>,
}

type ManagedEntryList<T> = Arc<Mutex<Vec<Arc<Mutex<ManagedCertEntry<T>>>>>>;
type ClientCache<T> = Arc<RwLock<HashMap<(String, KeyAlgorithm), AcmeClient<AccountBound, T>>>>;

/// Control-plane ACME manager coordinating [`CtrlLersStore`], distributed [`WatchHub`] solvers,
/// `lers::core::{AcmeClient, Issuer, Renewer}`, custom PEM uploads, and background renewals.
#[derive(Clone)]
pub struct AcmeManager<T: HttpTransport = PqcReqwestTransport> {
    hub: WatchHub,
    lers_store: CtrlLersStore,
    transport: T,
    config: AcmeManagerConfig,
    reaper: CleanupReaper,
    dns01_solver: Option<Dns01Solver>,
    self_hosted_dns01_locator: Option<Arc<ZoneLocator>>,
    clients: ClientCache<T>,
    managed: ManagedEntryList<T>,
}

impl<T: HttpTransport> std::fmt::Debug for AcmeManager<T> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AcmeManager")
            .field("lers_store", &self.lers_store)
            .field("config", &self.config)
            .finish_non_exhaustive()
    }
}

impl AcmeManager<PqcReqwestTransport> {
    /// Creates an [`AcmeManager`] using [`PqcReqwestTransport`] configured from
    /// `config.transport_options` and `config.pqc_strict` (bound to `aws-lc-rs`, zero environment
    /// variable reads).
    ///
    /// # Errors
    ///
    /// Returns [`AcmeError::Http`] if building the [`PqcReqwestTransport`] fails.
    pub fn with_reqwest_transport(
        hub: WatchHub,
        config: AcmeManagerConfig,
    ) -> Result<Self, AcmeError> {
        let transport = PqcReqwestTransport::new(&config.transport_options, config.pqc_strict)?;
        Ok(Self::new(hub, transport, config))
    }

    /// Creates an [`AcmeManager`] using [`PqcReqwestTransport`] configured from
    /// `config.transport_options` and `config.pqc_strict`.
    ///
    /// # Errors
    ///
    /// Returns [`AcmeError::Http`] if building the [`PqcReqwestTransport`] fails.
    pub fn with_pqc_reqwest_transport(
        hub: WatchHub,
        config: AcmeManagerConfig,
    ) -> Result<Self, AcmeError> {
        Self::with_reqwest_transport(hub, config)
    }
}

impl<T: HttpTransport + Clone + 'static> AcmeManager<T> {
    /// Creates an [`AcmeManager`] using an explicit [`HttpTransport`] implementation.
    #[must_use]
    pub fn new(hub: WatchHub, transport: T, config: AcmeManagerConfig) -> Self {
        let lers_store = CtrlLersStore::new(Arc::clone(hub.store()), Arc::clone(hub.cipher()));
        let reaper = CleanupReaper::spawn(config.reaper_options);
        Self {
            hub,
            lers_store,
            transport,
            config,
            reaper,
            dns01_solver: None,
            self_hosted_dns01_locator: None,
            clients: Arc::new(RwLock::new(HashMap::new())),
            managed: Arc::new(Mutex::new(Vec::new())),
        }
    }

    /// Attaches an optional external `lers::solver::Dns01Solver` overriding the built-in
    /// [`SelfHostedDns01Solver`].
    #[must_use]
    pub fn with_dns01_solver(mut self, solver: Dns01Solver) -> Self {
        self.dns01_solver = Some(solver);
        self
    }

    /// Configures a [`ZoneLocator`] on the built-in [`SelfHostedDns01Solver`] for following
    /// external `_acme-challenge` `CNAME` delegations into managed authoritative zones.
    #[must_use]
    pub fn with_self_hosted_dns01_locator(mut self, locator: Arc<ZoneLocator>) -> Self {
        self.self_hosted_dns01_locator = Some(locator);
        self
    }

    /// Returns a reference to the underlying [`CtrlLersStore`].
    #[must_use]
    pub fn lers_store(&self) -> &CtrlLersStore {
        &self.lers_store
    }

    /// Returns a reference to the underlying [`WatchHub`].
    #[must_use]
    pub fn hub(&self) -> &WatchHub {
        &self.hub
    }

    /// Creates a `lers::core::Renewer` backed by this manager's [`CtrlLersStore`] and
    /// configured [`RenewalPolicy`].
    #[must_use]
    pub fn renewer(&self) -> Renewer<CtrlLersStore> {
        Renewer::new(self.lers_store.clone(), self.config.renewal_policy)
    }

    /// Returns a [`ClusterHttp01Solver`] bound to this manager's [`WatchHub`] and [`CleanupReaper`].
    #[must_use]
    pub fn http01_solver(&self) -> ClusterHttp01Solver {
        ClusterHttp01Solver::new(self.hub.clone(), self.reaper.clone())
            .with_ttl_secs(self.config.challenge_ttl_secs)
    }

    /// Returns a [`ClusterTlsAlpn01Solver`] bound to this manager's [`WatchHub`] and [`CleanupReaper`].
    #[must_use]
    pub fn tls_alpn01_solver(&self) -> ClusterTlsAlpn01Solver {
        ClusterTlsAlpn01Solver::new(self.hub.clone(), self.reaper.clone())
            .with_ttl_secs(self.config.challenge_ttl_secs)
    }

    /// Returns a [`SelfHostedDns01Solver`] bound to this manager's [`WatchHub`],
    /// [`CleanupReaper`], and optional [`ZoneLocator`].
    #[must_use]
    pub fn self_hosted_dns01_solver(&self) -> SelfHostedDns01Solver {
        let solver = SelfHostedDns01Solver::new(self.hub.clone(), self.reaper.clone())
            .with_ttl_secs(self.config.challenge_ttl_secs);
        match &self.self_hosted_dns01_locator {
            Some(locator) => solver.with_zone_locator(Arc::clone(locator)),
            None => solver,
        }
    }

    /// Returns the default [`SolverSet`] containing distributed HTTP-01, TLS-ALPN-01, and DNS-01
    /// solvers (using the built-in [`SelfHostedDns01Solver`] unless overridden via
    /// [`Self::with_dns01_solver`]).
    #[must_use]
    pub fn default_solver_set(&self) -> SolverSet {
        let mut set = SolverSet::new()
            .with_solver(self.http01_solver())
            .with_solver(self.tls_alpn01_solver());
        if let Some(dns) = &self.dns01_solver {
            set.push(dns.clone());
        } else {
            set.push(self.self_hosted_dns01_solver());
        }
        set
    }

    /// Issues an ACME certificate for `subjects` against `directory_url` using `challenge_type`
    /// and the configured default certificate and account key algorithms, persists the bundle
    /// encrypted in `CtrlStore` (bumping `Revision` so [`WatchHub`] pushes `UpsertCert` to edges),
    /// and registers it for background ARI / expiry renewal.
    ///
    /// # Errors
    ///
    /// Returns [`AcmeError`] if `subjects` is empty, `challenge_type` is unsupported/unconfigured,
    /// ACME account registration or order validation fails, or persistence fails.
    pub async fn issue_acme_certificate(
        &self,
        tenant_id: TenantId,
        cert_id: Option<CertId>,
        subjects: Vec<SubjectId>,
        directory_url: &Url,
        challenge_type: ChallengeType,
    ) -> Result<IssuedCertRecord, AcmeError> {
        self.issue_acme_certificate_with_options(
            tenant_id,
            cert_id,
            subjects,
            directory_url,
            challenge_type,
            None,
            None,
        )
        .await
    }

    /// Issues an ACME certificate for `subjects` against `directory_url` with optional certificate
    /// and account [`KeyAlgorithm`] overrides (supporting `ML-DSA-44/65/87`, `ECDSA`, `Ed25519`,
    /// and `RSA`), persists the bundle encrypted in `CtrlStore`, and registers it for background
    /// ARI / expiry renewal.
    ///
    /// # Errors
    ///
    /// Returns [`AcmeError`] if `subjects` is empty, `challenge_type` is unsupported/unconfigured,
    /// ACME account registration or order validation fails, or persistence fails.
    #[allow(clippy::too_many_arguments)]
    pub async fn issue_acme_certificate_with_options(
        &self,
        tenant_id: TenantId,
        cert_id: Option<CertId>,
        subjects: Vec<SubjectId>,
        directory_url: &Url,
        challenge_type: ChallengeType,
        key_algorithm: Option<KeyAlgorithm>,
        account_key_algorithm: Option<KeyAlgorithm>,
    ) -> Result<IssuedCertRecord, AcmeError> {
        let Some(first_subject) = subjects.first().cloned() else {
            return Err(AcmeError::InvalidInput(
                "at least one subject is required for ACME issuance".to_owned(),
            ));
        };

        let resolved_cert_alg = key_algorithm
            .or(self.config.default_cert_key_algorithm)
            .unwrap_or(self.config.key_algorithm);
        let resolved_account_alg =
            account_key_algorithm.unwrap_or(self.config.default_account_key_algorithm);

        let solvers = self.solver_set_for(&challenge_type)?;
        let client = self
            .get_or_register_client(directory_url, resolved_account_alg)
            .await?;

        let mut spec = CertificateSpec::new(first_subject).key_algorithm(resolved_cert_alg);
        if subjects.len() > 1 {
            spec = spec.subjects(subjects[1..].iter().cloned());
        }
        let request: IssueRequest = spec.issue_request();

        let issuer = Issuer::new(client, solvers).with_options(self.config.issue_options);
        let issued_cert = issuer.issue(request).await?;

        let cert_id = match cert_id {
            Some(id) if !id.is_empty() => id,
            _ => {
                let rand = random_bytes::<12>().map_err(AcmeError::Store)?;
                CertId::new(format!("cert_{}", bytes_to_hex(&rand)))
            }
        };
        let cert_name = derive_cert_name(&cert_id, &subjects[0]);
        let bundle = issued_cert.into_bundle(cert_name.clone())?;
        self.lers_store.save_certificate(&bundle).await?;

        let subject_strings: Vec<String> = subjects.iter().map(ToString::to_string).collect();
        let (dto, revision) = persist_bundle_to_ctrl_store(
            &self.hub,
            &tenant_id,
            &cert_id,
            &subject_strings,
            &bundle,
        )
        .await?;

        let managed = ManagedCertificate::new(cert_name.clone(), spec, issuer);
        let new_entry = Arc::new(Mutex::new(ManagedCertEntry {
            tenant_id,
            cert_id: cert_id.clone(),
            subjects: subject_strings,
            managed,
        }));
        {
            let entries_guard = self.managed.lock().await;
            let mut kept = Vec::with_capacity(entries_guard.len() + 1);
            for existing in entries_guard.iter() {
                if existing.lock().await.cert_id != cert_id {
                    kept.push(Arc::clone(existing));
                }
            }
            kept.push(new_entry);
            drop(entries_guard);
            let mut entries_guard = self.managed.lock().await;
            *entries_guard = kept;
        }

        Ok(IssuedCertRecord {
            certificate: dto,
            revision,
            cert_name: Some(cert_name),
        })
    }

    /// Validates a custom PEM certificate chain and private key (supporting `ML-DSA-44/65/87`,
    /// `ECDSA`, `Ed25519`, and `RSA`) via `aws_lc_rs::sign::any_supported_type` and SPKI matching,
    /// extracts `notAfter` expiry and SANs with `x509-parser`, seals the private key with
    /// `EnvelopeCipher`, and persists the bundle to `CtrlStore` (bumping `Revision` for `WatchHub`).
    ///
    /// # Errors
    ///
    /// Returns [`AcmeError::Crypto`] if the PEM chain or private key is invalid or mismatched,
    /// [`AcmeError::InvalidCertificate`] if X.509 metadata/expiry parsing fails or no subjects
    /// can be determined, or [`AcmeError::Store`] if persistence fails.
    pub async fn upload_custom_certificate(
        &self,
        tenant_id: TenantId,
        cert_id: Option<CertId>,
        subjects: Vec<String>,
        chain_pem: String,
        key_pem: SecretText,
    ) -> Result<IssuedCertRecord, AcmeError> {
        let chain = CertificateDer::pem_slice_iter(chain_pem.as_bytes())
            .collect::<Result<Vec<CertificateDer<'static>>, _>>()
            .map_err(|_| CryptoError::InvalidPem {
                reason: "certificate chain is not valid PEM",
            })?;
        let (not_after_unix, resolved_subjects, leaf_spki_raw) = {
            let leaf_der = chain.first().ok_or(CryptoError::InvalidPem {
                reason: "certificate chain is empty",
            })?;

            let (_, x509) =
                x509_parser::parse_x509_certificate(leaf_der.as_ref()).map_err(|e| {
                    AcmeError::InvalidCertificate(format!(
                        "failed to parse X.509 leaf certificate: {e}"
                    ))
                })?;
            let not_after_unix = x509.validity().not_after.to_datetime().unix_timestamp();

            let resolved_subjects = if subjects.is_empty() {
                extract_subjects_from_x509(&x509)?
            } else {
                subjects
            };
            if resolved_subjects.is_empty() {
                return Err(AcmeError::InvalidCertificate(
                    "certificate has no SANs or CN subjects".to_owned(),
                ));
            }
            (
                not_after_unix,
                resolved_subjects,
                x509.public_key().raw.to_vec(),
            )
        };

        let key_der = zeroize::Zeroizing::new(
            PrivateKeyDer::from_pem_slice(key_pem.expose_secret().as_bytes()).map_err(|_| {
                CryptoError::InvalidPem {
                    reason: "private key is not valid PEM",
                }
            })?,
        );
        let signing_key =
            aws_lc_rs::sign::any_supported_type(&key_der).map_err(CryptoError::Tls)?;
        let spki_matches = signing_key
            .public_key()
            .is_some_and(|spki| spki.as_ref() == leaf_spki_raw.as_slice());
        let certified_key = CertifiedKey::new(chain, signing_key);
        certified_key.keys_match().map_err(CryptoError::Tls)?;
        if !spki_matches {
            return Err(AcmeError::Crypto(CryptoError::Tls(
                rustls::Error::InconsistentKeys(rustls::InconsistentKeys::KeyMismatch),
            )));
        }

        let cert_id = match cert_id {
            Some(id) if !id.is_empty() => id,
            _ => {
                let rand = random_bytes::<12>().map_err(AcmeError::Store)?;
                CertId::new(format!("cert_{}", bytes_to_hex(&rand)))
            }
        };

        let aad = SecretAad::certificate_key(tenant_id.as_str(), cert_id.as_str());
        let encrypted_key = self.hub.cipher().seal_text(aad, &key_pem)?;

        let dto = CertificateBundleDto {
            delivery: None,
            id: cert_id,
            tenant_id,
            subjects: resolved_subjects,
            chain_pem,
            encrypted_key,
            not_after_unix,
            source: CertSource::Custom,
        };
        let revision = self.hub.store().upsert_certificate(dto.clone()).await?;
        self.hub.notify_revision();

        Ok(IssuedCertRecord {
            certificate: dto,
            revision,
            cert_name: None,
        })
    }

    /// Runs a single ARI / expiry renewal check pass across all managed ACME certificates,
    /// sealing and pushing any renewed certificates into `CtrlStore` and `WatchHub`.
    pub async fn check_renewals(&self) -> Vec<RenewalCheckReport> {
        run_renewal_pass_send(
            self.hub.clone(),
            self.lers_store.clone(),
            self.config.renewal_policy,
            Arc::clone(&self.managed),
        )
        .await
    }

    /// Spawns a background task periodically running [`AcmeManager::check_renewals`].
    #[must_use]
    pub fn spawn_renewal_loop(&self) -> RenewalLoopHandle {
        let (shutdown_tx, mut shutdown_rx) = watch::channel(false);
        let hub = self.hub.clone();
        let lers_store = self.lers_store.clone();
        let renewal_policy = self.config.renewal_policy;
        let managed = Arc::clone(&self.managed);
        let interval = self
            .config
            .renewal_check_interval
            .max(Duration::from_millis(50));

        let task = tokio::spawn(async move {
            let mut ticker = tokio::time::interval(interval);
            ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
            // Skip immediate initial tick on startup; run on each interval.
            ticker.tick().await;

            loop {
                tokio::select! {
                    biased;
                    changed = shutdown_rx.changed() => {
                        if changed.is_err() || *shutdown_rx.borrow() {
                            break;
                        }
                    }
                    _ = ticker.tick() => {
                        let reports = run_renewal_pass_send(
                            hub.clone(),
                            lers_store.clone(),
                            renewal_policy,
                            Arc::clone(&managed),
                        )
                        .await;
                        for report in reports {
                            if let CheckOutcome::Renewed { .. } = report.outcome {
                                info!(cert_id = %report.cert_id, tenant = %report.tenant_id, "renewed ACME certificate");
                            } else if let CheckOutcome::Failed { error } = report.outcome {
                                warn!(cert_id = %report.cert_id, tenant = %report.tenant_id, error = %error, "ACME renewal check failed");
                            }
                        }
                    }
                }
            }
        });

        RenewalLoopHandle {
            shutdown_tx,
            task: Some(task),
        }
    }

    fn solver_set_for(&self, challenge_type: &ChallengeType) -> Result<SolverSet, AcmeError> {
        match challenge_type {
            ChallengeType::Http01 => Ok(SolverSet::new().with_solver(self.http01_solver())),
            ChallengeType::TlsAlpn01 => Ok(SolverSet::new().with_solver(self.tls_alpn01_solver())),
            ChallengeType::Dns01 => {
                if let Some(dns) = &self.dns01_solver {
                    Ok(SolverSet::new().with_solver(dns.clone()))
                } else {
                    Ok(SolverSet::new().with_solver(self.self_hosted_dns01_solver()))
                }
            }
            other => Err(AcmeError::UnsupportedChallenge(other.to_string())),
        }
    }

    async fn get_or_register_client(
        &self,
        directory_url: &Url,
        account_key_algorithm: KeyAlgorithm,
    ) -> Result<AcmeClient<AccountBound, T>, AcmeError> {
        let dir_key = directory_url.as_str().to_owned();
        let cache_key = (dir_key.clone(), account_key_algorithm);
        {
            let cache = self.clients.read().await;
            if let Some(client) = cache.get(&cache_key) {
                return Ok(client.clone());
            }
        }

        let account_id = account_id_for_directory(&dir_key, account_key_algorithm)?;
        let unregistered = AcmeClient::connect(
            self.transport.clone(),
            directory_url,
            self.config.retry_policy,
        )
        .await?;

        let bound = if let Some(stored) = self.lers_store.load_account(&account_id).await? {
            let key = PrivateKeyMaterial::from_pkcs8_pem(&stored.private_key_pem)?;
            let signer = AcmeSigner::new(key)?;
            unregistered
                .restore_account(signer, stored.account_url)
                .await?
        } else {
            let signer = AcmeSigner::generate(account_key_algorithm)?;
            let options = NewAccountOptions {
                contact: self.config.contact_urls.clone(),
                terms_of_service: self.config.terms_of_service,
                external_account: None,
            };
            let client = unregistered.register_account(signer, &options).await?;
            let stored = StoredAccount {
                directory: directory_url.clone(),
                account_url: client.account_url().clone(),
                contact: self.config.contact_urls.clone(),
                private_key_pem: client.signer().private_key().to_pkcs8_pem(),
                pending_private_key_pem: None,
                created_at: OffsetDateTime::now_utc(),
            };
            self.lers_store.save_account(&account_id, &stored).await?;
            client
        };

        let mut cache = self.clients.write().await;
        cache.insert(cache_key, bound.clone());
        Ok(bound)
    }
}

async fn run_renewal_pass_send<T: HttpTransport + Clone + 'static>(
    hub: WatchHub,
    lers_store: CtrlLersStore,
    renewal_policy: RenewalPolicy,
    managed: ManagedEntryList<T>,
) -> Vec<RenewalCheckReport> {
    let snapshot: Vec<Arc<Mutex<ManagedCertEntry<T>>>> = {
        let guard = managed.lock().await;
        guard.clone()
    };
    let mut reports = Vec::with_capacity(snapshot.len());

    for entry_arc in snapshot {
        let entry = entry_arc.lock().await;
        reports.push(check_and_renew_entry(&hub, &lers_store, renewal_policy, &entry).await);
    }

    reports
}

async fn check_and_renew_entry<T: HttpTransport + Clone + 'static>(
    hub: &WatchHub,
    lers_store: &CtrlLersStore,
    renewal_policy: RenewalPolicy,
    entry: &ManagedCertEntry<T>,
) -> RenewalCheckReport {
    use lers::core::{RenewalDecision, RenewalReason};
    use lers::storage::RenewalStateStore as _;

    let cert_name = entry.managed.name().clone();
    let current = match lers_store.load_certificate(&cert_name).await {
        Ok(c) => c,
        Err(err) => {
            return RenewalCheckReport {
                cert_id: entry.cert_id.clone(),
                tenant_id: entry.tenant_id.clone(),
                outcome: CheckOutcome::Failed {
                    error: lers::core::RenewError::Storage(err),
                },
                next_check: OffsetDateTime::now_utc() + time::Duration::minutes(5),
            };
        }
    };

    let mut state = lers_store
        .load_renewal_state(&cert_name)
        .await
        .ok()
        .flatten()
        .unwrap_or_default();

    let now = OffsetDateTime::now_utc();
    if let Some(ref bundle) = current {
        refresh_ari_if_due(
            lers_store,
            renewal_policy,
            entry,
            bundle,
            &mut state,
            &cert_name,
            now,
        )
        .await;
    }

    let decision = match &current {
        None => RenewalDecision::RenewNow {
            reason: RenewalReason::Expired,
        },
        Some(bundle) => renewal_policy.decide(
            bundle.metadata(),
            state.renewal_info.as_ref(),
            now,
            state.entropy,
        ),
    };

    match decision {
        RenewalDecision::RenewAt { at, reason } => {
            let next_check = state
                .next_renewal_info_fetch
                .map_or(at, |ari_at| at.min(ari_at));
            RenewalCheckReport {
                cert_id: entry.cert_id.clone(),
                tenant_id: entry.tenant_id.clone(),
                outcome: CheckOutcome::Scheduled { at, reason },
                next_check,
            }
        }
        RenewalDecision::RenewNow { .. } => {
            if let Some(until) = state.retry_at
                && until > now
            {
                return RenewalCheckReport {
                    cert_id: entry.cert_id.clone(),
                    tenant_id: entry.tenant_id.clone(),
                    outcome: CheckOutcome::BackingOff { until },
                    next_check: until,
                };
            }
            execute_entry_renewal(
                hub,
                lers_store,
                renewal_policy,
                entry,
                current.as_ref(),
                state,
                &cert_name,
                now,
            )
            .await
        }
        _ => RenewalCheckReport {
            cert_id: entry.cert_id.clone(),
            tenant_id: entry.tenant_id.clone(),
            outcome: CheckOutcome::Scheduled {
                at: now + time::Duration::hours(1),
                reason: RenewalReason::Threshold,
            },
            next_check: now + time::Duration::hours(1),
        },
    }
}

async fn refresh_ari_if_due<T: HttpTransport>(
    lers_store: &CtrlLersStore,
    renewal_policy: RenewalPolicy,
    entry: &ManagedCertEntry<T>,
    bundle: &CertificateBundle,
    state: &mut lers::storage::RenewalState,
    cert_name: &CertName,
    now: OffsetDateTime,
) {
    use lers::core::AriUsage;
    use lers::storage::{RenewalState, RenewalStateStore as _};

    let meta = bundle.metadata();
    if state.serial_hex.as_deref() != Some(meta.serial_hex.as_str()) {
        *state = RenewalState::default();
        state.serial_hex = Some(meta.serial_hex.clone());
        state.entropy = lers::crypto::secure_random_u64().unwrap_or(0);
    }
    if renewal_policy.ari == AriUsage::Prefer
        && entry
            .managed
            .issuer()
            .client()
            .directory()
            .renewal_info
            .is_some()
        && meta.not_after > now
        && state
            .next_renewal_info_fetch
            .is_none_or(|next_fetch| next_fetch <= now)
        && let Some(cert_id) = &meta.ari_cert_id
    {
        if let Ok(ari_resp) = entry
            .managed
            .issuer()
            .client()
            .fetch_renewal_info(cert_id)
            .await
        {
            state.renewal_info = Some(ari_resp.renewal_info);
            state.renewal_info_failures = 0;
            state.next_renewal_info_fetch = Some(now + time::Duration::hours(6));
        } else {
            state.renewal_info_failures = state.renewal_info_failures.saturating_add(1);
            state.next_renewal_info_fetch = Some(now + time::Duration::minutes(15));
        }
        let _ = lers_store.save_renewal_state(cert_name, state).await;
    }
}

#[allow(clippy::too_many_arguments)]
async fn execute_entry_renewal<T: HttpTransport + Clone + 'static>(
    hub: &WatchHub,
    lers_store: &CtrlLersStore,
    renewal_policy: RenewalPolicy,
    entry: &ManagedCertEntry<T>,
    current: Option<&CertificateBundle>,
    mut state: lers::storage::RenewalState,
    cert_name: &CertName,
    now: OffsetDateTime,
) -> RenewalCheckReport {
    use lers::core::AriUsage;
    use lers::storage::{RenewalState, RenewalStateStore as _};

    let mut req = entry.managed.spec().issue_request();
    if let Some(bundle) = current
        && renewal_policy.ari == AriUsage::Prefer
        && state.renewal_info.is_some()
        && let Some(ari_id) = &bundle.metadata().ari_cert_id
    {
        req = req.replaces(ari_id.clone());
    }

    match entry.managed.issuer().issue(req).await {
        Ok(issued_cert) => match issued_cert.into_bundle(cert_name.clone()) {
            Ok(bundle) => {
                if let Err(err) = lers_store.save_certificate(&bundle).await {
                    return RenewalCheckReport {
                        cert_id: entry.cert_id.clone(),
                        tenant_id: entry.tenant_id.clone(),
                        outcome: CheckOutcome::Failed {
                            error: lers::core::RenewError::Storage(err),
                        },
                        next_check: now + time::Duration::minutes(5),
                    };
                }
                let mut new_state = RenewalState::default();
                new_state.serial_hex = Some(bundle.metadata().serial_hex.clone());
                new_state.entropy = lers::crypto::secure_random_u64().unwrap_or(0);
                let _ = lers_store.save_renewal_state(cert_name, &new_state).await;
                let _ = persist_bundle_to_ctrl_store(
                    hub,
                    &entry.tenant_id,
                    &entry.cert_id,
                    &entry.subjects,
                    &bundle,
                )
                .await;
                RenewalCheckReport {
                    cert_id: entry.cert_id.clone(),
                    tenant_id: entry.tenant_id.clone(),
                    outcome: CheckOutcome::Renewed {
                        metadata: bundle.metadata().clone(),
                    },
                    next_check: now + time::Duration::hours(1),
                }
            }
            Err(err) => RenewalCheckReport {
                cert_id: entry.cert_id.clone(),
                tenant_id: entry.tenant_id.clone(),
                outcome: CheckOutcome::Failed {
                    error: lers::core::RenewError::Storage(err),
                },
                next_check: now + time::Duration::minutes(5),
            },
        },
        Err(err) => {
            state.failures = state.failures.saturating_add(1);
            let retry_at = now + time::Duration::minutes(5);
            state.retry_at = Some(retry_at);
            state.last_failure = Some(RenewalFailure::new(now, err.to_string()));
            let _ = lers_store.save_renewal_state(cert_name, &state).await;
            RenewalCheckReport {
                cert_id: entry.cert_id.clone(),
                tenant_id: entry.tenant_id.clone(),
                outcome: CheckOutcome::Failed {
                    error: lers::core::RenewError::Issue(err),
                },
                next_check: retry_at,
            }
        }
    }
}

async fn persist_bundle_to_ctrl_store(
    hub: &WatchHub,
    tenant_id: &TenantId,
    cert_id: &CertId,
    subjects: &[String],
    bundle: &CertificateBundle,
) -> Result<(CertificateBundleDto, Revision), AcmeError> {
    let key_text = SecretText::new(bundle.private_key_pem().expose_secret());
    let aad = SecretAad::certificate_key(tenant_id.as_str(), cert_id.as_str());
    let encrypted_key = hub.cipher().seal_text(aad, &key_text)?;
    let not_after_unix = bundle.metadata().not_after.unix_timestamp();

    let dto = CertificateBundleDto {
        delivery: None,
        id: cert_id.clone(),
        tenant_id: tenant_id.clone(),
        subjects: subjects.to_vec(),
        chain_pem: bundle.chain_pem().to_owned(),
        encrypted_key,
        not_after_unix,
        source: CertSource::Acme,
    };

    let revision = hub.store().upsert_certificate(dto.clone()).await?;
    hub.notify_revision();
    Ok((dto, revision))
}

/// Parses an ACME / certificate [`KeyAlgorithm`] name (case-insensitive), accepting both
/// `lers-crypto` canonical names and common aliases (`"ecdsa-p256"`, `"rsa-2048"`, etc.).
///
/// # Errors
///
/// Returns [`AcmeError::InvalidInput`] if `raw` does not match any supported algorithm.
pub fn parse_key_algorithm(raw: &str) -> Result<KeyAlgorithm, AcmeError> {
    let normalized = raw.trim().to_ascii_lowercase();
    match normalized.as_str() {
        "ec-p256" | "ecdsa-p256" => Ok(KeyAlgorithm::EcP256),
        "ec-p384" | "ecdsa-p384" => Ok(KeyAlgorithm::EcP384),
        "ed25519" => Ok(KeyAlgorithm::Ed25519),
        "rsa2048" | "rsa-2048" => Ok(KeyAlgorithm::Rsa2048),
        "rsa3072" | "rsa-3072" => Ok(KeyAlgorithm::Rsa3072),
        "rsa4096" | "rsa-4096" => Ok(KeyAlgorithm::Rsa4096),
        "ml-dsa-44" => Ok(KeyAlgorithm::MlDsa44),
        "ml-dsa-65" => Ok(KeyAlgorithm::MlDsa65),
        "ml-dsa-87" => Ok(KeyAlgorithm::MlDsa87),
        _ => Err(AcmeError::InvalidInput(format!(
            "unsupported key algorithm `{raw}`; expected one of ec-p256, ec-p384, ed25519, \
             rsa2048, rsa3072, rsa4096, ml-dsa-44, ml-dsa-65, ml-dsa-87"
        ))),
    }
}

/// Detects a canonical key algorithm label (`"ml-dsa-44"`, `"ml-dsa-65"`, `"ml-dsa-87"`,
/// `"ec-p256"`, `"ec-p384"`, `"ed25519"`, `"rsa2048"`, etc.) from the leaf certificate's SPKI OID
/// in `chain_pem`. Returns `None` if parsing fails or the OID is unrecognized.
#[must_use]
pub fn detect_cert_key_algorithm_from_pem(chain_pem: &str) -> Option<String> {
    let leaf_der = CertificateDer::pem_slice_iter(chain_pem.as_bytes())
        .next()?
        .ok()?;
    let (_, x509) = x509_parser::parse_x509_certificate(leaf_der.as_ref()).ok()?;
    let spki = x509.public_key();
    let oid = spki.algorithm.algorithm.to_id_string();
    match oid.as_str() {
        "2.16.840.1.101.3.4.3.17" => Some("ml-dsa-44".to_owned()),
        "2.16.840.1.101.3.4.3.18" => Some("ml-dsa-65".to_owned()),
        "2.16.840.1.101.3.4.3.19" => Some("ml-dsa-87".to_owned()),
        "1.3.101.112" => Some("ed25519".to_owned()),
        "1.2.840.10045.2.1" => {
            let curve_oid = spki
                .algorithm
                .parameters
                .as_ref()
                .and_then(|any| any.as_oid().ok())
                .map(|o| o.to_id_string());
            match curve_oid.as_deref() {
                Some("1.2.840.10045.3.1.7") => Some("ec-p256".to_owned()),
                Some("1.3.132.0.34") => Some("ec-p384".to_owned()),
                Some("1.3.132.0.35") => Some("ec-p521".to_owned()),
                _ => Some("ecdsa".to_owned()),
            }
        }
        "1.2.840.113549.1.1.1" => match spki.parsed() {
            Ok(PublicKey::RSA(rsa)) => {
                let bits = rsa.key_size();
                match bits {
                    2048 => Some("rsa2048".to_owned()),
                    3072 => Some("rsa3072".to_owned()),
                    4096 => Some("rsa4096".to_owned()),
                    other if other > 0 => Some(format!("rsa{other}")),
                    _ => Some("rsa".to_owned()),
                }
            }
            _ => Some("rsa".to_owned()),
        },
        _ => None,
    }
}

fn account_id_for_directory(
    directory_url: &str,
    account_key_algorithm: KeyAlgorithm,
) -> Result<AccountId, AcmeError> {
    let hex = if account_key_algorithm == KeyAlgorithm::EcP256 {
        sha256_hex(directory_url.as_bytes())
    } else {
        let composite = format!("{directory_url}#{}", account_key_algorithm.name());
        sha256_hex(composite.as_bytes())
    };
    let short = &hex[..24];
    Ok(AccountId::try_new(&format!("acct_{short}"))?)
}

fn derive_cert_name(cert_id: &CertId, fallback_subject: &SubjectId) -> CertName {
    if let Ok(name) = CertName::try_new(cert_id.as_str()) {
        return name;
    }
    let hex = bytes_to_hex(&sha256_bytes(cert_id.as_str().as_bytes())[..12]);
    CertName::try_new(&format!("cert_{hex}"))
        .unwrap_or_else(|_| CertName::from_subject(fallback_subject))
}

fn extract_subjects_from_x509(
    cert: &x509_parser::certificate::X509Certificate<'_>,
) -> Result<Vec<String>, AcmeError> {
    let mut out = Vec::new();
    if let Some(san) = cert
        .subject_alternative_name()
        .map_err(|e| AcmeError::InvalidCertificate(format!("invalid SAN extension: {e}")))?
    {
        for gn in &san.value.general_names {
            match gn {
                GeneralName::DNSName(dns) => out.push((*dns).to_owned()),
                GeneralName::IPAddress(bytes) => {
                    if let Ok(octets) = <[u8; 4]>::try_from(*bytes) {
                        out.push(IpAddr::from(octets).to_string());
                    } else if let Ok(octets) = <[u8; 16]>::try_from(*bytes) {
                        out.push(IpAddr::from(octets).to_string());
                    }
                }
                _ => {}
            }
        }
    }
    if out.is_empty() {
        for cn in cert.subject().iter_common_name() {
            if let Ok(s) = cn.as_str()
                && !s.is_empty()
            {
                out.push(s.to_owned());
            }
        }
    }
    Ok(out)
}
