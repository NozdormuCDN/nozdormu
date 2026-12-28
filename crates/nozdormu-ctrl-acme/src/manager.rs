//! [`AcmeManager`] orchestrating ACME issuance, custom certificate validation, encrypted
//! control-plane persistence, and background ARI / expiry renewals.

mod account;
mod lifecycle;
mod operations;
mod resolver;
pub use operations::{CertificateAction, SiteHttps};
pub use resolver::ResolverBinding;

use std::collections::HashMap;
use std::sync::Arc;
use std::time::Duration;

use crate::ZoneLocator;
use lers::core::{
    AccountBound, AcmeClient, CheckOutcome, HttpTransport, IssueOptions, RenewalPolicy,
    RetryPolicy, TermsOfService, TransportOptions,
};
use lers::crypto::{CryptoError, KeyAlgorithm};
use lers::proto::{ChallengeType, SubjectId};
use lers::solver::{CleanupReaper, Dns01Solver, ReaperOptions};
use nozdormu_ctrl_hub::WatchHub;
pub use nozdormu_ctrl_store::detect_cert_key_algorithm_from_pem;
use nozdormu_ctrl_store::{SecretAad, bytes_to_hex, random_bytes};
use nozdormu_proto::{CertId, CertSource, CertificateBundleDto, Revision, SecretText, TenantId};
use rustls::crypto::aws_lc_rs;
use rustls::sign::CertifiedKey;
use rustls_pki_types::pem::PemObject as _;
use rustls_pki_types::{CertificateDer, PrivateKeyDer};
use time::OffsetDateTime;
use tokio::sync::{RwLock, watch};
use tokio::task::JoinHandle;
use url::Url;
use zilliax::{Challenge, Identity, Source};

use crate::error::AcmeError;
use crate::solvers::{ClusterHttp01Solver, ClusterTlsAlpn01Solver, SelfHostedDns01Solver};
use crate::transport::PqcReqwestTransport;

/// Explicit configuration for [`AcmeManager`] (zero environment variable reads).
#[derive(Clone, Debug)]
pub struct AcmeManagerConfig {
    #[doc = "Controller-owned DoT and DoH identity, shared by Ctrl replicas."]
    pub resolver: Option<ResolverBinding>,
    #[doc = "Trust roots for issued leaves. An empty set selects public roots."]
    pub leaf_roots: Vec<CertificateDer<'static>>,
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
            resolver: None,
            leaf_roots: Vec::new(),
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

#[doc = "One approved issuer selection and its named certificate binding."]
#[derive(Debug, Clone)]
pub struct CertificateOrder {
    #[doc = "Owner of the certificate."]
    pub tenant_id: TenantId,
    #[doc = "Omit for a stable identity-derived binding."]
    pub cert_id: Option<CertId>,
    #[doc = "Requested certificate SANs."]
    pub subjects: Vec<String>,
    #[doc = "Private authority or configured public issuer."]
    pub source: Source,
    #[doc = "Selected proof method."]
    pub challenge: Challenge,
    #[doc = "Override for the default leaf key."]
    pub key_algorithm: Option<KeyAlgorithm>,
    #[doc = "Override for the default ACME signing key."]
    pub account_key_algorithm: Option<KeyAlgorithm>,
}

/// Outcome returned after issuing an ACME certificate or uploading a custom PEM bundle.
#[derive(Debug, Clone)]
pub struct IssuedCertRecord {
    /// Persisted control-plane certificate DTO (private key AEAD-sealed at rest).
    pub certificate: CertificateBundleDto,
    /// Store revision committed by upserting the certificate.
    pub revision: Revision,
}

/// Per-certificate report emitted by [`AcmeManager::check_renewals`].
#[derive(Debug)]
pub struct RenewalCheckReport {
    /// Control-plane certificate identifier.
    pub cert_id: CertId,
    /// Owning tenant identifier.
    pub tenant_id: TenantId,
    #[doc = "Observed issuance or renewal outcome."]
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

type ClientCache<T> = Arc<RwLock<HashMap<(String, KeyAlgorithm), AcmeClient<AccountBound, T>>>>;

#[doc = "Zilliax owner for tenant certificates backed by `CtrlStore`."]
#[derive(Clone)]
pub struct AcmeManager<T: HttpTransport = PqcReqwestTransport> {
    hub: WatchHub,
    transport: T,
    config: AcmeManagerConfig,
    reaper: CleanupReaper,
    dns01_solver: Option<Dns01Solver>,
    self_hosted_dns01_locator: Option<Arc<ZoneLocator>>,
    clients: ClientCache<T>,
}

impl<T: HttpTransport> std::fmt::Debug for AcmeManager<T> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AcmeManager")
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
        let reaper = CleanupReaper::spawn(config.reaper_options);
        Self {
            hub,
            transport,
            config,
            reaper,
            dns01_solver: None,
            self_hosted_dns01_locator: None,
            clients: Arc::new(RwLock::new(HashMap::new())),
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

    /// Returns a reference to the underlying [`WatchHub`].
    #[must_use]
    pub fn hub(&self) -> &WatchHub {
        &self.hub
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
    pub fn self_hosted_dns01_solver(&self, tenant: TenantId) -> SelfHostedDns01Solver {
        let solver = SelfHostedDns01Solver::new(self.hub.clone(), self.reaper.clone(), tenant)
            .with_ttl_secs(self.config.challenge_ttl_secs);
        match &self.self_hosted_dns01_locator {
            Some(locator) => solver.with_zone_locator(Arc::clone(locator)),
            None => solver,
        }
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
        self.issue(CertificateOrder {
            tenant_id,
            cert_id,
            subjects: subjects.iter().map(ToString::to_string).collect(),
            source: Source::Acme {
                directory: directory_url.to_string(),
            },
            challenge: Challenge::try_from(&challenge_type)?,
            key_algorithm,
            account_key_algorithm,
        })
        .await
    }

    #[doc = "Ensure the same managed identity used by automatic site configuration."]
    #[doc = "# Errors"]
    #[doc = "Fails when the tenant lacks access or the selected issuer is unavailable."]
    pub async fn issue(&self, order: CertificateOrder) -> Result<IssuedCertRecord, AcmeError> {
        let mut identity = Identity::server(&order.subjects)?;
        identity.algorithm = order
            .key_algorithm
            .or(self.config.default_cert_key_algorithm)
            .unwrap_or(self.config.key_algorithm)
            .try_into()?;
        let intent = self
            .intent(
                &order.tenant_id,
                order.cert_id,
                identity,
                order.source,
                order.challenge,
                order.account_key_algorithm,
            )
            .await?;
        let record = self.ensure(intent).await?;
        let certificate = record.projection().ok_or(zilliax::Error::Busy)?;
        Ok(IssuedCertRecord {
            certificate,
            revision: record.revision,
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
        let leaf = chain.first().ok_or(CryptoError::InvalidPem {
            reason: "empty certificate chain",
        })?;
        let (_, x509) = x509_parser::parse_x509_certificate(leaf.as_ref())
            .map_err(|e| AcmeError::InvalidCertificate(e.to_string()))?;
        let leaf_spki_raw = x509.public_key().raw.to_vec();
        let supplied = zilliax::Chain::from_pem(chain_pem.clone())
            .map_err(|e| AcmeError::InvalidCertificate(e.to_string()))?;
        let not_after_unix = supplied.info()?.not_after;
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

        let names = supplied
            .server_names(OffsetDateTime::now_utc())
            .map_err(|e| AcmeError::InvalidCertificate(e.to_string()))?;
        let resolved_subjects: Vec<_> = if subjects.is_empty() {
            names.into_iter().collect()
        } else {
            let selected = Identity::server(&subjects)
                .map_err(|e| AcmeError::InvalidCertificate(e.to_string()))?;
            if !selected.names.is_subset(&names) {
                return Err(AcmeError::InvalidCertificate(
                    "requested subject is absent from the leaf".into(),
                ));
            }
            selected.names.into_iter().collect()
        };
        if let Some(tenant) = self.hub.store().get_tenant(&tenant_id).await?
            && (!tenant.enabled
                || tenant.certificates.as_ref().is_some_and(|policy| {
                    resolved_subjects.iter().any(|name| !policy.allows(name))
                }))
        {
            return Err(AcmeError::Unauthorized(tenant_id.to_string()));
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
        })
    }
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
