//! Control-plane daemon lifecycle, KEK `0o600` management, Cluster CA server-cert signing,
//! bootstrap admin token provisioning, and graceful shutdown.

use std::collections::BTreeSet;
use std::fs;
use std::io::Write as _;
use std::net::SocketAddr;
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

use lers::http::TrustAnchors;
use nozdormu_ctrl_acme::{AcmeManager, AcmeManagerConfig, RenewalLoopHandle, parse_key_algorithm};
use nozdormu_ctrl_api::{ApiTlsIdentity, CtrlApiConfig, CtrlApiServer, CtrlApiServerHandle};
use nozdormu_ctrl_hub::{HubServer, HubServerConfig, HubTlsIdentity, WatchHub, WatchHubConfig};
use nozdormu_ctrl_pki::{ClusterCa, ClusterCaConfig};
use nozdormu_ctrl_store::{
    CtrlStore, EnvelopeCipher, RedbCtrlStore, SecretAad, bytes_to_hex, now_unix_ms, random_bytes,
    sha256_bytes,
};
use nozdormu_proto::{ApiTokenDto, ApiTokenRole, SecretText};
use rcgen::{
    CertificateParams, DistinguishedName, DnType, ExtendedKeyUsagePurpose, IsCa, Issuer, KeyPair,
    KeyUsagePurpose, SanType, string::Ia5String,
};
use rustls_pki_types::CertificateDer;
use rustls_pki_types::pem::PemObject as _;
use time::{Duration as TimeDuration, OffsetDateTime};
use tracing::{info, warn};
use url::Url;
use zeroize::Zeroizing;

use crate::config::{CtrlConfig, CtrlError, StoreConfig, decode_hex_32, decode_sha256_hex};

/// Source of the initial or newly issued `Admin` API token for `bootstrap-token`.
#[derive(Debug, Clone)]
pub enum BootstrapTokenInput {
    /// Generate a fresh CSPRNG `noz_admin_<hex>` token.
    Generate,
    /// Use a pre-computed 64-character SHA-256 hex digest.
    HashHex(String),
    /// Read the raw bearer token from a file (trimmed) and hash it with SHA-256.
    TokenFile(std::path::PathBuf),
    /// Hash an explicit raw bearer token secret.
    RawToken(SecretText),
}

/// Outcome returned by [`bootstrap_admin_token`].
#[derive(Clone)]
pub struct BootstrapTokenOutcome {
    /// `true` if a new `Admin` token was inserted into the store; `false` if an active `Admin`
    /// token already existed and `--force` was not specified.
    pub created: bool,
    /// Metadata of the inserted token (when `created` is `true`).
    pub token: Option<ApiTokenDto>,
    /// Newly generated raw token (only populated when `BootstrapTokenInput::Generate` created one).
    pub generated_raw_token: Option<SecretText>,
}

impl std::fmt::Debug for BootstrapTokenOutcome {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("BootstrapTokenOutcome")
            .field("created", &self.created)
            .field("token", &self.token)
            .field(
                "generated_raw_token",
                &self.generated_raw_token.as_ref().map(|_| "[REDACTED]"),
            )
            .finish()
    }
}

fn read_legacy_symmetric_kek(kek_path: &Path) -> Result<Zeroizing<[u8; 32]>, CtrlError> {
    let raw = Zeroizing::new(fs::read(kek_path)?);
    if raw.len() == 32 {
        let mut arr = Zeroizing::new([0u8; 32]);
        arr.copy_from_slice(&raw);
        Ok(arr)
    } else {
        let as_str = std::str::from_utf8(&raw).map_err(|_| {
            CtrlError::Config(format!(
                "KEK file `{}` must be 32 raw bytes or 64 hex chars",
                kek_path.display()
            ))
        })?;
        Ok(Zeroizing::new(decode_hex_32(as_str.trim())?))
    }
}

/// Loads the 32-byte master KEK from `kek_path`, or generates and persists a CSPRNG 32-byte KEK
/// atomically with `0o600` file permissions if missing.
///
/// Supports both raw 32-byte binary files and 64-character hexadecimal files on read.
///
/// # Errors
///
/// Returns [`CtrlError`] if filesystem I/O, permission setting, CSPRNG generation, or key decoding
/// fails.
pub fn load_or_generate_kek(kek_path: &Path, key_id: u32) -> Result<EnvelopeCipher, CtrlError> {
    if let Some(parent) = kek_path.parent()
        && !parent.as_os_str().is_empty()
    {
        fs::create_dir_all(parent)?;
    }

    if kek_path.exists() {
        let key_bytes = read_legacy_symmetric_kek(kek_path)?;
        return Ok(EnvelopeCipher::new(key_id, *key_bytes)?);
    }

    let key_bytes = Zeroizing::new(random_bytes::<32>()?);
    write_secret_file_0600(kek_path, &*key_bytes)?;
    info!(path = %kek_path.display(), "generated new 32-byte control-plane master KEK (0o600)");
    Ok(EnvelopeCipher::new(key_id, *key_bytes)?)
}

/// Loads or generates the post-quantum `NOZKEMK1` (`ML-KEM-1024`) primary master KEK at
/// `kek_kem_path` (`0o600` permissions if newly created), and if a legacy 32-byte (or 64-hex)
/// symmetric KEK already exists at `kek_path`, registers it via
/// [`EnvelopeCipher::with_legacy_symmetric_key`] under `key_id` so existing encrypted database
/// records remain seamlessly decryptable while all new seals use `ML-KEM-1024 + HKDF-SHA384 +
/// AES-256-GCM`.
///
/// # Errors
///
/// Returns [`CtrlError`] if filesystem I/O, permission setting, KEM key generation/parsing, or
/// legacy symmetric key decoding fails.
pub fn load_or_generate_kek_with_kem(
    kek_path: &Path,
    kek_kem_path: &Path,
    key_id: u32,
) -> Result<EnvelopeCipher, CtrlError> {
    if let Some(parent) = kek_kem_path.parent()
        && !parent.as_os_str().is_empty()
    {
        fs::create_dir_all(parent)?;
    }

    let mut cipher = if kek_kem_path.exists() {
        let kem_bytes = Zeroizing::new(fs::read(kek_kem_path)?);
        EnvelopeCipher::from_kem_1024_bytes(key_id, &kem_bytes)?
    } else {
        let (cipher, kem_bytes) = EnvelopeCipher::generate_kem_1024(key_id)?;
        write_secret_file_0600(kek_kem_path, &kem_bytes)?;
        info!(
            path = %kek_kem_path.display(),
            "generated new ML-KEM-1024 NOZKEMK1 control-plane master KEK (0o600)"
        );
        cipher
    };

    if kek_path.exists() {
        let legacy_key = read_legacy_symmetric_kek(kek_path)?;
        cipher = cipher.with_legacy_symmetric_key(key_id, *legacy_key)?;
        info!(
            path = %kek_path.display(),
            key_id,
            "registered legacy 32-byte symmetric KEK for seamless backward decryption"
        );
    }

    Ok(cipher)
}

fn write_secret_file_0600(path: &Path, data: &[u8]) -> Result<(), CtrlError> {
    let parent = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    fs::create_dir_all(parent)?;

    let suffix = bytes_to_hex(&random_bytes::<8>()?);
    let file_name = path.file_name().and_then(|n| n.to_str()).unwrap_or("kek");
    let tmp_path = parent.join(format!(".{file_name}.tmp.{suffix}"));

    #[cfg(unix)]
    let mut file = {
        use std::os::unix::fs::OpenOptionsExt as _;
        fs::OpenOptions::new()
            .create_new(true)
            .write(true)
            .mode(0o600)
            .open(&tmp_path)?
    };
    #[cfg(not(unix))]
    let mut file = fs::OpenOptions::new()
        .create_new(true)
        .write(true)
        .open(&tmp_path)?;

    let write_res = (|| -> Result<(), std::io::Error> {
        file.write_all(data)?;
        file.sync_all()?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            fs::set_permissions(&tmp_path, fs::Permissions::from_mode(0o600))?;
        }
        Ok(())
    })();
    if let Err(err) = write_res {
        let _ = fs::remove_file(&tmp_path);
        return Err(CtrlError::Io(err));
    }
    drop(file);

    fs::rename(&tmp_path, path)?;
    Ok(())
}

/// Opens the configured [`CtrlStore`] backend (`redb` or `postgres`).
///
/// # Errors
///
/// Returns [`CtrlError`] if directory creation or database initialization fails.
pub async fn open_store(cfg: &CtrlConfig) -> Result<Arc<dyn CtrlStore>, CtrlError> {
    cfg.validate()?;
    fs::create_dir_all(&cfg.data_dir)?;

    match &cfg.store {
        StoreConfig::Redb { .. } => {
            let path = cfg
                .redb_path()
                .ok_or_else(|| CtrlError::Config("missing redb path".to_owned()))?;
            if let Some(parent) = path.parent()
                && !parent.as_os_str().is_empty()
            {
                fs::create_dir_all(parent)?;
            }
            let store = RedbCtrlStore::open(&path).await?;
            Ok(Arc::new(store))
        }
        #[cfg(not(feature = "postgres"))]
        StoreConfig::Postgres { .. } => Err(CtrlError::Config(
            "postgres store backend requires compiling nozdormu-ctrl with `--features postgres`"
                .to_owned(),
        )),
        #[cfg(feature = "postgres")]
        StoreConfig::Postgres {
            url,
            tls_ca_cert_path,
            max_connections,
            enable_listen_notify,
            pqc_strict,
        } => {
            open_postgres_store(
                url,
                tls_ca_cert_path.as_deref(),
                *max_connections,
                *enable_listen_notify,
                *pqc_strict,
            )
            .await
        }
    }
}

#[cfg(feature = "postgres")]
async fn open_postgres_store(
    url: &str,
    tls_ca_cert_path: Option<&Path>,
    max_connections: usize,
    enable_listen_notify: bool,
    pqc_strict: bool,
) -> Result<Arc<dyn CtrlStore>, CtrlError> {
    use nozdormu_ctrl_store::{PgCtrlStore, PgStoreConfig, PgTlsMode};

    let tls = match tls_ca_cert_path {
        Some(path) => PgTlsMode::RustlsCaPem(fs::read_to_string(path)?),
        None => PgTlsMode::Disable,
    };
    let mut pg_cfg = PgStoreConfig::new(url, tls).with_pqc_strict(pqc_strict);
    pg_cfg.max_connections = max_connections;
    pg_cfg.enable_listen_notify = enable_listen_notify;
    let store = PgCtrlStore::connect(pg_cfg).await?;
    Ok(Arc::new(store))
}

/// Ensures or creates an `Admin` API token in the configured [`CtrlStore`] without starting any
/// network servers.
///
/// When `force` is `false`, uses [`CtrlStore::ensure_bootstrap_admin_token`] so insertion only
/// succeeds when zero active `Admin` tokens exist. When `force` is `true`, always creates a new
/// `Admin` token via [`CtrlStore::create_token`].
///
/// # Errors
///
/// Returns [`CtrlError`] if opening the store, reading `--token-file`, hashing, or writing fails.
pub async fn bootstrap_admin_token(
    cfg: &CtrlConfig,
    name: &str,
    input: BootstrapTokenInput,
    force: bool,
) -> Result<BootstrapTokenOutcome, CtrlError> {
    let store = open_store(cfg).await?;
    apply_bootstrap_admin_token(store.as_ref(), name, input, force).await
}

async fn apply_bootstrap_admin_token(
    store: &dyn CtrlStore,
    name: &str,
    input: BootstrapTokenInput,
    force: bool,
) -> Result<BootstrapTokenOutcome, CtrlError> {
    let (token_sha256, generated_raw) = match input {
        BootstrapTokenInput::Generate => {
            let raw = format!("noz_admin_{}", bytes_to_hex(&random_bytes::<24>()?));
            let hash = sha256_bytes(raw.as_bytes());
            (hash, Some(SecretText::new(raw)))
        }
        BootstrapTokenInput::HashHex(hex) => (decode_sha256_hex(&hex)?, None),
        BootstrapTokenInput::TokenFile(path) => {
            let raw = Zeroizing::new(fs::read_to_string(&path)?);
            let trimmed = raw.trim();
            if trimmed.is_empty() {
                return Err(CtrlError::Config(format!(
                    "bootstrap admin token file `{}` is empty",
                    path.display()
                )));
            }
            (sha256_bytes(trimmed.as_bytes()), None)
        }
        BootstrapTokenInput::RawToken(raw) => {
            let trimmed = raw.expose_secret().trim();
            if trimmed.is_empty() {
                return Err(CtrlError::Config(
                    "bootstrap admin token must not be empty".to_owned(),
                ));
            }
            (sha256_bytes(trimmed.as_bytes()), None)
        }
    };

    let now_ms = now_unix_ms();
    let token_id = format!("tok_admin_{}", bytes_to_hex(&random_bytes::<8>()?));
    let dto = ApiTokenDto {
        id: token_id,
        name: name.to_owned(),
        role: ApiTokenRole::Admin,
        tenant_id: None,
        created_at_ms: now_ms,
        expires_at_ms: None,
    };

    if force {
        let saved = store.create_token(dto, token_sha256).await?;
        Ok(BootstrapTokenOutcome {
            created: true,
            token: Some(saved),
            generated_raw_token: generated_raw,
        })
    } else {
        let inserted = store
            .ensure_bootstrap_admin_token(dto.clone(), token_sha256, now_ms)
            .await?;
        Ok(BootstrapTokenOutcome {
            created: inserted,
            token: if inserted { Some(dto) } else { None },
            generated_raw_token: if inserted { generated_raw } else { None },
        })
    }
}

/// Running `nozdormu-ctrl` daemon holding all active control-plane servers and background tasks.
pub struct CtrlDaemonHandle {
    store: Arc<dyn CtrlStore>,
    cluster_ca: Arc<ClusterCa>,
    hub: WatchHub,
    hub_handle: Option<nozdormu_ctrl_hub::HubServerHandle>,
    #[cfg(feature = "embedded-dns")]
    embedded_dns_handle: Option<nozdormu_ctrl_hub::EmbeddedDnsHandle>,
    api_handle: Option<CtrlApiServerHandle>,
    renewal_handle: Option<RenewalLoopHandle>,
}

impl std::fmt::Debug for CtrlDaemonHandle {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CtrlDaemonHandle")
            .field("hub", &self.hub)
            .field("hub_handle", &self.hub_handle)
            .field("api_handle", &self.api_handle)
            .finish_non_exhaustive()
    }
}

impl CtrlDaemonHandle {
    /// Returns the bound `WatchHub` enrollment / HTTP-01 TLS address.
    ///
    /// # Panics
    ///
    /// Never panics while running (panics only if called after shutdown, which consumes `self`).
    #[must_use]
    pub fn hub_enroll_addr(&self) -> Option<SocketAddr> {
        self.hub_handle
            .as_ref()
            .map(nozdormu_ctrl_hub::HubServerHandle::enroll_addr)
    }

    /// Returns the bound `WatchHub` mTLS HTTP/2 stream address.
    #[must_use]
    pub fn hub_mtls_addr(&self) -> Option<SocketAddr> {
        self.hub_handle
            .as_ref()
            .map(nozdormu_ctrl_hub::HubServerHandle::mtls_addr)
    }

    /// Returns the bound optional plaintext HTTP-01 fallback address.
    #[must_use]
    pub fn hub_http01_addr(&self) -> Option<SocketAddr> {
        self.hub_handle
            .as_ref()
            .and_then(nozdormu_ctrl_hub::HubServerHandle::http01_addr)
    }

    /// Returns the bound REST API listen address.
    #[must_use]
    pub fn api_listen_addr(&self) -> Option<SocketAddr> {
        self.api_handle
            .as_ref()
            .map(CtrlApiServerHandle::listen_addr)
    }

    /// Returns the internal Cluster Root CA certificate PEM.
    #[must_use]
    pub fn cluster_ca_pem(&self) -> &str {
        self.cluster_ca.ca_cert_pem()
    }

    /// Returns a handle to the underlying [`CtrlStore`].
    #[must_use]
    pub fn store(&self) -> &Arc<dyn CtrlStore> {
        &self.store
    }

    /// Returns a handle to the underlying [`WatchHub`].
    #[must_use]
    pub fn hub(&self) -> &WatchHub {
        &self.hub
    }

    /// Returns the bound `UDP` addresses of the in-process `embedded-dns` server, if enabled.
    #[cfg(feature = "embedded-dns")]
    #[must_use]
    pub fn embedded_dns_udp_addrs(&self) -> &[SocketAddr] {
        self.embedded_dns_handle
            .as_ref()
            .map_or(&[], nozdormu_ctrl_hub::EmbeddedDnsHandle::udp_addrs)
    }

    /// Returns the bound `TCP` addresses of the in-process `embedded-dns` server, if enabled.
    #[cfg(feature = "embedded-dns")]
    #[must_use]
    pub fn embedded_dns_tcp_addrs(&self) -> &[SocketAddr] {
        self.embedded_dns_handle
            .as_ref()
            .map_or(&[], nozdormu_ctrl_hub::EmbeddedDnsHandle::tcp_addrs)
    }

    /// Returns the bound `DoT` addresses of the in-process `embedded-dns` server, if enabled.
    #[cfg(feature = "embedded-dns")]
    #[must_use]
    pub fn embedded_dns_dot_addrs(&self) -> &[SocketAddr] {
        self.embedded_dns_handle
            .as_ref()
            .map_or(&[], nozdormu_ctrl_hub::EmbeddedDnsHandle::dot_addrs)
    }

    /// Returns the bound `DoH` addresses of the in-process `embedded-dns` server, if enabled.
    #[cfg(feature = "embedded-dns")]
    #[must_use]
    pub fn embedded_dns_doh_addrs(&self) -> &[SocketAddr] {
        self.embedded_dns_handle
            .as_ref()
            .map_or(&[], nozdormu_ctrl_hub::EmbeddedDnsHandle::doh_addrs)
    }

    /// Returns the bound admin `HTTP` address of the in-process `embedded-dns` server, if enabled.
    #[cfg(feature = "embedded-dns")]
    #[must_use]
    pub fn embedded_dns_admin_addr(&self) -> Option<SocketAddr> {
        self.embedded_dns_handle
            .as_ref()
            .and_then(nozdormu_ctrl_hub::EmbeddedDnsHandle::admin_addr)
    }

    /// Gracefully shuts down the REST API server, ACME renewal loop, optional embedded DNS server,
    /// and `WatchHub` server.
    pub async fn shutdown(mut self) {
        if let Some(api) = self.api_handle.take() {
            api.shutdown().await;
        }
        if let Some(renewal) = self.renewal_handle.take() {
            renewal.shutdown().await;
        }
        #[cfg(feature = "embedded-dns")]
        if let Some(embedded_dns) = self.embedded_dns_handle.take() {
            let _ = embedded_dns.shutdown().await;
        }
        if let Some(hub) = self.hub_handle.take() {
            hub.shutdown().await;
        }
    }
}

/// Control-plane daemon launcher.
#[derive(Debug, Clone, Copy)]
pub struct CtrlDaemon;

impl CtrlDaemon {
    /// Initializes storage, master KEK (`0o600`), `ClusterCa`, optional bootstrap admin token,
    /// `WatchHub`, `AcmeManager`, and `CtrlApiServer`.
    ///
    /// # Errors
    ///
    /// Returns [`CtrlError`] if configuration validation, store initialization, KEK loading,
    /// TLS setup, or socket binding fails.
    pub async fn start(cfg: CtrlConfig) -> Result<CtrlDaemonHandle, CtrlError> {
        cfg.validate()?;
        let store = open_store(&cfg).await?;
        let kek_kem_path = cfg.resolved_kek_kem_path();
        let cipher = Arc::new(load_or_generate_kek_with_kem(
            &cfg.kek_path,
            &kek_kem_path,
            cfg.kek_key_id,
        )?);
        let ca_cfg = ClusterCaConfig {
            ca_algorithm: cfg.hub.ca_algorithm,
            hub_cert_algorithm: cfg.hub.hub_cert_algorithm,
            node_cert_algorithm: cfg.hub.node_cert_algorithm,
            ..ClusterCaConfig::default()
        };
        let cluster_ca = Arc::new(
            ClusterCa::load_or_init_with_config(Arc::clone(&store), Arc::clone(&cipher), ca_cfg)
                .await?,
        );

        apply_bootstrap_config(&cfg, store.as_ref()).await?;

        let hub_cfg = WatchHubConfig {
            challenge_ack_timeout: Duration::from_secs(cfg.hub.challenge_ack_timeout_secs.max(1)),
            revision_poll_interval: Duration::from_millis(
                cfg.hub.revision_poll_interval_ms.max(50),
            ),
            ..WatchHubConfig::default()
        };
        let hub = WatchHub::new(
            Arc::clone(&store),
            Arc::clone(&cipher),
            Arc::clone(&cluster_ca),
            hub_cfg,
        );

        let hub_tls_identity = resolve_hub_tls_identity(&cfg, store.as_ref(), &cipher).await?;
        let hub_server = HubServer::new(
            hub.clone(),
            HubServerConfig {
                enroll_addr: cfg.hub.enroll_addr,
                mtls_addr: cfg.hub.mtls_addr,
                http01_addr: cfg.hub.http01_addr,
                tls_identity: hub_tls_identity.clone(),
                mtls_tls_identity: None,
                provider: None,
            },
        );
        let hub_handle = hub_server.serve().await?;

        #[cfg(feature = "embedded-dns")]
        let embedded_dns_handle = match cfg.embedded_dns.as_ref().filter(|c| c.enabled) {
            Some(dns_cfg) => Some(start_embedded_dns(&hub, &hub_tls_identity, dns_cfg).await?),
            None => None,
        };
        #[cfg(not(feature = "embedded-dns"))]
        let _ = hub_tls_identity;

        let acme_cfg = build_acme_config(&cfg)?;
        let acme = Arc::new(AcmeManager::with_reqwest_transport(hub.clone(), acme_cfg)?);
        let renewal_handle = acme.spawn_renewal_loop();

        let api_tls = match (&cfg.api.tls_cert_path, &cfg.api.tls_key_path) {
            (Some(cert_path), Some(key_path)) => {
                let cert_pem = fs::read_to_string(cert_path)?;
                let key_pem = SecretText::new(fs::read_to_string(key_path)?);
                Some(ApiTlsIdentity::from_pem(cert_pem, key_pem))
            }
            _ => None,
        };
        let default_acme_directory_url = cfg
            .acme
            .default_directory_url
            .as_deref()
            .map(Url::parse)
            .transpose()
            .map_err(|e| CtrlError::Config(format!("invalid acme.default_directory_url: {e}")))?;

        let api_cfg = CtrlApiConfig {
            listen_addr: cfg.api.listen_addr,
            tls: api_tls,
            default_acme_directory_url,
            max_body_bytes: cfg.api.max_body_bytes,
            provider: None,
        }
        .with_pqc_strict(cfg.api.pqc_strict);
        let api_handle = CtrlApiServer::new(hub.clone(), acme, api_cfg)
            .serve()
            .await?;

        Ok(CtrlDaemonHandle {
            store,
            cluster_ca,
            hub,
            hub_handle: Some(hub_handle),
            #[cfg(feature = "embedded-dns")]
            embedded_dns_handle,
            api_handle: Some(api_handle),
            renewal_handle: Some(renewal_handle),
        })
    }
}

#[cfg(feature = "embedded-dns")]
async fn start_embedded_dns(
    hub: &WatchHub,
    hub_tls_identity: &HubTlsIdentity,
    dns_cfg: &crate::config::EmbeddedDnsConfig,
) -> Result<nozdormu_ctrl_hub::EmbeddedDnsHandle, CtrlError> {
    let mut svc_cfg = nozdormu_ctrl_hub::EmbeddedDnsServiceConfig {
        udp_addrs: dns_cfg.udp_addrs.clone(),
        udp_workers: dns_cfg.udp_workers,
        tcp_addrs: dns_cfg.tcp_addrs.clone(),
        dot_addrs: dns_cfg.dot_addrs.clone(),
        doh_addrs: dns_cfg.doh_addrs.clone(),
        admin_addr: dns_cfg.admin_addr,
        pqc_strict: dns_cfg.pqc_strict,
        mmdb_path: dns_cfg.mmdb_path.clone(),
        drain_timeout: Duration::from_secs(dns_cfg.drain_timeout_secs.max(1)),
        prober_enabled: true,
        ..nozdormu_ctrl_hub::EmbeddedDnsServiceConfig::default()
    };
    svc_cfg.set_rrl(
        dns_cfg.rrl.enabled,
        dns_cfg.rrl.responses_per_sec,
        dns_cfg.rrl.burst,
        dns_cfg.rrl.slip_ratio,
        dns_cfg.rrl.ipv4_prefix_len,
        dns_cfg.rrl.ipv6_prefix_len,
        dns_cfg.rrl.max_entries_per_shard,
    );
    match (&dns_cfg.tls_cert_path, &dns_cfg.tls_key_path) {
        (Some(cert_path), Some(key_path)) => {
            svc_cfg.push_tls_files(cert_path.clone(), key_path.clone());
        }
        (None, None) if !dns_cfg.dot_addrs.is_empty() || !dns_cfg.doh_addrs.is_empty() => {
            svc_cfg.push_tls_pem(
                hub_tls_identity.cert_chain_pem.clone(),
                hub_tls_identity.key_pem.clone(),
            );
        }
        _ => {}
    }
    Ok(nozdormu_ctrl_hub::EmbeddedDnsService::start(hub, svc_cfg).await?)
}

async fn apply_bootstrap_config(cfg: &CtrlConfig, store: &dyn CtrlStore) -> Result<(), CtrlError> {
    if let Some(ref hash_hex) = cfg.bootstrap_admin_token_hash {
        let outcome = apply_bootstrap_admin_token(
            store,
            "bootstrap-admin",
            BootstrapTokenInput::HashHex(hash_hex.clone()),
            false,
        )
        .await?;
        if outcome.created {
            info!("applied bootstrap_admin_token_hash into CtrlStore");
        }
    } else if let Some(ref token_file) = cfg.bootstrap_admin_token_file {
        let outcome = apply_bootstrap_admin_token(
            store,
            "bootstrap-admin",
            BootstrapTokenInput::TokenFile(token_file.clone()),
            false,
        )
        .await?;
        if outcome.created {
            info!(path = %token_file.display(), "applied bootstrap_admin_token_file into CtrlStore");
        }
    }
    Ok(())
}

async fn resolve_hub_tls_identity(
    cfg: &CtrlConfig,
    store: &dyn CtrlStore,
    cipher: &EnvelopeCipher,
) -> Result<HubTlsIdentity, CtrlError> {
    if let (Some(cert_path), Some(key_path)) = (&cfg.hub.tls_cert_path, &cfg.hub.tls_key_path) {
        let cert_pem = fs::read_to_string(cert_path)?;
        let key_pem = SecretText::new(fs::read_to_string(key_path)?);
        return Ok(HubTlsIdentity::from_pem(cert_pem, key_pem));
    }

    let ca_state = store
        .get_cluster_ca()
        .await?
        .ok_or_else(|| CtrlError::Config("cluster CA missing after initialization".to_owned()))?;
    let ca_key_secret = cipher.open_text(SecretAad::cluster_ca(), &ca_state.encrypted_ca_key)?;
    let ca_key = KeyPair::from_pem(ca_key_secret.expose_secret())?;
    let issuer = Issuer::from_ca_cert_pem(&ca_state.ca_cert_pem, ca_key)?;

    let mut sans = BTreeSet::new();
    sans.insert("localhost".to_owned());
    sans.insert("127.0.0.1".to_owned());
    if !cfg.hub.enroll_addr.ip().is_unspecified() {
        sans.insert(cfg.hub.enroll_addr.ip().to_string());
    }
    if !cfg.hub.mtls_addr.ip().is_unspecified() {
        sans.insert(cfg.hub.mtls_addr.ip().to_string());
    }
    for s in &cfg.hub.tls_sans {
        if !s.trim().is_empty() {
            sans.insert(s.trim().to_owned());
        }
    }

    let leaf_key = Zeroizing::new(KeyPair::generate_for(
        cfg.hub.hub_cert_algorithm.rcgen_algorithm(),
    )?);
    let now = OffsetDateTime::now_utc();
    let mut params = CertificateParams::default();
    params.distinguished_name = DistinguishedName::new();
    params
        .distinguished_name
        .push(DnType::CommonName, "nozdormu-ctrl-hub");
    params.is_ca = IsCa::NoCa;
    params.key_usages = vec![
        KeyUsagePurpose::DigitalSignature,
        KeyUsagePurpose::KeyEncipherment,
    ];
    params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];
    params.not_before = now - TimeDuration::minutes(5);
    params.not_after = now + TimeDuration::days(365);

    for san in sans {
        if let Ok(ip) = san.parse() {
            params.subject_alt_names.push(SanType::IpAddress(ip));
        } else if let Ok(dns) = Ia5String::try_from(san.as_str()) {
            params.subject_alt_names.push(SanType::DnsName(dns));
        } else {
            warn!(san, "ignoring invalid hub TLS SAN entry");
        }
    }

    let leaf_cert = params.signed_by(&*leaf_key, &issuer)?;
    let chain_pem = format!("{}\n{}", leaf_cert.pem(), ca_state.ca_cert_pem);
    Ok(HubTlsIdentity::from_pem(
        chain_pem,
        SecretText::new(leaf_key.serialize_pem()),
    ))
}

fn build_acme_config(cfg: &CtrlConfig) -> Result<AcmeManagerConfig, CtrlError> {
    let contact_urls = cfg
        .acme
        .contact_urls
        .iter()
        .map(|s| {
            Url::parse(s).map_err(|e| CtrlError::Config(format!("invalid acme contact URL: {e}")))
        })
        .collect::<Result<Vec<Url>, _>>()?;

    let mut out = AcmeManagerConfig {
        renewal_check_interval: Duration::from_secs(cfg.acme.renewal_interval_secs.max(1)),
        contact_urls,
        pqc_strict: cfg.acme.pqc_strict,
        ..AcmeManagerConfig::default()
    };
    if let Some(ref alg) = cfg.acme.default_account_key_algorithm {
        out.default_account_key_algorithm = parse_key_algorithm(alg)?;
    }
    if let Some(ref alg) = cfg.acme.default_cert_key_algorithm {
        out.default_cert_key_algorithm = Some(parse_key_algorithm(alg)?);
    }

    if let Some(path) = &cfg.acme.leaf_ca_cert_path {
        let roots = fs::read(path)?;
        out.leaf_roots = CertificateDer::pem_slice_iter(&roots)
            .collect::<Result<_, _>>()
            .map_err(|err| CtrlError::Config(err.to_string()))?;
        if out.leaf_roots.is_empty() {
            return Err(CtrlError::Config("empty ACME leaf trust bundle".into()));
        }
    }
    if let Some(ref ca_path) = cfg.acme.ca_cert_path {
        let ca_pem = fs::read(ca_path)?;
        let certs = CertificateDer::pem_slice_iter(&ca_pem)
            .collect::<Result<Vec<CertificateDer<'static>>, _>>()
            .map_err(|e| {
                CtrlError::Config(format!("invalid ACME CA PEM `{}`: {e}", ca_path.display()))
            })?;
        out.transport_options.trust_anchors = TrustAnchors::PlatformWith(certs);
    }

    Ok(out)
}

/// Waits until `SIGINT` (Ctrl-C) or `SIGTERM` is received.
pub async fn wait_for_shutdown_signal() {
    #[cfg(unix)]
    {
        use tokio::signal::unix::{SignalKind, signal};
        match signal(SignalKind::terminate()) {
            Ok(mut sigterm) => {
                tokio::select! {
                    _ = tokio::signal::ctrl_c() => {}
                    _ = sigterm.recv() => {}
                }
            }
            Err(_) => {
                let _ = tokio::signal::ctrl_c().await;
            }
        }
    }
    #[cfg(not(unix))]
    {
        let _ = tokio::signal::ctrl_c().await;
    }
}
