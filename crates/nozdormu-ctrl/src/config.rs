//! Explicit TOML configuration schema and validation for [`nozdormu-ctrl`](crate).

use std::fs;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};

use nozdormu_ctrl_acme::{AcmeManagerConfig, parse_key_algorithm};
use nozdormu_ctrl_pki::ClusterCertAlgorithm;
use serde::{Deserialize, Serialize};
use thiserror::Error;
use url::Url;

/// Errors returned while loading, validating, or running [`nozdormu-ctrl`](crate).
#[derive(Debug, Error)]
pub enum CtrlError {
    /// Configuration file read, TOML parse, or validation error.
    #[error("configuration error: {0}")]
    Config(String),

    /// Filesystem I/O error.
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),

    /// Control-plane store error.
    #[error("store error: {0}")]
    Store(#[from] nozdormu_ctrl_store::StoreError),

    /// Cluster PKI error.
    #[error("pki error: {0}")]
    Pki(#[from] nozdormu_ctrl_pki::PkiError),

    /// `WatchHub` server error.
    #[error("hub error: {0}")]
    Hub(#[from] nozdormu_ctrl_hub::HubError),

    /// ACME manager error.
    #[error("acme error: {0}")]
    Acme(#[from] nozdormu_ctrl_acme::AcmeError),

    /// Control-plane REST API error.
    #[error("api error: {0}")]
    Api(#[from] nozdormu_ctrl_api::ApiError),
}

const fn default_kek_key_id() -> u32 {
    1
}

const fn default_pg_max_connections() -> usize {
    8
}

const fn default_true() -> bool {
    true
}

const fn default_challenge_ack_timeout_secs() -> u64 {
    10
}

const fn default_revision_poll_interval_ms() -> u64 {
    2000
}

const fn default_max_body_bytes() -> usize {
    4 * 1024 * 1024
}

const fn default_renewal_interval_secs() -> u64 {
    300
}

const fn default_ca_algorithm() -> ClusterCertAlgorithm {
    ClusterCertAlgorithm::MlDsa87
}

const fn default_leaf_cert_algorithm() -> ClusterCertAlgorithm {
    ClusterCertAlgorithm::MlDsa65
}

const fn default_dns_udp_workers() -> usize {
    1
}

const fn default_dns_drain_timeout_secs() -> u64 {
    5
}

const fn default_rrl_responses_per_sec() -> u32 {
    100
}

const fn default_rrl_burst() -> u32 {
    200
}

const fn default_rrl_slip_ratio() -> u32 {
    2
}

const fn default_rrl_ipv4_prefix_len() -> u8 {
    24
}

const fn default_rrl_ipv6_prefix_len() -> u8 {
    56
}

const fn default_rrl_max_entries_per_shard() -> usize {
    4096
}

/// Top-level `nozdormu-ctrl` TOML configuration (zero environment variable reads).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CtrlConfig {
    /// Working state directory for control-plane data.
    pub data_dir: PathBuf,
    /// Persistence backend configuration (`redb` or `postgres`).
    pub store: StoreConfig,
    /// Path to the legacy 32-byte symmetric KEK file (read-only compatibility if it already exists).
    pub kek_path: PathBuf,
    /// Optional path to the `NOZKEMK1` `ML-KEM-1024` master KEK file
    /// (defaults to `<data_dir>/ctrl.kem.key`, auto-created with `0o600` permissions if missing).
    #[serde(default)]
    pub kek_kem_path: Option<PathBuf>,
    /// Primary key ID stamped onto newly sealed AEAD envelopes (defaults to `1`).
    #[serde(default = "default_kek_key_id")]
    pub kek_key_id: u32,
    /// Optional SHA-256 hex digest of an initial `Admin` API token applied when no admin exists.
    #[serde(default)]
    pub bootstrap_admin_token_hash: Option<String>,
    /// Optional path to a file containing an initial raw `Admin` API token (applied when no admin exists).
    #[serde(default)]
    pub bootstrap_admin_token_file: Option<PathBuf>,
    /// `WatchHub` enrollment, mTLS H2 stream, and HTTP-01 fallback listener settings.
    pub hub: HubConfig,
    /// Control-plane REST API listener settings.
    pub api: ApiConfig,
    /// ACME directory, contact, and background renewal settings.
    #[serde(default)]
    pub acme: AcmeConfig,
    /// Optional in-process authoritative DNS/GSLB service settings (`[embedded_dns]`, requires `embedded-dns` feature).
    #[serde(default)]
    pub embedded_dns: Option<EmbeddedDnsConfig>,
}

/// `UDP` Response Rate Limiting (`RRL`) settings for [`EmbeddedDnsConfig`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct EmbeddedDnsRrlConfig {
    /// Enables or disables `RRL` on `UDP` responses (defaults to `true`).
    #[serde(default = "default_true")]
    pub enabled: bool,
    /// Steady-state token refill rate per second per bucket (defaults to `100`).
    #[serde(default = "default_rrl_responses_per_sec")]
    pub responses_per_sec: u32,
    /// Maximum token bucket capacity (defaults to `200`).
    #[serde(default = "default_rrl_burst")]
    pub burst: u32,
    /// Slip ratio `N` (`1` out of `N` over-limit responses gets `TC=1` Slip; `0` drops all).
    #[serde(default = "default_rrl_slip_ratio")]
    pub slip_ratio: u32,
    /// `IPv4` subnet prefix length for `RRL` bucketing (defaults to `24`).
    #[serde(default = "default_rrl_ipv4_prefix_len")]
    pub ipv4_prefix_len: u8,
    /// `IPv6` subnet prefix length for `RRL` bucketing (defaults to `56`).
    #[serde(default = "default_rrl_ipv6_prefix_len")]
    pub ipv6_prefix_len: u8,
    /// Maximum tracked buckets per shard before eviction (defaults to `4096`).
    #[serde(default = "default_rrl_max_entries_per_shard")]
    pub max_entries_per_shard: usize,
}

impl Default for EmbeddedDnsRrlConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            responses_per_sec: default_rrl_responses_per_sec(),
            burst: default_rrl_burst(),
            slip_ratio: default_rrl_slip_ratio(),
            ipv4_prefix_len: default_rrl_ipv4_prefix_len(),
            ipv6_prefix_len: default_rrl_ipv6_prefix_len(),
            max_entries_per_shard: default_rrl_max_entries_per_shard(),
        }
    }
}

/// In-process authoritative `DNS` / `GSLB` server configuration (`[embedded_dns]`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EmbeddedDnsConfig {
    /// Enables the embedded authoritative `DNS` server inside `nozdormu-ctrl`.
    #[serde(default)]
    pub enabled: bool,
    /// `UDP` DNS listener socket addresses.
    #[serde(default)]
    pub udp_addrs: Vec<SocketAddr>,
    /// Number of `SO_REUSEPORT` `UDP` worker tasks per configured address (defaults to `1`).
    #[serde(default = "default_dns_udp_workers")]
    pub udp_workers: usize,
    /// `TCP` DNS listener socket addresses.
    #[serde(default)]
    pub tcp_addrs: Vec<SocketAddr>,
    /// `DoT` (`TLS`) listener socket addresses.
    #[serde(default)]
    pub dot_addrs: Vec<SocketAddr>,
    /// `DoH` (`HTTPS` `/dns-query`) listener socket addresses.
    #[serde(default)]
    pub doh_addrs: Vec<SocketAddr>,
    /// Optional plaintext `HTTP` admin listener (`/metrics` and `/healthz`).
    #[serde(default)]
    pub admin_addr: Option<SocketAddr>,
    #[doc = "Tenant authorizing public DNS-01 issuance for the resolver."]
    #[serde(default)]
    pub tls_acme_tenant: Option<String>,
    #[doc = "Additional names for a dedicated encrypted DNS service identity."]
    #[serde(default)]
    pub tls_sans: Vec<String>,
    #[doc = "External PEM chain for DoT and DoH."]
    #[serde(default)]
    pub tls_cert_path: Option<PathBuf>,
    #[doc = "Private key for the external resolver chain."]
    #[serde(default)]
    pub tls_key_path: Option<PathBuf>,
    /// When `true`, restrict `DoT` and `DoH` `TLS 1.3` key exchange strictly to post-quantum `ML-KEM` groups.
    #[serde(default)]
    pub pqc_strict: bool,
    /// Optional path to a `MaxMind` `.mmdb` v2 database file.
    #[serde(default)]
    pub mmdb_path: Option<PathBuf>,
    /// `UDP` Response Rate Limiting (`RRL`) settings.
    #[serde(default)]
    pub rrl: EmbeddedDnsRrlConfig,
    /// Graceful drain timeout in seconds on shutdown (defaults to `5`).
    #[serde(default = "default_dns_drain_timeout_secs")]
    pub drain_timeout_secs: u64,
}

impl EmbeddedDnsConfig {
    /// Validates embedded `DNS` listener, `TLS`, and feature availability.
    ///
    /// # Errors
    ///
    /// Returns [`CtrlError::Config`] if `enabled` is `true` without the `embedded-dns` feature or
    /// if `TLS` / `UDP` worker settings are invalid.
    pub fn validate(&self) -> Result<(), CtrlError> {
        if !self.enabled {
            return Ok(());
        }
        if self.tls_cert_path.is_some() != self.tls_key_path.is_some() {
            return Err(CtrlError::Config(
                "embedded_dns.tls_cert_path and embedded_dns.tls_key_path must both be set or both omitted"
                    .to_owned(),
            ));
        }
        if !self.tls_sans.is_empty()
            && (self.tls_cert_path.is_some()
                || (self.dot_addrs.is_empty() && self.doh_addrs.is_empty()))
        {
            return Err(CtrlError::Config(
                "embedded_dns.tls_sans requires a managed DoT or DoH listener".into(),
            ));
        }
        if !self.udp_addrs.is_empty() && self.udp_workers == 0 {
            return Err(CtrlError::Config(
                "embedded_dns.udp_workers must be >= 1 when udp_addrs is non-empty".to_owned(),
            ));
        }
        #[cfg(not(feature = "embedded-dns"))]
        return Err(CtrlError::Config(
            "embedded DNS requires compiling nozdormu-ctrl with `--features embedded-dns`"
                .to_owned(),
        ));
        #[cfg(feature = "embedded-dns")]
        Ok(())
    }
}

impl Default for EmbeddedDnsConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            udp_addrs: Vec::new(),
            udp_workers: default_dns_udp_workers(),
            tcp_addrs: Vec::new(),
            dot_addrs: Vec::new(),
            doh_addrs: Vec::new(),
            admin_addr: None,
            tls_acme_tenant: None,
            tls_sans: Vec::new(),
            tls_cert_path: None,
            tls_key_path: None,
            pqc_strict: false,
            mmdb_path: None,
            rrl: EmbeddedDnsRrlConfig::default(),
            drain_timeout_secs: default_dns_drain_timeout_secs(),
        }
    }
}

/// Persistence backend configuration.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum StoreConfig {
    /// Pure-Rust embedded `redb` database.
    Redb {
        /// Optional path to the `.redb` file (defaults to `<data_dir>/ctrl.redb`).
        #[serde(default)]
        path: Option<PathBuf>,
    },
    /// Pure-Rust `tokio-postgres` + `tokio-postgres-rustls` backend (requires `postgres` feature).
    Postgres {
        /// PostgreSQL connection URL / DSN.
        url: String,
        /// Optional PEM root CA certificate path for verifying PostgreSQL server TLS.
        #[serde(default)]
        tls_ca_cert_path: Option<PathBuf>,
        /// Maximum connection pool size (defaults to `8`).
        #[serde(default = "default_pg_max_connections")]
        max_connections: usize,
        /// Whether to spawn the `LISTEN nozdormu_ctrl_events` task (defaults to `true`).
        #[serde(default = "default_true")]
        enable_listen_notify: bool,
        /// When `true`, restrict PostgreSQL TLS key exchange strictly to post-quantum `ML-KEM` groups.
        #[serde(default)]
        pqc_strict: bool,
    },
}

/// `WatchHub` listener and TLS configuration.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HubConfig {
    /// Server-TLS listener address for `POST /hub/v1/enroll` and `GET /.well-known/acme-challenge/*`.
    pub enroll_addr: SocketAddr,
    /// Strict mTLS HTTP/2 listener address for `POST /hub/v1/stream`.
    pub mtls_addr: SocketAddr,
    /// Optional plaintext HTTP-01 fallback listener address.
    #[serde(default)]
    pub http01_addr: Option<SocketAddr>,
    /// Optional server TLS certificate chain PEM path (auto-signed by `ClusterCa` when omitted).
    #[serde(default)]
    pub tls_cert_path: Option<PathBuf>,
    /// Optional server TLS private key PEM path (auto-signed by `ClusterCa` when omitted).
    #[serde(default)]
    pub tls_key_path: Option<PathBuf>,
    #[doc = "Optional external certificate chain for the authenticated stream listener."]
    #[serde(default)]
    pub mtls_cert_path: Option<PathBuf>,
    #[doc = "Private key matching the authenticated stream listener certificate."]
    #[serde(default)]
    pub mtls_key_path: Option<PathBuf>,
    /// Additional SAN DNS names or IPs placed on auto-generated `ClusterCa`-signed hub certs.
    #[serde(default)]
    pub tls_sans: Vec<String>,
    /// Timeout waiting for edge ACME challenge ACKs in seconds (defaults to `10`).
    #[serde(default = "default_challenge_ack_timeout_secs")]
    pub challenge_ack_timeout_secs: u64,
    /// Fallback revision poll interval in milliseconds (defaults to `2000`).
    #[serde(default = "default_revision_poll_interval_ms")]
    pub revision_poll_interval_ms: u64,
    /// Signature algorithm used when generating a new Cluster Root CA (defaults to `ml-dsa-87`).
    #[serde(default = "default_ca_algorithm")]
    pub ca_algorithm: ClusterCertAlgorithm,
    /// Signature algorithm used for auto-generated Hub server certificates (defaults to `ml-dsa-65`).
    #[serde(default = "default_leaf_cert_algorithm")]
    pub hub_cert_algorithm: ClusterCertAlgorithm,
    /// Signature algorithm used for Edge node mTLS leaf certificates (defaults to `ml-dsa-65`).
    #[serde(default = "default_leaf_cert_algorithm")]
    pub node_cert_algorithm: ClusterCertAlgorithm,
}

/// Control-plane REST API listener configuration.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ApiConfig {
    /// TCP socket address for the REST API (`127.0.0.1:8080`, `0.0.0.0:8443`, etc.).
    pub listen_addr: SocketAddr,
    #[doc = "Managed API names. An empty list uses the loopback and specific bind addresses."]
    #[serde(default)]
    pub tls_sans: Option<Vec<String>>,
    #[doc = "External API certificate chain."]
    #[serde(default)]
    pub tls_cert_path: Option<PathBuf>,
    #[doc = "External API private key."]
    #[serde(default)]
    pub tls_key_path: Option<PathBuf>,
    /// Maximum HTTP request body size in bytes (defaults to `4 MiB`).
    #[serde(default = "default_max_body_bytes")]
    pub max_body_bytes: usize,
    /// When `true` and TLS is enabled, restrict REST API TLS key exchange strictly to post-quantum `ML-KEM` groups.
    #[serde(default)]
    pub pqc_strict: bool,
}

/// ACME manager configuration.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AcmeConfig {
    #[doc = "PEM trust anchors for issued leaves."]
    #[serde(default)]
    pub leaf_ca_cert_path: Option<PathBuf>,
    /// Optional default ACME directory URL used when `/api/v1/certs/issue` omits it.
    #[serde(default)]
    pub default_directory_url: Option<String>,
    /// Background ARI / expiry renewal check interval in seconds (defaults to `300`).
    #[serde(default = "default_renewal_interval_secs")]
    pub renewal_interval_secs: u64,
    /// Optional ACME contact URLs (e.g. `mailto:ops@example.com`).
    #[serde(default)]
    pub contact_urls: Vec<String>,
    /// Optional PEM root CA certificate path for verifying a private or local ACME CA.
    #[serde(default)]
    pub ca_cert_path: Option<PathBuf>,
    /// When `true`, restrict outbound ACME HTTPS transport strictly to post-quantum `ML-KEM` groups.
    #[serde(default)]
    pub pqc_strict: bool,
    /// Optional default ACME account key algorithm (e.g. `"ec-p256"`, `"ml-dsa-65"`).
    #[serde(default)]
    pub default_account_key_algorithm: Option<String>,
    /// Optional default ACME certificate key algorithm (e.g. `"ec-p256"`, `"ml-dsa-65"`).
    #[serde(default)]
    pub default_cert_key_algorithm: Option<String>,
}

impl Default for AcmeConfig {
    fn default() -> Self {
        Self {
            default_directory_url: None,
            renewal_interval_secs: default_renewal_interval_secs(),
            contact_urls: Vec::new(),
            ca_cert_path: None,
            leaf_ca_cert_path: None,
            pqc_strict: false,
            default_account_key_algorithm: None,
            default_cert_key_algorithm: None,
        }
    }
}

impl CtrlConfig {
    pub(crate) fn acme_policy(&self) -> Result<(AcmeManagerConfig, Option<Url>), CtrlError> {
        let acme = &self.acme;
        let directory = acme
            .default_directory_url
            .as_deref()
            .map(Url::parse)
            .transpose()
            .map_err(|e| CtrlError::Config(format!("invalid acme.default_directory_url: {e}")))?;
        let contact_urls = acme
            .contact_urls
            .iter()
            .map(|s| {
                Url::parse(s)
                    .map_err(|e| CtrlError::Config(format!("invalid acme contact URL: {e}")))
            })
            .collect::<Result<Vec<_>, _>>()?;
        let mut options = AcmeManagerConfig {
            contact_urls,
            pqc_strict: acme.pqc_strict,
            renewal_check_interval: std::time::Duration::from_secs(
                acme.renewal_interval_secs.max(1),
            ),
            default_cert_key_algorithm: acme
                .default_cert_key_algorithm
                .as_deref()
                .map(parse_key_algorithm)
                .transpose()?,
            ..AcmeManagerConfig::default()
        };
        if let Some(alg) = &acme.default_account_key_algorithm {
            options.default_account_key_algorithm = parse_key_algorithm(alg)?;
        }
        if let Some(dns) = self.embedded_dns.as_ref().filter(|dns| dns.enabled)
            && let Some(tenant) = &dns.tls_acme_tenant
        {
            options.set_resolver(tenant, &dns.tls_sans, directory.as_ref())?;
        }
        Ok((options, directory))
    }

    #[doc = "Resolve infrastructure signing policy for daemon and offline operations."]
    #[must_use]
    pub fn cluster_policy(&self) -> nozdormu_ctrl_pki::ClusterCaConfig {
        nozdormu_ctrl_pki::ClusterCaConfig {
            ca_algorithm: self.hub.ca_algorithm,
            hub_cert_algorithm: self.hub.hub_cert_algorithm,
            node_cert_algorithm: self.hub.node_cert_algorithm,
            ..nozdormu_ctrl_pki::ClusterCaConfig::default()
        }
    }

    /// Loads and validates a [`CtrlConfig`] from a TOML file at `path`.
    ///
    /// # Errors
    ///
    /// Returns [`CtrlError::Io`] or [`CtrlError::Config`] if reading, parsing, or validating fails.
    pub fn from_file(path: &Path) -> Result<Self, CtrlError> {
        let raw = fs::read_to_string(path)?;
        let cfg: Self = toml::from_str(&raw)
            .map_err(|e| CtrlError::Config(format!("failed to parse `{}`: {e}", path.display())))?;
        cfg.validate()?;
        Ok(cfg)
    }

    /// Validates all fields of this [`CtrlConfig`].
    ///
    /// # Errors
    ///
    /// Returns [`CtrlError::Config`] on invalid paths, mismatched TLS pairs, invalid URLs,
    /// malformed bootstrap hashes, or unavailable backend features.
    pub fn validate(&self) -> Result<(), CtrlError> {
        if self.data_dir.as_os_str().is_empty() {
            return Err(CtrlError::Config("data_dir must not be empty".to_owned()));
        }
        if self.kek_path.as_os_str().is_empty() {
            return Err(CtrlError::Config("kek_path must not be empty".to_owned()));
        }
        if let Some(ref kem_path) = self.kek_kem_path
            && kem_path.as_os_str().is_empty()
        {
            return Err(CtrlError::Config(
                "kek_kem_path must not be empty".to_owned(),
            ));
        }
        if self.kek_key_id == 0 {
            return Err(CtrlError::Config("kek_key_id must be >= 1".to_owned()));
        }
        if self.bootstrap_admin_token_hash.is_some() && self.bootstrap_admin_token_file.is_some() {
            return Err(CtrlError::Config(
                "specify either bootstrap_admin_token_hash or bootstrap_admin_token_file, not both"
                    .to_owned(),
            ));
        }
        if let Some(ref hex) = self.bootstrap_admin_token_hash {
            let _ = decode_sha256_hex(hex)?;
        }
        crate::services::Sources::compile(self)?;
        if self.api.max_body_bytes == 0 {
            return Err(CtrlError::Config(
                "api.max_body_bytes must be greater than zero".to_owned(),
            ));
        }
        self.acme_policy()?;
        match &self.store {
            StoreConfig::Redb { path } => {
                if let Some(p) = path
                    && p.as_os_str().is_empty()
                {
                    return Err(CtrlError::Config("store.path must not be empty".to_owned()));
                }
            }
            StoreConfig::Postgres {
                url,
                max_connections,
                ..
            } => {
                if url.trim().is_empty() {
                    return Err(CtrlError::Config(
                        "store.url must not be empty for postgres backend".to_owned(),
                    ));
                }
                if *max_connections == 0 {
                    return Err(CtrlError::Config(
                        "store.max_connections must be >= 1".to_owned(),
                    ));
                }
                #[cfg(not(feature = "postgres"))]
                return Err(CtrlError::Config(
                    "postgres store backend requires compiling nozdormu-ctrl with `--features postgres`"
                        .to_owned(),
                ));
            }
        }
        if let Some(ref dns_cfg) = self.embedded_dns {
            dns_cfg.validate()?;
        }
        Ok(())
    }

    /// Resolves the effective `redb` path when `store` is [`StoreConfig::Redb`].
    #[must_use]
    pub fn redb_path(&self) -> Option<PathBuf> {
        match &self.store {
            StoreConfig::Redb { path } => Some(
                path.clone()
                    .unwrap_or_else(|| self.data_dir.join("ctrl.redb")),
            ),
            StoreConfig::Postgres { .. } => None,
        }
    }

    /// Resolves the effective `NOZKEMK1` `ML-KEM-1024` master KEK file path
    /// (defaults to `<data_dir>/ctrl.kem.key`).
    #[must_use]
    pub fn resolved_kek_kem_path(&self) -> PathBuf {
        self.kek_kem_path
            .clone()
            .unwrap_or_else(|| self.data_dir.join("ctrl.kem.key"))
    }
}

/// Decodes a 64-character hexadecimal SHA-256 digest into 32 raw bytes.
///
/// # Errors
///
/// Returns [`CtrlError::Config`] if the string is not 64 valid hex characters.
pub fn decode_sha256_hex(hex: &str) -> Result<[u8; 32], CtrlError> {
    let trimmed = hex.trim();
    if trimmed.len() != 64 {
        return Err(CtrlError::Config(format!(
            "expected 64-character SHA-256 hex digest, got {} chars",
            trimmed.len()
        )));
    }
    decode_hex_32(trimmed)
}

pub(crate) fn decode_hex_32(trimmed: &str) -> Result<[u8; 32], CtrlError> {
    if trimmed.len() != 64 {
        return Err(CtrlError::Config(format!(
            "expected 64-character hex string, got {} chars",
            trimmed.len()
        )));
    }
    let bytes = trimmed.as_bytes();
    let mut out = [0u8; 32];
    for i in 0..32 {
        let hi = hex_nibble(bytes[i * 2])?;
        let lo = hex_nibble(bytes[i * 2 + 1])?;
        out[i] = (hi << 4) | lo;
    }
    Ok(out)
}

fn hex_nibble(b: u8) -> Result<u8, CtrlError> {
    match b {
        b'0'..=b'9' => Ok(b - b'0'),
        b'a'..=b'f' => Ok(b - b'a' + 10),
        b'A'..=b'F' => Ok(b - b'A' + 10),
        _ => Err(CtrlError::Config(format!(
            "invalid hexadecimal character `{}`",
            char::from(b)
        ))),
    }
}
