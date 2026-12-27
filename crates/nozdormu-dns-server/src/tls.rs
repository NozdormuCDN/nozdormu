//! Post-quantum `TLS` certificate management and `ArcSwap`-backed live hot-reloadable resolver.

use std::collections::HashMap;
use std::fs;
use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::Ordering;

use arc_swap::ArcSwap;
use nozdormu_proto::SecretText;
use nozdormu_proto::tls::provider_for_pqc_strict;
use rustls::crypto::CryptoProvider;
use rustls::pki_types::pem::PemObject as _;
use rustls::pki_types::{CertificateDer, PrivateKeyDer};
use rustls::server::{ClientHello, ResolvesServerCert};
use rustls::sign::CertifiedKey;
use rustls::{ServerConfig, SignatureScheme};

use crate::error::ServerError;
use crate::metrics::ServerMetrics;

/// Source of a `TLS` certificate chain and private key for `DoT` and `DoH` listeners.
#[derive(Clone)]
pub enum TlsKeySource {
    /// Inline `PEM` strings in memory.
    Pem {
        /// Certificate chain in `PEM` format (leaf certificate first).
        cert_chain_pem: String,
        /// Private key in `PEM` format (`PKCS#8`, `EC`, or `RSA`).
        key_pem: SecretText,
    },
    /// Filesystem paths to `PEM` files read on startup and on live reload.
    Files {
        /// Path to the `PEM` certificate chain file.
        cert_path: PathBuf,
        /// Path to the `PEM` private key file.
        key_path: PathBuf,
    },
}

impl std::fmt::Debug for TlsKeySource {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Pem { cert_chain_pem, .. } => f
                .debug_struct("Pem")
                .field("cert_chain_pem_len", &cert_chain_pem.len())
                .field("key_pem", &"[REDACTED]")
                .finish(),
            Self::Files {
                cert_path,
                key_path,
            } => f
                .debug_struct("Files")
                .field("cert_path", cert_path)
                .field("key_path", key_path)
                .finish(),
        }
    }
}

/// Configuration for a single `TLS` server identity (certificate chain + private key + optional `SNI`).
#[derive(Debug, Clone)]
pub struct TlsIdentityConfig {
    /// Certificate and private key source (`PEM` memory or file paths).
    pub source: TlsKeySource,
    /// Optional `SNI` hostnames, single-label wildcards (`*.example.com`), or `IP` literals.
    /// When empty, the identity is registered in the default fallback slot.
    pub subjects: Vec<String>,
    /// Whether this identity should also serve as a fallback when `SNI` does not match explicitly.
    pub is_fallback: bool,
}

impl TlsIdentityConfig {
    /// Creates a fallback [`TlsIdentityConfig`] from in-memory `PEM` strings.
    #[must_use]
    pub fn from_pem(cert_chain_pem: impl Into<String>, key_pem: impl Into<String>) -> Self {
        Self {
            source: TlsKeySource::Pem {
                cert_chain_pem: cert_chain_pem.into(),
                key_pem: SecretText::new(key_pem),
            },
            subjects: Vec::new(),
            is_fallback: true,
        }
    }

    /// Creates a fallback [`TlsIdentityConfig`] from in-memory `PEM` chain and [`SecretText`] key.
    #[must_use]
    pub fn from_secret_pem(cert_chain_pem: impl Into<String>, key_pem: SecretText) -> Self {
        Self {
            source: TlsKeySource::Pem {
                cert_chain_pem: cert_chain_pem.into(),
                key_pem,
            },
            subjects: Vec::new(),
            is_fallback: true,
        }
    }

    /// Creates a fallback [`TlsIdentityConfig`] backed by `PEM` files on disk.
    #[must_use]
    pub fn from_files(cert_path: impl AsRef<Path>, key_path: impl AsRef<Path>) -> Self {
        Self {
            source: TlsKeySource::Files {
                cert_path: cert_path.as_ref().to_path_buf(),
                key_path: key_path.as_ref().to_path_buf(),
            },
            subjects: Vec::new(),
            is_fallback: true,
        }
    }

    /// Associates explicit `SNI` subjects (`example.com`, `*.example.com`, or `IP`) with this identity.
    #[must_use]
    pub fn with_subjects(mut self, subjects: Vec<String>) -> Self {
        self.subjects = subjects;
        self
    }

    /// Sets whether this identity also populates the fallback slot.
    #[must_use]
    pub const fn with_fallback(mut self, is_fallback: bool) -> Self {
        self.is_fallback = is_fallback;
        self
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum SigFamily {
    MlDsa87,
    MlDsa65,
    MlDsa44,
    Classical,
}

impl SigFamily {
    fn classify(cert: &CertifiedKey) -> Self {
        if cert
            .key
            .choose_scheme(&[SignatureScheme::ML_DSA_87])
            .is_some()
        {
            Self::MlDsa87
        } else if cert
            .key
            .choose_scheme(&[SignatureScheme::ML_DSA_65])
            .is_some()
        {
            Self::MlDsa65
        } else if cert
            .key
            .choose_scheme(&[SignatureScheme::ML_DSA_44])
            .is_some()
        {
            Self::MlDsa44
        } else {
            Self::Classical
        }
    }
}

#[derive(Debug, Default, Clone)]
struct CertSlot {
    ml_dsa_87: Option<Arc<CertifiedKey>>,
    ml_dsa_65: Option<Arc<CertifiedKey>>,
    ml_dsa_44: Option<Arc<CertifiedKey>>,
    classical: Option<Arc<CertifiedKey>>,
}

impl CertSlot {
    fn is_empty(&self) -> bool {
        self.ml_dsa_87.is_none()
            && self.ml_dsa_65.is_none()
            && self.ml_dsa_44.is_none()
            && self.classical.is_none()
    }

    fn insert(&mut self, cert: Arc<CertifiedKey>) {
        match SigFamily::classify(&cert) {
            SigFamily::MlDsa87 => self.ml_dsa_87 = Some(cert),
            SigFamily::MlDsa65 => self.ml_dsa_65 = Some(cert),
            SigFamily::MlDsa44 => self.ml_dsa_44 = Some(cert),
            SigFamily::Classical => self.classical = Some(cert),
        }
    }

    fn select(&self, offered: &[SignatureScheme]) -> Option<Arc<CertifiedKey>> {
        if offered.is_empty() {
            return self
                .classical
                .as_ref()
                .or(self.ml_dsa_87.as_ref())
                .or(self.ml_dsa_65.as_ref())
                .or(self.ml_dsa_44.as_ref())
                .map(Arc::clone);
        }

        for candidate in [
            self.ml_dsa_87.as_ref(),
            self.ml_dsa_65.as_ref(),
            self.ml_dsa_44.as_ref(),
            self.classical.as_ref(),
        ]
        .into_iter()
        .flatten()
        {
            if candidate.key.choose_scheme(offered).is_some() {
                return Some(Arc::clone(candidate));
            }
        }
        None
    }
}

#[derive(Debug, Default, Clone)]
struct CertRoutingTable {
    exact: HashMap<String, CertSlot>,
    wildcard: HashMap<String, CertSlot>,
    ip_certs: HashMap<IpAddr, CertSlot>,
    fallback: CertSlot,
}

impl CertRoutingTable {
    fn from_identities(
        identities: &[TlsIdentityConfig],
        provider: &CryptoProvider,
    ) -> Result<Self, ServerError> {
        if identities.is_empty() {
            return Err(ServerError::Tls(
                "at least one TLS identity is required for DoT/DoH".to_owned(),
            ));
        }

        let mut table = Self::default();
        for identity in identities {
            let cert = load_certified_key(&identity.source, provider)?;
            if identity.subjects.is_empty() {
                table.fallback.insert(cert);
                continue;
            }
            for subject in &identity.subjects {
                table.insert_subject(subject, Arc::clone(&cert));
            }
            if identity.is_fallback {
                table.fallback.insert(cert);
            }
        }

        // Ensure fallback is populated if all identities specified explicit subjects without
        // setting `is_fallback`.
        if table.fallback.is_empty()
            && let Some(first) = identities.first()
        {
            let cert = load_certified_key(&first.source, provider)?;
            table.fallback.insert(cert);
        }
        Ok(table)
    }

    fn insert_subject(&mut self, subject: &str, cert: Arc<CertifiedKey>) {
        let trimmed = subject.trim();
        if trimmed.is_empty() {
            return;
        }
        if let Ok(ip) = trimmed.parse::<IpAddr>() {
            self.ip_certs.entry(ip).or_default().insert(cert);
            return;
        }
        let normalized = normalize_host(trimmed);
        if let Some(base) = normalized.strip_prefix("*.") {
            if !base.is_empty() && !base.contains('*') {
                self.wildcard
                    .entry(base.to_owned())
                    .or_default()
                    .insert(cert);
            }
        } else if !normalized.is_empty() {
            self.exact.entry(normalized).or_default().insert(cert);
        }
    }

    fn resolve(
        &self,
        server_name: Option<&str>,
        offered: &[SignatureScheme],
    ) -> Option<Arc<CertifiedKey>> {
        if let Some(host) = server_name {
            let normalized = normalize_host(host);
            if let Some(slot) = self.exact.get(&normalized)
                && let Some(cert) = slot.select(offered)
            {
                return Some(cert);
            }
            if let Some((label, parent)) = normalized.split_once('.')
                && !label.is_empty()
                && let Some(slot) = self.wildcard.get(parent)
                && let Some(cert) = slot.select(offered)
            {
                return Some(cert);
            }
            if let Ok(ip) = normalized.parse::<IpAddr>()
                && let Some(slot) = self.ip_certs.get(&ip)
                && let Some(cert) = slot.select(offered)
            {
                return Some(cert);
            }
        }
        self.fallback.select(offered)
    }
}

/// Lock-free `ArcSwap`-backed `rustls` certificate resolver supporting single/dual certificates,
/// `SNI` routing, and atomic zero-downtime reloads.
#[derive(Debug)]
pub struct HotReloadableCertResolver {
    table: ArcSwap<CertRoutingTable>,
    provider: Arc<CryptoProvider>,
    metrics: Option<Arc<ServerMetrics>>,
}

impl HotReloadableCertResolver {
    /// Constructs a [`HotReloadableCertResolver`] from initial [`TlsIdentityConfig`] entries.
    ///
    /// # Errors
    ///
    /// Returns [`ServerError::Tls`] if `identities` is empty or any `PEM` chain/key fails parsing.
    pub fn new(identities: &[TlsIdentityConfig], pqc_strict: bool) -> Result<Self, ServerError> {
        let provider = provider_for_pqc_strict(pqc_strict);
        let table = CertRoutingTable::from_identities(identities, &provider)?;
        Ok(Self {
            table: ArcSwap::from_pointee(table),
            provider,
            metrics: None,
        })
    }

    pub(crate) fn with_metrics(mut self, metrics: Arc<ServerMetrics>) -> Self {
        self.metrics = Some(metrics);
        self
    }

    /// Atomically replaces all active certificates with `identities`.
    ///
    /// # Errors
    ///
    /// Returns [`ServerError::Tls`] without altering the currently active certificates if any
    /// new certificate or key is invalid.
    pub fn reload_identities(&self, identities: &[TlsIdentityConfig]) -> Result<(), ServerError> {
        let next = CertRoutingTable::from_identities(identities, &self.provider)?;
        self.table.store(Arc::new(next));
        if let Some(metrics) = &self.metrics {
            metrics
                .tls_cert_reloads_total
                .fetch_add(1, Ordering::Relaxed);
        }
        Ok(())
    }

    /// Convenience helper to atomically replace the active fallback certificate from `PEM` strings.
    ///
    /// # Errors
    ///
    /// Returns [`ServerError::Tls`] if `cert_chain_pem` or `key_pem` fails validation.
    pub fn reload_pem(&self, cert_chain_pem: &str, key_pem: &str) -> Result<(), ServerError> {
        self.reload_identities(&[TlsIdentityConfig::from_pem(cert_chain_pem, key_pem)])
    }
}

impl ResolvesServerCert for HotReloadableCertResolver {
    fn resolve(&self, client_hello: ClientHello<'_>) -> Option<Arc<CertifiedKey>> {
        let table = self.table.load();
        table.resolve(client_hello.server_name(), client_hello.signature_schemes())
    }
}

/// Builds a `rustls::ServerConfig` using `nozdormu_proto::tls::provider_for_pqc_strict(pqc_strict)`,
/// the given [`HotReloadableCertResolver`], and explicit `ALPN` protocol list.
///
/// # Errors
///
/// Returns [`ServerError::Tls`] if configuring protocol versions fails.
pub fn build_server_tls_config(
    pqc_strict: bool,
    resolver: Arc<HotReloadableCertResolver>,
    alpn_protocols: Vec<Vec<u8>>,
) -> Result<Arc<ServerConfig>, ServerError> {
    let provider = provider_for_pqc_strict(pqc_strict);
    let builder = if pqc_strict {
        ServerConfig::builder_with_provider(provider)
            .with_protocol_versions(&[&rustls::version::TLS13])
            .map_err(|e| ServerError::Tls(format!("failed to set TLS 1.3 version: {e}")))?
    } else {
        ServerConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .map_err(|e| ServerError::Tls(format!("failed to set safe TLS versions: {e}")))?
    };

    let mut cfg = builder.with_no_client_auth().with_cert_resolver(resolver);
    cfg.alpn_protocols = alpn_protocols;
    Ok(Arc::new(cfg))
}

fn load_certified_key(
    source: &TlsKeySource,
    provider: &CryptoProvider,
) -> Result<Arc<CertifiedKey>, ServerError> {
    let (cert_bytes, key_bytes): (Vec<u8>, SecretText) = match source {
        TlsKeySource::Pem {
            cert_chain_pem,
            key_pem,
        } => (cert_chain_pem.as_bytes().to_vec(), key_pem.clone()),
        TlsKeySource::Files {
            cert_path,
            key_path,
        } => {
            let cert_raw = fs::read(cert_path).map_err(|source| ServerError::Io {
                context: "read TLS certificate file",
                source,
            })?;
            let key_raw = fs::read_to_string(key_path).map_err(|source| ServerError::Io {
                context: "read TLS private key file",
                source,
            })?;
            (cert_raw, SecretText::new(key_raw))
        }
    };

    let certs = CertificateDer::pem_slice_iter(&cert_bytes)
        .collect::<Result<Vec<CertificateDer<'static>>, _>>()
        .map_err(|e| ServerError::Tls(format!("invalid PEM certificate chain: {e}")))?;
    if certs.is_empty() {
        return Err(ServerError::Tls(
            "PEM certificate chain contains zero certificates".to_owned(),
        ));
    }

    let key_der = PrivateKeyDer::from_pem_slice(key_bytes.as_bytes())
        .map_err(|e| ServerError::Tls(format!("invalid PEM private key: {e}")))?;
    let signing_key = provider
        .key_provider
        .load_private_key(key_der)
        .map_err(|e| ServerError::Tls(format!("failed to load private key via aws-lc-rs: {e}")))?;
    let certified = CertifiedKey::new(certs, signing_key);
    certified.keys_match().map_err(|e| {
        ServerError::Tls(format!(
            "TLS certificate public key does not match private key: {e}"
        ))
    })?;
    Ok(Arc::new(certified))
}

fn normalize_host(host: &str) -> String {
    host.trim().trim_end_matches('.').to_ascii_lowercase()
}
