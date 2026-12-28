//! Post-quantum `TLS` certificate management and `ArcSwap`-backed live hot-reloadable resolver.

use std::collections::HashMap;
use std::fs;
use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::Ordering;

use arc_swap::ArcSwap;
use nozdormu_proto::SecretText;
use nozdormu_proto::tls::{CertSlot, provider_for_pqc_strict};
use rustls::crypto::CryptoProvider;
use rustls::server::{ClientHello, ResolvesServerCert};
use rustls::sign::CertifiedKey;
use rustls::{ServerConfig, SignatureScheme};
use time::OffsetDateTime;
use zilliax::{
    CertificateInfo, Chain, normalize_name,
    probe::{ServingListeners, ServingProbe, VerifiedEndpoint},
};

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

#[derive(Debug, Default, Clone)]
struct CertRoutingTable {
    managed: Option<Arc<dyn ResolvesServerCert>>,
    files: Vec<(PathBuf, String)>,
    sources: Vec<TlsIdentityConfig>,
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
        let mut first = None;
        for identity in identities {
            let (chain, key) = identity.source.load()?;
            if let TlsKeySource::Files { cert_path, .. } = &identity.source {
                table.files.push((
                    cert_path.clone(),
                    zilliax::fingerprint(chain.pem().as_bytes()),
                ));
            }
            let names = chain.server_names(OffsetDateTime::now_utc())?;
            let cert = Arc::new(chain.certified_key(key.expose_secret(), provider)?);
            first.get_or_insert_with(|| cert.clone());
            for subject in &identity.subjects {
                let name = normalize_name(subject)?;
                if !names.contains(&name)
                    && !name
                        .split_once('.')
                        .is_some_and(|(_, suffix)| names.contains(&format!("*.{suffix}")))
                {
                    return Err(ServerError::Tls(format!(
                        "certificate does not cover {name}"
                    )));
                }
                let slot = if let Ok(ip) = name.parse::<IpAddr>() {
                    table.ip_certs.entry(ip).or_default()
                } else if let Some(suffix) = name.strip_prefix("*.") {
                    table.wildcard.entry(suffix.to_owned()).or_default()
                } else {
                    table.exact.entry(name).or_default()
                };
                if slot.insert(cert.clone()).is_some() {
                    return Err(ServerError::Tls(format!(
                        "ambiguous certificate for {subject}"
                    )));
                }
            }
            if (identity.is_fallback || identity.subjects.is_empty())
                && table.fallback.insert(cert).is_some()
            {
                return Err(ServerError::Tls("ambiguous fallback certificate".into()));
            }
        }
        if table.fallback.is_empty()
            && let Some(first) = first
        {
            table.fallback.insert(first);
        }
        if !table.files.is_empty() {
            table.sources = identities.to_vec();
        }
        Ok(table)
    }

    fn resolve(
        &self,
        server_name: Option<&str>,
        offered: &[SignatureScheme],
    ) -> Option<Arc<CertifiedKey>> {
        if let Some(host) = server_name {
            let normalized = normalize_host(host);
            if let Some(slot) = self.exact.get(&normalized) {
                return slot.select(offered);
            }
            if let Some((label, parent)) = normalized.split_once('.')
                && !label.is_empty()
                && let Some(slot) = self.wildcard.get(parent)
            {
                return slot.select(offered);
            }
            if let Ok(ip) = normalized.parse::<IpAddr>()
                && let Some(slot) = self.ip_certs.get(&ip)
            {
                return slot.select(offered);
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
    #[doc = "Reserve a listener for the first authorized publication."]
    #[must_use]
    pub fn pending(pqc_strict: bool) -> Self {
        Self {
            table: ArcSwap::from_pointee(CertRoutingTable::default()),
            provider: provider_for_pqc_strict(pqc_strict),
            metrics: None,
        }
    }

    #[doc = "Publish a resolver leaf and confirm the same fingerprint on every encrypted listener."]
    #[doc = "# Errors"]
    #[doc = "On handshake failure, restore the last table if the candidate still owns the slot."]
    pub async fn deploy(
        &self,
        chain: &Chain,
        key: &str,
        expected: CertificateInfo,
        listeners: &ServingListeners,
    ) -> Result<VerifiedEndpoint, ServerError> {
        let names = chain
            .server_names(OffsetDateTime::now_utc())?
            .into_iter()
            .collect::<Vec<_>>();
        let certified = Arc::new(chain.certified_key(key, &self.provider)?);
        let probe = ServingProbe::new(self.provider.clone(), &certified, expected)?;
        let mut table = CertRoutingTable::default();
        table.fallback.insert(certified);
        let candidate = Arc::new(table);
        let prior = self.table.swap(candidate.clone());
        match probe.verify(listeners, &names).await {
            Ok(endpoint) if Arc::ptr_eq(&candidate, &self.table.load()) => {
                self.record_reload();
                Ok(endpoint)
            }
            Ok(_) => Err(ServerError::Tls("superseded DNS deployment".into())),
            Err(err) => {
                self.table.compare_and_swap(&candidate, prior);
                Err(err.into())
            }
        }
    }

    #[doc = "Withdraw a managed identity from both encrypted transports."]
    pub fn clear(&self) {
        self.table.store(Arc::new(CertRoutingTable::default()));
        self.record_reload();
    }

    #[doc = "Delegate both encrypted transports to a shared lifecycle owner."]
    pub fn install(&self, resolver: Arc<dyn ResolvesServerCert>) {
        self.table.store(Arc::new(CertRoutingTable {
            managed: Some(resolver),
            ..CertRoutingTable::default()
        }));
    }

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

    pub(crate) fn watch_files(
        self: &Arc<Self>,
        mut shutdown: tokio::sync::watch::Receiver<bool>,
    ) -> Option<tokio::task::JoinHandle<()>> {
        if self.table.load().files.is_empty() {
            return None;
        }
        let resolver = self.clone();
        Some(tokio::spawn(async move {
            loop {
                tokio::select! {
                    _ = shutdown.changed() => break,
                    () = tokio::time::sleep(std::time::Duration::from_secs(2)) => {}
                }
                let current = resolver.table.load_full();
                if current.files.is_empty() {
                    break;
                }
                let resolver = resolver.clone();
                let result = tokio::task::spawn_blocking(move || {
                    for (path, last) in &current.files {
                        let bytes = fs::read(path).map_err(|source| ServerError::Io {
                            context: "watch TLS certificate",
                            source,
                        })?;
                        if zilliax::fingerprint(&bytes) != *last {
                            let next = CertRoutingTable::from_identities(
                                &current.sources,
                                &resolver.provider,
                            )?;
                            let prior = resolver.table.compare_and_swap(&current, Arc::new(next));
                            if Arc::ptr_eq(&prior, &current) {
                                resolver.record_reload();
                            }
                            break;
                        }
                    }
                    Ok::<(), ServerError>(())
                })
                .await;
                match result {
                    Ok(Ok(())) => {}
                    Ok(Err(err)) => tracing::warn!(error = %err,"DNS certificate update rejected"),
                    Err(err) => tracing::warn!(error = %err,"DNS certificate file worker failed"),
                }
            }
        }))
    }

    fn record_reload(&self) {
        if let Some(metrics) = &self.metrics {
            metrics
                .tls_cert_reloads_total
                .fetch_add(1, Ordering::Relaxed);
        }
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
        self.record_reload();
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
        if let Some(resolver) = &table.managed {
            return resolver.resolve(client_hello);
        }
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

impl TlsKeySource {
    fn load(&self) -> Result<(Chain, SecretText), ServerError> {
        match self {
            Self::Pem {
                cert_chain_pem,
                key_pem,
            } => Ok((Chain::from_pem(cert_chain_pem)?, key_pem.clone())),
            Self::Files {
                cert_path,
                key_path,
            } => {
                let cert = fs::read_to_string(cert_path).map_err(|source| ServerError::Io {
                    context: "read TLS certificate file",
                    source,
                })?;
                let key = fs::read_to_string(key_path).map_err(|source| ServerError::Io {
                    context: "read TLS private key file",
                    source,
                })?;
                Ok((Chain::from_pem(cert)?, SecretText::new(key)))
            }
        }
    }
}

fn normalize_host(host: &str) -> String {
    host.trim().trim_end_matches('.').to_ascii_lowercase()
}
