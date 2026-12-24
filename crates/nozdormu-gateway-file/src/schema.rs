//! Declarative TOML/YAML gateway file schema and atomic IR compilation/validation.

use std::collections::HashSet;
use std::fs;
use std::net::IpAddr;
use std::path::{Path, PathBuf};

use nozdormu_gateway_ir::{
    AutoTlsSpec, GatewaySnapshot, GlobalFeatureGates, L4RouteSpec, L7RouteSpec, ListenerSpec,
    ShieldRingSpec, UpstreamPoolSpec,
};
use nozdormu_proto::{
    CertId, CertSource, EdgeCertificateBundle, SecretText, TenantId, WafProfileConfig, WafProfileId,
};
use serde::{Deserialize, Serialize};

use crate::error::FileProviderError;

/// Top-level declarative TOML/YAML gateway configuration for `--mode file-watch`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GatewayFileConfig {
    /// Global 3-tier feature toggles (defaults to [`GlobalFeatureGates::on_demand`] for pure
    /// gateway zero-overhead startup).
    #[serde(default = "GlobalFeatureGates::on_demand")]
    pub features: GlobalFeatureGates,
    /// Active L4/L7 listeners.
    #[serde(default)]
    pub listeners: Vec<ListenerSpec>,
    /// Upstream backend pools.
    #[serde(default)]
    pub upstreams: Vec<UpstreamPoolSpec>,
    /// L7 HTTP/gRPC route definitions.
    #[serde(default)]
    pub http_routes: Vec<L7RouteSpec>,
    /// L4 TCP/TLS SNI passthrough/UDP route definitions.
    #[serde(default)]
    pub l4_routes: Vec<L4RouteSpec>,
    /// Static TLS certificates (inline PEM or file paths).
    #[serde(default)]
    pub certificates: Vec<FileCertEntry>,
    /// Shared WAF profile bundles (inline text or file paths).
    #[serde(default)]
    pub waf_profiles: Vec<FileWafProfileEntry>,
    /// Optional Origin Shield ring configuration.
    #[serde(default)]
    pub shield_ring: Option<ShieldRingSpec>,
    /// Optional embedded `lers-core` Auto-TLS configuration.
    #[serde(default)]
    pub auto_tls: Option<AutoTlsSpec>,
}

impl Default for GatewayFileConfig {
    fn default() -> Self {
        Self {
            features: GlobalFeatureGates::on_demand(),
            listeners: Vec::new(),
            upstreams: Vec::new(),
            http_routes: Vec::new(),
            l4_routes: Vec::new(),
            certificates: Vec::new(),
            waf_profiles: Vec::new(),
            shield_ring: None,
            auto_tls: None,
        }
    }
}

/// Static certificate entry supporting inline PEM or filesystem paths.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FileCertEntry {
    /// Logical certificate ID.
    pub id: String,
    /// Optional tenant/namespace owner.
    #[serde(default)]
    pub tenant_id: Option<String>,
    /// Subject hostnames, wildcards, or IP addresses.
    pub subjects: Vec<String>,
    /// Inline certificate chain PEM.
    #[serde(default)]
    pub chain_pem: Option<String>,
    /// Path to certificate chain PEM file.
    #[serde(default)]
    pub cert_path: Option<PathBuf>,
    /// Inline private key PEM.
    #[serde(default)]
    pub key_pem: Option<String>,
    /// Path to private key PEM file.
    #[serde(default)]
    pub key_path: Option<PathBuf>,
}

/// Shared WAF profile entry supporting inline directives or a rules file path.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FileWafProfileEntry {
    /// Unique profile identifier.
    pub id: String,
    /// Optional inline ModSecurity/Coraza/Zephrys directives bundle.
    #[serde(default)]
    pub rules_text: Option<String>,
    /// Optional file path containing directives.
    #[serde(default)]
    pub rules_path: Option<PathBuf>,
}

impl GatewayFileConfig {
    /// Parses a single `.toml`, `.yaml`, or `.yml` file.
    ///
    /// # Errors
    ///
    /// Returns [`FileProviderError`] on I/O, extension, or syntax errors.
    pub fn parse_file(path: &Path) -> Result<Self, FileProviderError> {
        let content = fs::read_to_string(path).map_err(|source| FileProviderError::Io {
            path: path.to_path_buf(),
            source,
        })?;
        Self::parse_str(path, &content)
    }

    /// Parses configuration text using the extension of `path` to pick TOML vs YAML.
    ///
    /// # Errors
    ///
    /// Returns [`FileProviderError`] on unsupported extension or syntax errors.
    pub fn parse_str(path: &Path, content: &str) -> Result<Self, FileProviderError> {
        let ext = path
            .extension()
            .and_then(|s| s.to_str())
            .map(str::to_ascii_lowercase);
        match ext.as_deref() {
            Some("toml") => toml::from_str(content).map_err(|source| FileProviderError::Toml {
                path: path.to_path_buf(),
                source,
            }),
            Some("yaml" | "yml") => {
                serde_saphyr::from_str(content).map_err(|err| FileProviderError::Yaml {
                    path: path.to_path_buf(),
                    message: err.to_string(),
                })
            }
            _ => Err(FileProviderError::UnsupportedExtension {
                path: path.to_path_buf(),
            }),
        }
    }

    /// Loads either a single file or merges every `.toml`/`.yaml`/`.yml` file in a directory
    /// in deterministic lexicographical filename order.
    ///
    /// # Errors
    ///
    /// Returns [`FileProviderError`] on I/O or parse failure.
    pub fn load_path(path: &Path) -> Result<Self, FileProviderError> {
        if path.is_file() {
            return Self::parse_file(path);
        }
        if !path.is_dir() {
            return Err(FileProviderError::Io {
                path: path.to_path_buf(),
                source: std::io::Error::new(
                    std::io::ErrorKind::NotFound,
                    "gateway config path does not exist",
                ),
            });
        }
        let mut files = collect_config_files(path)?;
        files.sort();
        let mut merged = Self::default();
        let mut features_set = false;
        for file in files {
            let part = Self::parse_file(&file)?;
            if !features_set && part.features != GlobalFeatureGates::on_demand() {
                merged.features = part.features;
                features_set = true;
            }
            merged.listeners.extend(part.listeners);
            merged.upstreams.extend(part.upstreams);
            merged.http_routes.extend(part.http_routes);
            merged.l4_routes.extend(part.l4_routes);
            merged.certificates.extend(part.certificates);
            merged.waf_profiles.extend(part.waf_profiles);
            if part.shield_ring.is_some() {
                merged.shield_ring = part.shield_ring;
            }
            if part.auto_tls.is_some() {
                merged.auto_tls = part.auto_tls;
            }
        }
        Ok(merged)
    }

    /// Validates all cross-references and loads external PEM/WAF files into a complete immutable
    /// [`GatewaySnapshot`].
    ///
    /// # Errors
    ///
    /// Returns [`FileProviderError`] if any listener, upstream, route, certificate, or WAF file
    /// fails validation or loading.
    #[allow(clippy::too_many_lines)]
    pub fn compile_to_snapshot(
        &self,
        generation: u64,
        revision: u64,
    ) -> Result<GatewaySnapshot, FileProviderError> {
        let mut listener_ids = HashSet::new();
        for l in &self.listeners {
            if l.id.as_str().trim().is_empty() {
                return Err(FileProviderError::Validation(
                    "listener `id` must not be empty".to_owned(),
                ));
            }
            if !listener_ids.insert(l.id.as_str()) {
                return Err(FileProviderError::Validation(format!(
                    "duplicate listener id `{}`",
                    l.id.as_str()
                )));
            }
            let _: IpAddr = l.bind_addr.trim().parse().map_err(|err| {
                FileProviderError::Validation(format!(
                    "listener `{}` has invalid bind_addr `{}`: {err}",
                    l.id.as_str(),
                    l.bind_addr
                ))
            })?;
        }

        let mut pool_ids = HashSet::new();
        for p in &self.upstreams {
            if p.id.as_str().trim().is_empty() {
                return Err(FileProviderError::Validation(
                    "upstream pool `id` must not be empty".to_owned(),
                ));
            }
            if !pool_ids.insert(p.id.as_str()) {
                return Err(FileProviderError::Validation(format!(
                    "duplicate upstream pool id `{}`",
                    p.id.as_str()
                )));
            }
            if p.endpoints.is_empty() {
                return Err(FileProviderError::Validation(format!(
                    "upstream pool `{}` must have at least one endpoint",
                    p.id.as_str()
                )));
            }
        }

        for r in &self.http_routes {
            for b in &r.backends {
                if !pool_ids.contains(b.pool_id.as_str()) {
                    return Err(FileProviderError::Validation(format!(
                        "http route `{}` references unknown upstream pool `{}`",
                        r.id.as_str(),
                        b.pool_id.as_str()
                    )));
                }
            }
            if let Some(shield) = &r.policy.origin_shield_pool
                && !pool_ids.contains(shield.as_str())
            {
                return Err(FileProviderError::Validation(format!(
                    "http route `{}` references unknown shield pool `{}`",
                    r.id.as_str(),
                    shield.as_str()
                )));
            }
        }

        for r in &self.l4_routes {
            for b in &r.backends {
                if !pool_ids.contains(b.pool_id.as_str()) {
                    return Err(FileProviderError::Validation(format!(
                        "l4 route `{}` references unknown upstream pool `{}`",
                        r.id.as_str(),
                        b.pool_id.as_str()
                    )));
                }
            }
        }

        let mut certificates = Vec::with_capacity(self.certificates.len());
        for cert in &self.certificates {
            let chain_pem = read_inline_or_path(
                cert.chain_pem.as_deref(),
                cert.cert_path.as_deref(),
                &format!("certificate `{}` chain", cert.id),
            )?;
            let key_pem = read_inline_or_path(
                cert.key_pem.as_deref(),
                cert.key_path.as_deref(),
                &format!("certificate `{}` key", cert.id),
            )?;
            certificates.push(EdgeCertificateBundle {
                id: CertId::new(cert.id.clone()),
                tenant_id: TenantId::new(
                    cert.tenant_id
                        .clone()
                        .unwrap_or_else(|| "standalone".to_owned()),
                ),
                subjects: cert.subjects.clone(),
                chain_pem,
                key_pem: SecretText::new(key_pem),
                not_after_unix: i64::MAX,
                source: CertSource::Custom,
            });
        }

        let mut waf_profiles = Vec::with_capacity(self.waf_profiles.len());
        for prof in &self.waf_profiles {
            let bundle = read_inline_or_path(
                prof.rules_text.as_deref(),
                prof.rules_path.as_deref(),
                &format!("waf profile `{}`", prof.id),
            )?;
            let vfs_path = format!("/{}.conf", prof.id);
            let directives_bundle = vec![(vfs_path, bundle.into_bytes())];
            let mut ctx = aws_lc_rs::digest::Context::new(&aws_lc_rs::digest::SHA256);
            for (path, bytes) in &directives_bundle {
                ctx.update(&(path.len() as u64).to_be_bytes());
                ctx.update(path.as_bytes());
                ctx.update(&(bytes.len() as u64).to_be_bytes());
                ctx.update(bytes);
            }
            let digest = ctx.finish();
            let mut sha = [0u8; 32];
            sha.copy_from_slice(digest.as_ref());
            waf_profiles.push(WafProfileConfig {
                id: WafProfileId::new(prof.id.clone()),
                tenant_id: None,
                content_sha256: sha,
                directives_bundle,
            });
        }

        let mut snap = GatewaySnapshot {
            generation,
            revision,
            features: self.features.clone(),
            listeners: self.listeners.clone(),
            http_routes: self.http_routes.clone(),
            l4_routes: self.l4_routes.clone(),
            upstreams: self.upstreams.clone(),
            certificates,
            waf_profiles,
            shield_ring: self.shield_ring.clone(),
            auto_tls: self.auto_tls.clone(),
            purge_watermarks: Vec::new(),
        };
        snap.recompute_all_route_flags();
        Ok(snap)
    }
}

pub(crate) fn collect_config_files(dir: &Path) -> Result<Vec<PathBuf>, FileProviderError> {
    let mut out = Vec::new();
    let entries = fs::read_dir(dir).map_err(|source| FileProviderError::Io {
        path: dir.to_path_buf(),
        source,
    })?;
    for entry in entries {
        let entry = entry.map_err(|source| FileProviderError::Io {
            path: dir.to_path_buf(),
            source,
        })?;
        let path = entry.path();
        if path.is_file()
            && let Some(ext) = path.extension().and_then(|s| s.to_str())
            && matches!(ext.to_ascii_lowercase().as_str(), "toml" | "yaml" | "yml")
        {
            out.push(path);
        }
    }
    Ok(out)
}

fn read_inline_or_path(
    inline: Option<&str>,
    path: Option<&Path>,
    label: &str,
) -> Result<String, FileProviderError> {
    if let Some(s) = inline {
        return Ok(s.to_owned());
    }
    if let Some(p) = path {
        return fs::read_to_string(p).map_err(|source| FileProviderError::Io {
            path: p.to_path_buf(),
            source,
        });
    }
    Err(FileProviderError::Validation(format!(
        "{label} must specify either inline text or a file path"
    )))
}
