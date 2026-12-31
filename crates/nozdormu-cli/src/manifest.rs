//! Declarative TOML and pure-Rust YAML (`serde-saphyr`) manifest loader for `nozdormu-cli apply`.

use std::fs;
use std::path::{Path, PathBuf};

use nozdormu_proto::ctrl_api::{
    DnsRecordUpsertRequest, DnsZoneUpsertRequest, GeoOverrideUpsertRequest, GslbPoolUpsertRequest,
    SiteUpsertRequest, UploadCertRequest, UpsertTenantRequest, UpstreamPoolUpsertRequest,
    WafProfileUpsertRequest,
};
use nozdormu_proto::{
    CertId, DnsRecordData, DnsRecordId, DnsZoneId, SecretText, TenantId, WafProfileId,
};
use serde::{Deserialize, Serialize};
use thiserror::Error;

/// Errors returned by `nozdormu-cli` operations.
#[derive(Debug, Error)]
pub enum CliError {
    /// Invalid CLI arguments or manifest input.
    #[error("invalid input: {0}")]
    InvalidInput(String),

    /// Filesystem I/O error.
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),

    /// TOML manifest deserialization error.
    #[error("TOML parse error: {0}")]
    Toml(#[from] toml::de::Error),

    /// YAML manifest deserialization error (`serde-saphyr`).
    #[error("YAML parse error: {0}")]
    Yaml(String),

    /// JSON serialization/deserialization error.
    #[error("JSON error: {0}")]
    Json(#[from] serde_json::Error),

    /// TLS configuration error.
    #[error("TLS error: {0}")]
    Tls(String),

    /// HTTP transport error (`reqwest`).
    #[error("HTTP transport error: {0}")]
    Http(#[from] reqwest::Error),

    /// Non-success HTTP response returned by `nozdormu-ctrl-api`.
    #[error("API error ({status}): {message}")]
    Api {
        /// HTTP status code.
        status: u16,
        /// Server error message or response body.
        message: String,
    },
}

/// Declarative cluster resource manifest applied via `nozdormu-cli apply -f <path>`.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ApplyManifest {
    /// Tenant records to create or update.
    #[serde(default)]
    pub tenants: Vec<UpsertTenantRequest>,
    /// Upstream pools to create or update.
    #[serde(default)]
    pub upstreams: Vec<UpstreamPoolUpsertRequest>,
    /// Shared or tenant-scoped WAF rule profiles to create or update.
    #[serde(default)]
    pub waf_profiles: Vec<WafProfileApplySpec>,
    /// Custom TLS certificates to validate and upload.
    #[serde(default)]
    pub certs: Vec<CustomCertApplySpec>,
    /// CDN sites to create or update.
    #[serde(default)]
    pub sites: Vec<SiteUpsertRequest>,
    /// Authoritative DNS zones to create or update.
    #[serde(default)]
    pub dns_zones: Vec<DnsZoneUpsertRequest>,
    /// Authoritative DNS records to create or update.
    #[serde(default)]
    pub dns_records: Vec<DnsRecordApplySpec>,
    /// `GSLB` routing pools to create or update.
    #[serde(default)]
    pub gslb_pools: Vec<GslbPoolUpsertRequest>,
    /// Custom CIDR/ASN geo-override rules to create or update.
    #[serde(default)]
    pub geo_overrides: Vec<GeoOverrideUpsertRequest>,
}

const fn default_record_ttl() -> u32 {
    300
}

const fn default_true() -> bool {
    true
}

/// Declarative DNS record entry inside [`ApplyManifest`] pairing a record upsert payload with its
/// parent `zone_id`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DnsRecordApplySpec {
    /// Unique DNS record identifier.
    pub id: DnsRecordId,
    /// Parent authoritative zone identifier.
    pub zone_id: DnsZoneId,
    /// Optional owning tenant identifier (defaults to zone tenant).
    #[serde(default)]
    pub tenant_id: Option<TenantId>,
    /// Owner name (`"@"`, `"*"`, relative label, or FQDN).
    pub name: String,
    /// Record TTL in seconds (defaults to `300`).
    #[serde(default = "default_record_ttl")]
    pub ttl: u32,
    /// Optional geo-view tag.
    #[serde(default)]
    pub geo_view: Option<String>,
    /// Optional client ASN filter list.
    #[serde(default)]
    pub asn_filter: Vec<u32>,
    /// Whether this record is active (defaults to `true`).
    #[serde(default = "default_true")]
    pub enabled: bool,
    /// Typed resource record payload.
    pub data: DnsRecordData,
}

impl DnsRecordApplySpec {
    /// Splits this spec into `(zone_id, DnsRecordUpsertRequest)`.
    #[must_use]
    pub fn into_request(self) -> (DnsZoneId, DnsRecordUpsertRequest) {
        (
            self.zone_id,
            DnsRecordUpsertRequest {
                id: self.id,
                tenant_id: self.tenant_id,
                name: self.name,
                ttl: self.ttl,
                geo_view: self.geo_view,
                asn_filter: self.asn_filter,
                enabled: self.enabled,
                data: self.data,
            },
        )
    }
}

/// Declarative WAF profile entry supporting inline UTF-8 directive strings, file references, or
/// raw `(path, bytes)` tuples.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WafProfileApplySpec {
    /// Unique WAF profile identifier.
    pub id: WafProfileId,
    /// Optional owning tenant (`None` for cluster-wide shared profiles).
    #[serde(default)]
    pub tenant_id: Option<TenantId>,
    /// Optional explicit SHA-256 digest.
    #[serde(default)]
    pub content_sha256: Option<[u8; 32]>,
    /// Human-friendly directive file entries (`path`, `content` or `content_path`).
    #[serde(default)]
    pub directives: Vec<WafDirectiveSpec>,
    /// Raw `(path, bytes)` virtual filesystem entries.
    #[serde(default)]
    pub directives_bundle: Vec<(String, Vec<u8>)>,
}

/// Single directive file inside [`WafProfileApplySpec`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WafDirectiveSpec {
    /// Virtual path inside the WAF engine virtual filesystem (e.g. `"/main.conf"`).
    pub path: String,
    /// Inline directive file content.
    #[serde(default)]
    pub content: Option<String>,
    /// Optional filesystem path to read directive bytes from.
    #[serde(default)]
    pub content_path: Option<PathBuf>,
}

/// Declarative custom TLS certificate entry supporting inline PEM or PEM file paths.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CustomCertApplySpec {
    /// Owning tenant identifier.
    #[serde(default)]
    pub tenant_id: Option<TenantId>,
    /// Optional certificate identifier.
    #[serde(default)]
    pub cert_id: Option<CertId>,
    /// Optional subject override list.
    #[serde(default)]
    pub subjects: Vec<String>,
    /// Inline certificate chain PEM.
    #[serde(default)]
    pub chain_pem: Option<String>,
    /// Path to certificate chain PEM file.
    #[serde(default)]
    pub chain_pem_path: Option<PathBuf>,
    /// Inline private key PEM.
    #[serde(default)]
    pub key_pem: Option<SecretText>,
    /// Path to private key PEM file.
    #[serde(default)]
    pub key_pem_path: Option<PathBuf>,
}

/// Summary of resources applied by [`ApplyManifest`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ApplyReport {
    #[doc = "Accepted client certificate bindings by upstream pool."]
    #[serde(default)]
    pub origin_clients: std::collections::BTreeMap<nozdormu_proto::UpstreamPoolId, CertId>,
    #[doc = "Accepted automatic HTTPS bindings by hostname."]
    #[serde(default)]
    pub automatic_https: std::collections::BTreeMap<String, nozdormu_proto::CertId>,
    /// Number of tenants applied.
    pub tenants_applied: usize,
    /// Number of upstream pools applied.
    pub upstreams_applied: usize,
    /// Number of WAF profiles applied.
    pub waf_profiles_applied: usize,
    /// Number of custom certificates uploaded.
    pub certs_applied: usize,
    /// Number of sites applied.
    pub sites_applied: usize,
    /// Number of authoritative DNS zones applied.
    #[serde(default)]
    pub dns_zones_applied: usize,
    /// Number of authoritative DNS records applied.
    #[serde(default)]
    pub dns_records_applied: usize,
    /// Number of `GSLB` pools applied.
    #[serde(default)]
    pub gslb_pools_applied: usize,
    /// Number of geo-override rules applied.
    #[serde(default)]
    pub geo_overrides_applied: usize,
    /// Latest committed revision returned by any revisioned mutation.
    pub latest_revision: Option<nozdormu_proto::Revision>,
}

impl ApplyManifest {
    /// Parses a TOML (`.toml`) or YAML (`.yaml`/`.yml`) declarative manifest file.
    ///
    /// # Errors
    ///
    /// Returns [`CliError`] if reading or parsing fails or the file extension is unsupported.
    pub fn from_file(path: &Path) -> Result<Self, CliError> {
        let raw = fs::read_to_string(path)?;
        let ext = path
            .extension()
            .and_then(|e| e.to_str())
            .map(str::to_ascii_lowercase);
        match ext.as_deref() {
            Some("toml") => Self::from_toml_str(&raw),
            Some("yaml" | "yml") => Self::from_yaml_str(&raw),
            _ => Err(CliError::InvalidInput(format!(
                "unsupported manifest extension for `{}`; expected .toml, .yaml, or .yml",
                path.display()
            ))),
        }
    }

    /// Parses a TOML declarative manifest string.
    ///
    /// # Errors
    ///
    /// Returns [`CliError::Toml`] if parsing fails.
    pub fn from_toml_str(raw: &str) -> Result<Self, CliError> {
        Ok(toml::from_str(raw)?)
    }

    /// Parses a YAML declarative manifest string using pure-Rust `serde-saphyr`.
    ///
    /// # Errors
    ///
    /// Returns [`CliError::Yaml`] if parsing fails.
    pub fn from_yaml_str(raw: &str) -> Result<Self, CliError> {
        serde_saphyr::from_str(raw).map_err(|e| CliError::Yaml(e.to_string()))
    }
}

impl WafProfileApplySpec {
    /// Converts this declarative spec into a [`WafProfileUpsertRequest`], resolving any
    /// `content_path` files relative to `base_dir`.
    ///
    /// # Errors
    ///
    /// Returns [`CliError`] if reading a directive file fails or an entry has neither `content`
    /// nor `content_path`.
    pub fn into_request(self, base_dir: &Path) -> Result<WafProfileUpsertRequest, CliError> {
        let mut bundle = self.directives_bundle;
        for d in self.directives {
            let bytes = match (d.content, d.content_path) {
                (Some(text), None) => text.into_bytes(),
                (None, Some(rel)) => {
                    let resolved = resolve_path(base_dir, &rel);
                    fs::read(resolved)?
                }
                (Some(_), Some(_)) => {
                    return Err(CliError::InvalidInput(format!(
                        "waf directive `{}` must specify only one of content or content_path",
                        d.path
                    )));
                }
                (None, None) => {
                    return Err(CliError::InvalidInput(format!(
                        "waf directive `{}` must specify content or content_path",
                        d.path
                    )));
                }
            };
            bundle.push((d.path, bytes));
        }

        Ok(WafProfileUpsertRequest {
            id: self.id,
            tenant_id: self.tenant_id,
            content_sha256: self.content_sha256,
            directives_bundle: bundle,
        })
    }
}

impl CustomCertApplySpec {
    /// Converts this declarative spec into an [`UploadCertRequest`], resolving any PEM file paths
    /// relative to `base_dir`.
    ///
    /// # Errors
    ///
    /// Returns [`CliError`] if reading PEM files fails or required chain/key inputs are missing.
    pub fn into_request(self, base_dir: &Path) -> Result<UploadCertRequest, CliError> {
        let chain_pem = match (self.chain_pem, self.chain_pem_path) {
            (Some(pem), None) => pem,
            (None, Some(rel)) => fs::read_to_string(resolve_path(base_dir, &rel))?,
            (Some(_), Some(_)) => {
                return Err(CliError::InvalidInput(
                    "cert must specify only one of chain_pem or chain_pem_path".to_owned(),
                ));
            }
            (None, None) => {
                return Err(CliError::InvalidInput(
                    "cert must specify chain_pem or chain_pem_path".to_owned(),
                ));
            }
        };
        let key_pem = match (self.key_pem, self.key_pem_path) {
            (Some(pem), None) => pem,
            (None, Some(rel)) => SecretText::new(fs::read_to_string(resolve_path(base_dir, &rel))?),
            (Some(_), Some(_)) => {
                return Err(CliError::InvalidInput(
                    "cert must specify only one of key_pem or key_pem_path".to_owned(),
                ));
            }
            (None, None) => {
                return Err(CliError::InvalidInput(
                    "cert must specify key_pem or key_pem_path".to_owned(),
                ));
            }
        };

        Ok(UploadCertRequest {
            tenant_id: self.tenant_id,
            cert_id: self.cert_id,
            subjects: self.subjects,
            chain_pem,
            key_pem,
        })
    }
}

fn resolve_path(base_dir: &Path, target: &Path) -> PathBuf {
    if target.is_absolute() {
        target.to_path_buf()
    } else {
        base_dir.join(target)
    }
}
