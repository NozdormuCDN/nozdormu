//! Kubernetes client configuration supporting In-Cluster projected `ServiceAccount` tokens/CA
//! hot-reload and YAML kubeconfig loading (via `serde-saphyr`).

use std::fs;
use std::path::{Path, PathBuf};
use std::time::Duration;

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as BASE64_STANDARD;
use serde::Deserialize;

use crate::error::KubeError;

/// Default periodic reload interval for projected `ServiceAccount` tokens and CA bundles.
pub const DEFAULT_CREDENTIAL_RELOAD_INTERVAL: Duration = Duration::from_secs(60);
/// Default HTTP request timeout for non-watch Kubernetes API calls.
pub const DEFAULT_REQUEST_TIMEOUT: Duration = Duration::from_secs(30);

const IN_CLUSTER_TOKEN_PATH: &str = "/var/run/secrets/kubernetes.io/serviceaccount/token";
const IN_CLUSTER_CA_PATH: &str = "/var/run/secrets/kubernetes.io/serviceaccount/ca.crt";
const IN_CLUSTER_NS_PATH: &str = "/var/run/secrets/kubernetes.io/serviceaccount/namespace";

/// Authentication strategy for Kubernetes `APIServer` requests.
#[derive(Debug, Clone, Default)]
pub enum KubeAuthMode {
    /// Unauthenticated (useful for local proxies or mock `APIServers`).
    #[default]
    None,
    /// Static bearer token.
    BearerToken(String),
    /// Projected `ServiceAccount` JWT token file reloaded periodically.
    TokenFile {
        /// Path to the JWT token file.
        path: PathBuf,
        /// Refresh interval.
        reload_interval: Duration,
    },
    /// Mutual TLS client certificate + private key PEM.
    ClientCert {
        /// PEM-encoded client certificate chain.
        cert_pem: String,
        /// PEM-encoded client private key.
        key_pem: String,
    },
}

/// TLS CA verification source for HTTPS `APIServer` connections.
#[derive(Debug, Clone, Default)]
pub enum KubeCaSource {
    /// Standard Mozilla `WebPKI` root certificates.
    #[default]
    WebPkiRoots,
    /// Inline PEM CA bundle.
    InlinePem(String),
    /// CA bundle file reloaded periodically (e.g. rotated cluster CA).
    File {
        /// Path to the CA PEM bundle.
        path: PathBuf,
        /// Refresh interval.
        reload_interval: Duration,
    },
    /// Disable server certificate verification (for local tests only).
    InsecureSkipVerify,
}

/// Configuration for [`KubeClient`](crate::KubeClient).
#[derive(Debug, Clone)]
pub struct KubeClientConfig {
    /// `APIServer` base URL (e.g. `"https://kubernetes.default.svc"` or `"http://127.0.0.1:6443"`).
    pub server_url: String,
    /// Request authentication credentials.
    pub auth: KubeAuthMode,
    /// TLS server CA bundle configuration.
    pub ca_source: KubeCaSource,
    /// Default namespace read from `ServiceAccount` or kubeconfig context.
    pub default_namespace: String,
    /// Timeout applied to unary API calls (List/Get/Create/Put/Patch/Delete).
    pub request_timeout: Duration,
}

impl KubeClientConfig {
    /// Builds a config for an explicit base URL with no auth (ideal for local mocks/proxies).
    #[must_use]
    pub fn plain(server_url: impl Into<String>) -> Self {
        Self {
            server_url: server_url.into(),
            auth: KubeAuthMode::None,
            ca_source: KubeCaSource::WebPkiRoots,
            default_namespace: "default".to_owned(),
            request_timeout: DEFAULT_REQUEST_TIMEOUT,
        }
    }

    /// Builds an In-Cluster config using explicit filesystem paths (testable without Pod env).
    #[must_use]
    pub fn from_in_cluster_paths(
        server_url: impl Into<String>,
        token_path: PathBuf,
        ca_path: PathBuf,
        namespace_path: Option<PathBuf>,
    ) -> Self {
        let default_namespace = namespace_path
            .and_then(|p| fs::read_to_string(p).ok())
            .map(|s| s.trim().to_owned())
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| "default".to_owned());
        Self {
            server_url: server_url.into(),
            auth: KubeAuthMode::TokenFile {
                path: token_path,
                reload_interval: DEFAULT_CREDENTIAL_RELOAD_INTERVAL,
            },
            ca_source: KubeCaSource::File {
                path: ca_path,
                reload_interval: DEFAULT_CREDENTIAL_RELOAD_INTERVAL,
            },
            default_namespace,
            request_timeout: DEFAULT_REQUEST_TIMEOUT,
        }
    }

    /// Builds an In-Cluster config from explicit `host` / `port` values (defaulting to
    /// `"kubernetes.default.svc"` and `"443"`) and standard `ServiceAccount` mount paths.
    #[must_use]
    pub fn from_in_cluster(host: Option<&str>, port: Option<&str>) -> Self {
        let host = host
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or("kubernetes.default.svc");
        let port = port
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or("443");
        let server_url = if host.contains(':') && !host.starts_with('[') {
            format!("https://[{host}]:{port}")
        } else {
            format!("https://{host}:{port}")
        };
        Self::from_in_cluster_paths(
            server_url,
            PathBuf::from(IN_CLUSTER_TOKEN_PATH),
            PathBuf::from(IN_CLUSTER_CA_PATH),
            Some(PathBuf::from(IN_CLUSTER_NS_PATH)),
        )
    }

    /// Loads a [`KubeClientConfig`] from a standard YAML kubeconfig file.
    ///
    /// # Errors
    ///
    /// Returns [`KubeError::Config`] if the kubeconfig cannot be read or parsed, or references a
    /// missing cluster/user/context.
    pub fn from_kubeconfig_path(path: &Path) -> Result<Self, KubeError> {
        let raw = fs::read_to_string(path).map_err(|err| {
            KubeError::Config(format!(
                "failed to read kubeconfig {}: {err}",
                path.display()
            ))
        })?;
        let kc: KubeConfigYaml = serde_saphyr::from_str(&raw)
            .map_err(|err| KubeError::Config(format!("invalid kubeconfig YAML: {err}")))?;
        let base_dir = path.parent().unwrap_or_else(|| Path::new("."));

        let ctx = kc
            .contexts
            .iter()
            .find(|c| c.name == kc.current_context)
            .ok_or_else(|| {
                KubeError::Config(format!(
                    "current-context `{}` not found in kubeconfig",
                    kc.current_context
                ))
            })?;
        let cluster = kc
            .clusters
            .iter()
            .find(|c| c.name == ctx.context.cluster)
            .ok_or_else(|| {
                KubeError::Config(format!("cluster `{}` not found", ctx.context.cluster))
            })?;
        let user = kc
            .users
            .iter()
            .find(|u| u.name == ctx.context.user)
            .ok_or_else(|| KubeError::Config(format!("user `{}` not found", ctx.context.user)))?;

        let ca_source = if cluster.cluster.insecure_skip_tls_verify {
            KubeCaSource::InsecureSkipVerify
        } else if let Some(b64) = &cluster.cluster.certificate_authority_data {
            let pem = decode_b64_utf8(b64, "certificate-authority-data")?;
            KubeCaSource::InlinePem(pem)
        } else if let Some(ca_file) = &cluster.cluster.certificate_authority {
            KubeCaSource::File {
                path: resolve_path(base_dir, ca_file),
                reload_interval: DEFAULT_CREDENTIAL_RELOAD_INTERVAL,
            }
        } else {
            KubeCaSource::WebPkiRoots
        };

        let auth = if let Some(token) = &user.user.token {
            KubeAuthMode::BearerToken(token.trim().to_owned())
        } else if let (Some(cert_b64), Some(key_b64)) = (
            &user.user.client_certificate_data,
            &user.user.client_key_data,
        ) {
            KubeAuthMode::ClientCert {
                cert_pem: decode_b64_utf8(cert_b64, "client-certificate-data")?,
                key_pem: decode_b64_utf8(key_b64, "client-key-data")?,
            }
        } else if let (Some(cert_file), Some(key_file)) =
            (&user.user.client_certificate, &user.user.client_key)
        {
            let cert_pem = fs::read_to_string(resolve_path(base_dir, cert_file))
                .map_err(|err| KubeError::Auth(format!("failed to read client cert: {err}")))?;
            let key_pem = fs::read_to_string(resolve_path(base_dir, key_file))
                .map_err(|err| KubeError::Auth(format!("failed to read client key: {err}")))?;
            KubeAuthMode::ClientCert { cert_pem, key_pem }
        } else {
            KubeAuthMode::None
        };

        Ok(Self {
            server_url: cluster.cluster.server.clone(),
            auth,
            ca_source,
            default_namespace: ctx
                .context
                .namespace
                .clone()
                .filter(|s| !s.trim().is_empty())
                .unwrap_or_else(|| "default".to_owned()),
            request_timeout: DEFAULT_REQUEST_TIMEOUT,
        })
    }
}

fn resolve_path(base: &Path, raw: &str) -> PathBuf {
    let p = Path::new(raw);
    if p.is_absolute() {
        p.to_path_buf()
    } else {
        base.join(p)
    }
}

fn decode_b64_utf8(input: &str, field: &str) -> Result<String, KubeError> {
    let bytes = BASE64_STANDARD
        .decode(input.trim())
        .map_err(|err| KubeError::Config(format!("invalid base64 in `{field}`: {err}")))?;
    String::from_utf8(bytes)
        .map_err(|err| KubeError::Config(format!("invalid UTF-8 in `{field}`: {err}")))
}

#[derive(Debug, Deserialize)]
struct KubeConfigYaml {
    #[serde(rename = "current-context", default)]
    current_context: String,
    #[serde(default)]
    clusters: Vec<NamedCluster>,
    #[serde(default)]
    contexts: Vec<NamedContext>,
    #[serde(default)]
    users: Vec<NamedUser>,
}

#[derive(Debug, Deserialize)]
struct NamedCluster {
    name: String,
    cluster: ClusterEntry,
}

#[derive(Debug, Deserialize)]
struct ClusterEntry {
    server: String,
    #[serde(rename = "certificate-authority-data")]
    certificate_authority_data: Option<String>,
    #[serde(rename = "certificate-authority")]
    certificate_authority: Option<String>,
    #[serde(rename = "insecure-skip-tls-verify", default)]
    insecure_skip_tls_verify: bool,
}

#[derive(Debug, Deserialize)]
struct NamedContext {
    name: String,
    context: ContextEntry,
}

#[derive(Debug, Deserialize)]
struct ContextEntry {
    cluster: String,
    user: String,
    namespace: Option<String>,
}

#[derive(Debug, Deserialize)]
struct NamedUser {
    name: String,
    user: UserEntry,
}

#[derive(Debug, Deserialize)]
struct UserEntry {
    token: Option<String>,
    #[serde(rename = "client-certificate-data")]
    client_certificate_data: Option<String>,
    #[serde(rename = "client-key-data")]
    client_key_data: Option<String>,
    #[serde(rename = "client-certificate")]
    client_certificate: Option<String>,
    #[serde(rename = "client-key")]
    client_key: Option<String>,
}
