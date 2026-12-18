//! Cold join enrollment (`POST /hub/v1/enroll`), atomic `0o600` credential persistence, and
//! `tokio-rustls` post-quantum (`ML-KEM` + `ML-DSA`) mTLS client configuration builder.

use std::fmt;
use std::fs;
use std::io::Write as _;
use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use aws_lc_rs::rand::{SecureRandom as _, SystemRandom};
use bytes::Bytes;
use http::header::{CONTENT_TYPE, HOST};
use http::{Method, Request, StatusCode, Uri};
use http_body_util::{BodyExt as _, Full};
use hyper_util::rt::TokioIo;
use nozdormu_proto::tls::cluster_mtls_provider;
use nozdormu_proto::{EnrollRequest, EnrollResponse, SecretText};
use rustls::pki_types::pem::PemObject as _;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, ServerName};
use rustls::{ClientConfig, RootCertStore};
use tokio::net::TcpStream;
use tokio_rustls::TlsConnector;
use zeroize::Zeroizing;

use crate::config::AgentConfig;
use crate::error::AgentError;

/// Parsed HTTP/HTTPS endpoint components.
#[derive(Debug, Clone)]
pub(crate) struct ParsedEndpoint {
    pub(crate) is_tls: bool,
    pub(crate) host: String,
    pub(crate) port: u16,
    pub(crate) host_header: String,
}

impl ParsedEndpoint {
    pub(crate) fn parse(raw: &str, default_tls: bool) -> Result<Self, AgentError> {
        let normalized = if raw.contains("://") {
            raw.to_owned()
        } else if default_tls {
            format!("https://{raw}")
        } else {
            format!("http://{raw}")
        };
        let uri: Uri = normalized
            .parse()
            .map_err(|e| AgentError::Config(format!("invalid endpoint URL `{raw}`: {e}")))?;
        let is_tls = match uri.scheme_str() {
            Some("https") => true,
            Some("http") => false,
            Some(other) => {
                return Err(AgentError::Config(format!(
                    "unsupported endpoint scheme `{other}` in `{raw}`"
                )));
            }
            None => default_tls,
        };
        let authority = uri
            .authority()
            .ok_or_else(|| AgentError::Config(format!("endpoint `{raw}` missing host")))?;
        let raw_host = authority.host();
        let host = raw_host
            .strip_prefix('[')
            .and_then(|s| s.strip_suffix(']'))
            .unwrap_or(raw_host)
            .to_owned();
        if host.is_empty() {
            return Err(AgentError::Config(format!(
                "endpoint `{raw}` has empty host"
            )));
        }
        let port = authority
            .port_u16()
            .unwrap_or(if is_tls { 443 } else { 80 });
        let host_header = authority.as_str().to_owned();
        Ok(Self {
            is_tls,
            host,
            port,
            host_header,
        })
    }

    pub(crate) fn socket_target(&self) -> String {
        if self.host.contains(':') {
            format!("[{}]:{}", self.host, self.port)
        } else {
            format!("{}:{}", self.host, self.port)
        }
    }

    pub(crate) fn server_name(&self) -> Result<ServerName<'static>, AgentError> {
        if let Ok(ip) = self.host.parse::<IpAddr>() {
            return Ok(ServerName::IpAddress(ip.into()));
        }
        ServerName::try_from(self.host.clone())
            .map_err(|e| AgentError::Tls(format!("invalid TLS server name `{}`: {e}", self.host)))
    }
}

/// Persisted edge node mTLS identity loaded from `state_dir`.
#[derive(Clone)]
pub struct NodeIdentity {
    /// Internal cluster root CA PEM (`cluster_ca.pem`).
    pub cluster_ca_pem: String,
    /// Edge node leaf certificate chain PEM (`node_cert.pem`).
    pub node_cert_pem: String,
    /// Edge node private key PEM (`node_key.pem`, zeroized on drop).
    pub node_key_pem: SecretText,
}

impl fmt::Debug for NodeIdentity {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("NodeIdentity")
            .field("cluster_ca_pem_len", &self.cluster_ca_pem.len())
            .field("node_cert_pem_len", &self.node_cert_pem.len())
            .field("node_key_pem", &"[REDACTED]")
            .finish()
    }
}

/// Manages `cluster_ca.pem`, `node_cert.pem`, and `node_key.pem` inside `state_dir`.
#[derive(Debug, Clone)]
pub struct NodeIdentityStore {
    state_dir: PathBuf,
}

impl NodeIdentityStore {
    /// Creates a [`NodeIdentityStore`] backed by `state_dir`.
    #[must_use]
    pub fn new(state_dir: PathBuf) -> Self {
        Self { state_dir }
    }

    /// Path to `cluster_ca.pem`.
    #[must_use]
    pub fn cluster_ca_path(&self) -> PathBuf {
        self.state_dir.join("cluster_ca.pem")
    }

    /// Path to `node_cert.pem`.
    #[must_use]
    pub fn node_cert_path(&self) -> PathBuf {
        self.state_dir.join("node_cert.pem")
    }

    /// Path to `node_key.pem`.
    #[must_use]
    pub fn node_key_path(&self) -> PathBuf {
        self.state_dir.join("node_key.pem")
    }

    /// Returns `true` if all three identity files exist on disk.
    #[must_use]
    pub fn exists(&self) -> bool {
        self.cluster_ca_path().is_file()
            && self.node_cert_path().is_file()
            && self.node_key_path().is_file()
    }

    /// Loads the node identity if all files are present, or returns `Ok(None)` if absent.
    ///
    /// # Errors
    ///
    /// Returns [`AgentError`] if any file exists but cannot be read or is empty.
    pub fn load(&self) -> Result<Option<NodeIdentity>, AgentError> {
        if !self.exists() {
            return Ok(None);
        }
        let cluster_ca_pem = read_utf8_file(&self.cluster_ca_path())?;
        let node_cert_pem = read_utf8_file(&self.node_cert_path())?;
        let key_raw = Zeroizing::new(read_utf8_file(&self.node_key_path())?);
        if cluster_ca_pem.trim().is_empty()
            || node_cert_pem.trim().is_empty()
            || key_raw.trim().is_empty()
        {
            return Err(AgentError::Tls(
                "persisted node identity file is empty".to_owned(),
            ));
        }
        Ok(Some(NodeIdentity {
            cluster_ca_pem,
            node_cert_pem,
            node_key_pem: SecretText::new(key_raw.as_str()),
        }))
    }

    /// Atomically persists enrolled credentials (`tmp -> sync_all -> rename`, `0o600` on `node_key.pem`).
    ///
    /// # Errors
    ///
    /// Returns [`AgentError`] if directory creation, file I/O, or setting permissions fails.
    pub fn save_enrolled(&self, resp: &EnrollResponse) -> Result<NodeIdentity, AgentError> {
        fs::create_dir_all(&self.state_dir).map_err(|source| AgentError::IoPath {
            path: self.state_dir.clone(),
            source,
        })?;
        write_atomic(
            &self.cluster_ca_path(),
            resp.cluster_ca_pem.as_bytes(),
            false,
        )?;
        write_atomic(&self.node_cert_path(), resp.node_cert_pem.as_bytes(), false)?;
        write_atomic(&self.node_key_path(), resp.node_key_pem.as_bytes(), true)?;
        Ok(NodeIdentity {
            cluster_ca_pem: resp.cluster_ca_pem.clone(),
            node_cert_pem: resp.node_cert_pem.clone(),
            node_key_pem: SecretText::new(resp.node_key_pem.as_str()),
        })
    }

    /// Atomically persists a rotated `node_cert.pem` and `node_key.pem` (`0o600`).
    ///
    /// # Errors
    ///
    /// Returns [`AgentError`] if writing or renaming fails.
    pub fn save_rotated_cert(
        &self,
        chain_pem: &str,
        key_pem: &SecretText,
    ) -> Result<(), AgentError> {
        fs::create_dir_all(&self.state_dir).map_err(|source| AgentError::IoPath {
            path: self.state_dir.clone(),
            source,
        })?;
        write_atomic(&self.node_cert_path(), chain_pem.as_bytes(), false)?;
        write_atomic(&self.node_key_path(), key_pem.as_bytes(), true)?;
        Ok(())
    }
}

/// Ensures the node has valid mTLS identity credentials in `state_dir`, performing
/// `POST /hub/v1/enroll` if missing.
///
/// # Errors
///
/// Returns [`AgentError`] if credentials are absent and no `join_token` is configured, or if
/// enrollment / atomic disk persistence fails.
pub async fn ensure_node_identity(config: &AgentConfig) -> Result<NodeIdentity, AgentError> {
    let store = NodeIdentityStore::new(config.state_dir.clone());
    if let Some(existing) = store.load()? {
        return Ok(existing);
    }

    let join_token = resolve_join_token(config)?;
    let ca_pem_override = resolve_ctrl_ca_pem(config)?;
    let enrolled = enroll_via_https(config, &join_token, ca_pem_override.as_deref()).await?;
    store.save_enrolled(&enrolled)
}

/// Calls `POST /hub/v1/enroll` over server-verified TLS and returns [`EnrollResponse`].
///
/// # Errors
///
/// Returns [`AgentError`] on TLS, network, JSON, or non-200 HTTP errors.
pub async fn enroll_via_https(
    config: &AgentConfig,
    join_token: &str,
    ctrl_ca_pem: Option<&str>,
) -> Result<EnrollResponse, AgentError> {
    let endpoint = ParsedEndpoint::parse(&config.enroll_url, true)?;
    if !endpoint.is_tls {
        return Err(AgentError::Config(
            "enroll_url must use https://".to_owned(),
        ));
    }

    let tls_cfg = build_server_auth_client_config(ctrl_ca_pem)?;
    let connector = TlsConnector::from(tls_cfg);
    let tcp = TcpStream::connect(endpoint.socket_target()).await?;
    let server_name = endpoint.server_name()?;
    let tls_stream = connector
        .connect(server_name, tcp)
        .await
        .map_err(|e| AgentError::Tls(format!("enrollment TLS handshake failed: {e}")))?;

    let (mut sender, conn) = hyper::client::conn::http1::handshake(TokioIo::new(tls_stream))
        .await
        .map_err(|e| AgentError::Http(format!("enrollment HTTP handshake failed: {e}")))?;
    tokio::spawn(async move {
        let _ = conn.await;
    });

    let req_body = EnrollRequest {
        node_id: config.node_id.clone(),
        join_token: join_token.to_owned(),
    };
    let payload = serde_json::to_vec(&req_body)?;
    let req = Request::builder()
        .method(Method::POST)
        .uri("/hub/v1/enroll")
        .header(HOST, &endpoint.host_header)
        .header(CONTENT_TYPE, "application/json")
        .body(Full::new(Bytes::from(payload)))
        .map_err(|e| AgentError::Http(format!("failed to build enroll request: {e}")))?;

    let resp = sender
        .send_request(req)
        .await
        .map_err(|e| AgentError::Http(format!("enrollment request failed: {e}")))?;
    let status = resp.status();
    let bytes = resp
        .into_body()
        .collect()
        .await
        .map_err(|e| AgentError::Http(format!("failed to read enrollment response: {e}")))?
        .to_bytes();

    if status != StatusCode::OK {
        return Err(AgentError::EnrollmentRejected {
            status: status.as_u16(),
            message: String::from_utf8_lossy(&bytes).into_owned(),
        });
    }

    let enroll_resp: EnrollResponse = serde_json::from_slice(&bytes)?;
    Ok(enroll_resp)
}

/// Resolves the configured `ctrl_ca_pem` inline string or reads `ctrl_ca_path`.
///
/// # Errors
///
/// Returns [`AgentError`] if `ctrl_ca_path` is set but unreadable.
pub(crate) fn resolve_ctrl_ca_pem(config: &AgentConfig) -> Result<Option<String>, AgentError> {
    if let Some(pem) = &config.ctrl_ca_pem {
        return Ok(Some(pem.clone()));
    }
    if let Some(path) = &config.ctrl_ca_path {
        return Ok(Some(read_utf8_file(path)?));
    }
    let cluster_ca_file = config.state_dir.join("cluster_ca.pem");
    if cluster_ca_file.is_file() {
        return Ok(Some(read_utf8_file(&cluster_ca_file)?));
    }
    Ok(None)
}

fn resolve_join_token(config: &AgentConfig) -> Result<String, AgentError> {
    if let Some(tok) = &config.join_token {
        let trimmed = tok.trim();
        if !trimmed.is_empty() {
            return Ok(trimmed.to_owned());
        }
    }
    if let Some(path) = &config.join_token_path {
        let raw = Zeroizing::new(read_utf8_file(path)?);
        let trimmed = raw.trim();
        if !trimmed.is_empty() {
            return Ok(trimmed.to_owned());
        }
    }
    Err(AgentError::MissingJoinToken)
}

/// Builds a server-verifying `rustls::ClientConfig` (`cluster_mtls_provider`, TLS 1.3 + PQC KX
/// + `TLS13_AES_256_GCM_SHA384`) for enrollment or Hub HTTP-01 HTTPS fallback.
///
/// # Errors
///
/// Returns [`AgentError::Tls`] if parsing PEM root certificates fails.
pub(crate) fn build_server_auth_client_config(
    custom_ca_pem: Option<&str>,
) -> Result<Arc<ClientConfig>, AgentError> {
    let mut roots = RootCertStore::empty();
    if let Some(pem) = custom_ca_pem {
        add_pem_roots(&mut roots, pem)?;
    } else {
        roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
    }

    let mut cfg = ClientConfig::builder_with_provider(cluster_mtls_provider())
        .with_protocol_versions(&[&rustls::version::TLS13])
        .map_err(|e| AgentError::Tls(format!("TLS protocol version setup failed: {e}")))?
        .with_root_certificates(roots)
        .with_no_client_auth();
    cfg.alpn_protocols = vec![b"http/1.1".to_vec()];
    Ok(Arc::new(cfg))
}

/// Builds an mTLS HTTP/2 `rustls::ClientConfig` (`cluster_mtls_provider`, TLS 1.3 + PQC KX +
/// `TLS13_AES_256_GCM_SHA384`) presenting `node_cert_pem` + `node_key_pem` and verifying the
/// `WatchHub` server against `cluster_ca_pem` (plus optional `extra_ca_pem`).
///
/// # Errors
///
/// Returns [`AgentError::Tls`] if parsing certificates or the private key fails.
pub(crate) fn build_mtls_h2_client_config(
    cluster_ca_pem: &str,
    extra_ca_pem: Option<&str>,
    node_cert_pem: &str,
    node_key_pem: &SecretText,
) -> Result<Arc<ClientConfig>, AgentError> {
    let mut roots = RootCertStore::empty();
    add_pem_roots(&mut roots, cluster_ca_pem)?;
    if let Some(extra) = extra_ca_pem {
        add_pem_roots(&mut roots, extra)?;
    }

    let certs = CertificateDer::pem_slice_iter(node_cert_pem.as_bytes())
        .collect::<Result<Vec<CertificateDer<'static>>, _>>()
        .map_err(|e| AgentError::Tls(format!("invalid node_cert.pem: {e}")))?;
    if certs.is_empty() {
        return Err(AgentError::Tls(
            "node_cert.pem contains no certificates".to_owned(),
        ));
    }

    let key = PrivateKeyDer::from_pem_slice(node_key_pem.as_bytes())
        .map_err(|e| AgentError::Tls(format!("invalid node_key.pem: {e}")))?;

    let mut cfg = ClientConfig::builder_with_provider(cluster_mtls_provider())
        .with_protocol_versions(&[&rustls::version::TLS13])
        .map_err(|e| AgentError::Tls(format!("TLS protocol version setup failed: {e}")))?
        .with_root_certificates(roots)
        .with_client_auth_cert(certs, key)
        .map_err(|e| AgentError::Tls(format!("mTLS client credential setup failed: {e}")))?;
    cfg.alpn_protocols = vec![b"h2".to_vec()];
    Ok(Arc::new(cfg))
}

fn add_pem_roots(roots: &mut RootCertStore, pem: &str) -> Result<(), AgentError> {
    let certs = CertificateDer::pem_slice_iter(pem.as_bytes())
        .collect::<Result<Vec<CertificateDer<'static>>, _>>()
        .map_err(|e| AgentError::Tls(format!("invalid CA certificate PEM: {e}")))?;
    if certs.is_empty() {
        return Err(AgentError::Tls("CA certificate PEM is empty".to_owned()));
    }
    for cert in certs {
        roots
            .add(cert)
            .map_err(|e| AgentError::Tls(format!("failed to add CA root certificate: {e}")))?;
    }
    Ok(())
}

fn read_utf8_file(path: &Path) -> Result<String, AgentError> {
    fs::read_to_string(path).map_err(|source| AgentError::IoPath {
        path: path.to_path_buf(),
        source,
    })
}

/// Atomically writes `data` to `path` via `tmp -> sync_all -> rename`, optionally enforcing `0o600`
/// permissions on Unix.
///
/// # Errors
///
/// Returns [`AgentError`] on I/O, CSPRNG, or permission failure.
pub(crate) fn write_atomic(path: &Path, data: &[u8], mode_0600: bool) -> Result<(), AgentError> {
    write_atomic_with_dir_sync(path, data, mode_0600, true)
}

pub(crate) fn write_atomic_with_dir_sync(
    path: &Path,
    data: &[u8],
    mode_0600: bool,
    sync_dir: bool,
) -> Result<(), AgentError> {
    let parent = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    fs::create_dir_all(parent).map_err(|source| AgentError::IoPath {
        path: parent.to_path_buf(),
        source,
    })?;

    let mut suffix_bytes = [0u8; 8];
    SystemRandom::new()
        .fill(&mut suffix_bytes)
        .map_err(|_| AgentError::Crypto("CSPRNG failure generating temp suffix".to_owned()))?;
    let suffix = bytes_to_hex(&suffix_bytes);
    let file_name = path.file_name().and_then(|n| n.to_str()).unwrap_or("state");
    let tmp_path = parent.join(format!(".{file_name}.tmp.{suffix}"));

    #[cfg(unix)]
    let mut file = {
        use std::os::unix::fs::OpenOptionsExt as _;
        let mode = if mode_0600 { 0o600 } else { 0o644 };
        fs::OpenOptions::new()
            .create_new(true)
            .write(true)
            .mode(mode)
            .open(&tmp_path)
            .map_err(|source| AgentError::IoPath {
                path: tmp_path.clone(),
                source,
            })?
    };
    #[cfg(not(unix))]
    let mut file = fs::OpenOptions::new()
        .create_new(true)
        .write(true)
        .open(&tmp_path)
        .map_err(|source| AgentError::IoPath {
            path: tmp_path.clone(),
            source,
        })?;

    let write_res = (|| -> Result<(), std::io::Error> {
        file.write_all(data)?;
        file.sync_all()?;
        #[cfg(unix)]
        if mode_0600 {
            use std::os::unix::fs::PermissionsExt as _;
            fs::set_permissions(&tmp_path, fs::Permissions::from_mode(0o600))?;
        }
        Ok(())
    })();

    if let Err(source) = write_res {
        let _ = fs::remove_file(&tmp_path);
        return Err(AgentError::IoPath {
            path: tmp_path,
            source,
        });
    }
    drop(file);

    fs::rename(&tmp_path, path).map_err(|source| AgentError::IoPath {
        path: path.to_path_buf(),
        source,
    })?;
    if sync_dir
        && let Some(parent) = path.parent()
        && !parent.as_os_str().is_empty()
    {
        let dir = fs::File::open(parent).map_err(|source| AgentError::IoPath {
            path: parent.to_path_buf(),
            source,
        })?;
        dir.sync_all().map_err(|source| AgentError::IoPath {
            path: parent.to_path_buf(),
            source,
        })?;
    }
    Ok(())
}

pub(crate) fn bytes_to_hex(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(char::from(HEX[usize::from(b >> 4)]));
        out.push(char::from(HEX[usize::from(b & 0x0f)]));
    }
    out
}

#[cfg(test)]
mod tests {
    use std::error::Error;

    use rcgen::{
        BasicConstraints, CertificateParams, DistinguishedName, DnType, ExtendedKeyUsagePurpose,
        IsCa, Issuer, KeyPair, KeyUsagePurpose, PKCS_ML_DSA_65, PKCS_ML_DSA_87, SanType,
        string::Ia5String,
    };
    use rustls::ServerConfig;
    use rustls::crypto::aws_lc_rs as rustls_aws_lc_rs;
    use rustls::server::WebPkiClientVerifier;
    use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
    use tokio::net::TcpListener;
    use tokio_rustls::TlsAcceptor;

    use super::*;

    type TestResult = Result<(), Box<dyn Error + Send + Sync>>;

    struct PqcTestFixtures {
        ca_pem: String,
        hub_certs: Vec<CertificateDer<'static>>,
        hub_key: PrivateKeyDer<'static>,
        node65_cert: String,
        node65_key: SecretText,
        node87_cert: String,
        node87_key: SecretText,
    }

    fn generate_pqc_ca_and_certs() -> Result<PqcTestFixtures, Box<dyn Error + Send + Sync>> {
        let ca_key = KeyPair::generate_for(&PKCS_ML_DSA_87)?;
        let mut ca_params = CertificateParams::default();
        ca_params.distinguished_name = DistinguishedName::new();
        ca_params
            .distinguished_name
            .push(DnType::CommonName, "Nozdormu Test Cluster Root CA");
        ca_params.is_ca = IsCa::Ca(BasicConstraints::Constrained(0));
        ca_params.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
        let ca_cert = ca_params.self_signed(&ca_key)?;
        let ca_pem = ca_cert.pem();
        let issuer = Issuer::new(ca_params, ca_key);

        let hub_key = KeyPair::generate_for(&PKCS_ML_DSA_65)?;
        let mut hub_params = CertificateParams::new(vec!["localhost".to_owned()])?;
        hub_params
            .subject_alt_names
            .push(SanType::IpAddress(IpAddr::from([127, 0, 0, 1])));
        hub_params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];
        let hub_cert = hub_params.signed_by(&hub_key, &issuer)?;
        let hub_certs = CertificateDer::pem_slice_iter(hub_cert.pem().as_bytes())
            .collect::<Result<Vec<_>, _>>()?;
        let hub_key_der = PrivateKeyDer::from_pem_slice(hub_key.serialize_pem().as_bytes())?;

        let node65_key = KeyPair::generate_for(&PKCS_ML_DSA_65)?;
        let mut node65_params = CertificateParams::default();
        node65_params.subject_alt_names = vec![SanType::URI(Ia5String::try_from(
            "urn:nozdormu:node:edge-test-1",
        )?)];
        node65_params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ClientAuth];
        let node65_cert = node65_params.signed_by(&node65_key, &issuer)?;

        let node87_key = KeyPair::generate_for(&PKCS_ML_DSA_87)?;
        let mut node87_params = CertificateParams::default();
        node87_params.subject_alt_names = vec![SanType::URI(Ia5String::try_from(
            "urn:nozdormu:node:edge-test-1",
        )?)];
        node87_params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ClientAuth];
        let node87_cert = node87_params.signed_by(&node87_key, &issuer)?;

        Ok(PqcTestFixtures {
            ca_pem,
            hub_certs,
            hub_key: hub_key_der,
            node65_cert: node65_cert.pem(),
            node65_key: SecretText::new(node65_key.serialize_pem()),
            node87_cert: node87_cert.pem(),
            node87_key: SecretText::new(node87_key.serialize_pem()),
        })
    }

    #[tokio::test]
    async fn mtls_and_server_auth_configs_enforce_pqc_and_load_ml_dsa_certs() -> TestResult {
        let PqcTestFixtures {
            ca_pem,
            hub_certs,
            hub_key,
            node65_cert,
            node65_key,
            node87_cert,
            node87_key,
        } = generate_pqc_ca_and_certs()?;

        // Verify aws_lc_rs::sign::any_supported_type directly loads ML-DSA-65 and ML-DSA-87 keys.
        let key65 = PrivateKeyDer::from_pem_slice(node65_key.as_bytes())?;
        let key87 = PrivateKeyDer::from_pem_slice(node87_key.as_bytes())?;
        let _ = rustls_aws_lc_rs::sign::any_supported_type(&key65)?;
        let _ = rustls_aws_lc_rs::sign::any_supported_type(&key87)?;

        // Build mTLS client configs for both ML-DSA-65 and ML-DSA-87 node identities.
        let client_cfg_65 = build_mtls_h2_client_config(&ca_pem, None, &node65_cert, &node65_key)?;
        let _client_cfg_87 = build_mtls_h2_client_config(&ca_pem, None, &node87_cert, &node87_key)?;
        let _enroll_cfg = build_server_auth_client_config(Some(&ca_pem))?;

        let mut roots = RootCertStore::empty();
        add_pem_roots(&mut roots, &ca_pem)?;
        let verifier =
            WebPkiClientVerifier::builder_with_provider(Arc::new(roots), cluster_mtls_provider())
                .build()?;

        let mut server_cfg = ServerConfig::builder_with_provider(cluster_mtls_provider())
            .with_protocol_versions(&[&rustls::version::TLS13])?
            .with_client_cert_verifier(verifier)
            .with_single_cert(hub_certs.clone(), hub_key.clone_key())?;
        server_cfg.alpn_protocols = vec![b"h2".to_vec()];

        let listener = TcpListener::bind("127.0.0.1:0").await?;
        let addr = listener.local_addr()?;
        let acceptor = TlsAcceptor::from(Arc::new(server_cfg));

        let srv = tokio::spawn(async move {
            let (tcp, _) = listener.accept().await?;
            let mut tls = acceptor.accept(tcp).await?;
            let mut buf = [0u8; 4];
            tls.read_exact(&mut buf).await?;
            tls.write_all(b"pong").await?;
            Ok::<_, Box<dyn Error + Send + Sync>>(buf)
        });

        let connector = TlsConnector::from(client_cfg_65);
        let tcp = TcpStream::connect(addr).await?;
        let mut tls = connector
            .connect(
                ServerName::IpAddress(IpAddr::from([127, 0, 0, 1]).into()),
                tcp,
            )
            .await?;
        tls.write_all(b"ping").await?;
        let mut reply = [0u8; 4];
        tls.read_exact(&mut reply).await?;
        assert_eq!(&reply, b"pong");
        let got = srv.await.map_err(|e| format!("join error: {e}"))??;
        assert_eq!(&got, b"ping");

        // Now verify a classical-only Hub server (X25519 + SECP256R1 only) is rejected by our
        // WatchHub mTLS client config.
        let mut classical_provider = rustls_aws_lc_rs::default_provider();
        classical_provider.kx_groups = vec![
            rustls_aws_lc_rs::kx_group::X25519,
            rustls_aws_lc_rs::kx_group::SECP256R1,
        ];
        let classical_provider = Arc::new(classical_provider);

        let mut roots2 = RootCertStore::empty();
        add_pem_roots(&mut roots2, &ca_pem)?;
        let verifier2 = WebPkiClientVerifier::builder_with_provider(
            Arc::new(roots2),
            Arc::clone(&classical_provider),
        )
        .build()?;
        let mut classical_srv_cfg = ServerConfig::builder_with_provider(classical_provider)
            .with_protocol_versions(&[&rustls::version::TLS13])?
            .with_client_cert_verifier(verifier2)
            .with_single_cert(hub_certs, hub_key)?;
        classical_srv_cfg.alpn_protocols = vec![b"h2".to_vec()];

        let listener2 = TcpListener::bind("127.0.0.1:0").await?;
        let addr2 = listener2.local_addr()?;
        let acceptor2 = TlsAcceptor::from(Arc::new(classical_srv_cfg));
        let srv2 = tokio::spawn(async move {
            let (tcp, _) = listener2.accept().await?;
            let _ = acceptor2.accept(tcp).await;
            Ok::<_, std::io::Error>(())
        });

        let client_cfg_87 = build_mtls_h2_client_config(&ca_pem, None, &node87_cert, &node87_key)?;
        let connector2 = TlsConnector::from(client_cfg_87);
        let tcp2 = TcpStream::connect(addr2).await?;
        let res = connector2
            .connect(
                ServerName::IpAddress(IpAddr::from([127, 0, 0, 1]).into()),
                tcp2,
            )
            .await;
        assert!(res.is_err(), "classical-only Hub server must be rejected");
        let _ = srv2.await;

        Ok(())
    }
}
