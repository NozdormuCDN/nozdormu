//! Pure-safe-Rust Kubernetes REST + NDJSON Watch client built directly on `hyper 1.13` and
//! `tokio-rustls` (`aws-lc-rs`).

use std::fs;
use std::sync::Arc;
use std::time::{Duration, Instant};

use bytes::Bytes;
use bytes::BytesMut;
use http::header::{ACCEPT, AUTHORIZATION, CONTENT_TYPE, HOST};
use http::{HeaderValue, Method, Request, StatusCode};
use http_body_util::{BodyExt as _, Full};
use hyper::body::Incoming;
use hyper::client::conn::http1;
use hyper_util::rt::TokioIo;
use parking_lot::RwLock;
use rustls::pki_types::pem::PemObject as _;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, ServerName};
use rustls::{ClientConfig, RootCertStore};
use serde::Serialize;
use serde::de::DeserializeOwned;
use tokio::net::TcpStream;
use tokio_rustls::TlsConnector;
use url::Url;
use zeroize::Zeroizing;

use crate::config::{KubeAuthMode, KubeCaSource, KubeClientConfig};
use crate::error::KubeError;
use crate::types::{KubeList, KubeStatusObject, WatchEvent};

const MAX_WATCH_LINE_BYTES: usize = 32 * 1024 * 1024;

#[derive(Debug)]
struct CachedToken {
    value: String,
    loaded_at: Instant,
}

struct CachedTls {
    connector: TlsConnector,
    loaded_at: Instant,
}

struct ClientInner {
    base_url: Url,
    host_header: String,
    connect_addr: String,
    is_https: bool,
    auth: KubeAuthMode,
    ca_source: KubeCaSource,
    default_namespace: String,
    request_timeout: Duration,
    cached_token: RwLock<Option<CachedToken>>,
    cached_tls: RwLock<Option<CachedTls>>,
}

/// Thread-safe, cloneable Kubernetes `APIServer` REST and streaming Watch client.
#[derive(Clone)]
pub struct KubeClient {
    inner: Arc<ClientInner>,
}

impl std::fmt::Debug for KubeClient {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("KubeClient")
            .field("base_url", &self.inner.base_url.as_str())
            .field("default_namespace", &self.inner.default_namespace)
            .finish_non_exhaustive()
    }
}

impl KubeClient {
    /// Creates a new [`KubeClient`] from `config`, validating the server URL and initial TLS/auth
    /// parameters eagerly.
    ///
    /// # Errors
    ///
    /// Returns [`KubeError::Config`] or [`KubeError::Tls`] if the URL or TLS settings are invalid.
    pub fn new(config: KubeClientConfig) -> Result<Self, KubeError> {
        let base_url = Url::parse(config.server_url.trim())
            .map_err(|err| KubeError::Config(format!("invalid server_url: {err}")))?;
        let is_https = match base_url.scheme() {
            "https" => true,
            "http" => false,
            other => {
                return Err(KubeError::Config(format!(
                    "unsupported kubernetes scheme `{other}`"
                )));
            }
        };
        let host = base_url
            .host_str()
            .ok_or_else(|| KubeError::Config("server_url missing host".to_owned()))?;
        let default_port = if is_https { 443 } else { 80 };
        let port = base_url.port().unwrap_or(default_port);
        let connect_addr = if host.contains(':') && !host.starts_with('[') {
            format!("[{host}]:{port}")
        } else {
            format!("{host}:{port}")
        };
        let host_header = if base_url.port().is_some() {
            connect_addr.clone()
        } else {
            host.to_owned()
        };

        let cached_tls = if is_https {
            let connector = build_tls_connector(&config.ca_source, &config.auth)?;
            Some(CachedTls {
                connector,
                loaded_at: Instant::now(),
            })
        } else {
            None
        };

        Ok(Self {
            inner: Arc::new(ClientInner {
                base_url,
                host_header,
                connect_addr,
                is_https,
                auth: config.auth,
                ca_source: config.ca_source,
                default_namespace: config.default_namespace,
                request_timeout: config.request_timeout,
                cached_token: RwLock::new(None),
                cached_tls: RwLock::new(cached_tls),
            }),
        })
    }

    /// Returns the configured default namespace.
    #[must_use]
    pub fn default_namespace(&self) -> &str {
        &self.inner.default_namespace
    }

    /// Lists resources at `path` (e.g. `"/api/v1/services"`).
    ///
    /// # Errors
    ///
    /// Returns [`KubeError`] on transport, auth, API status, or JSON parse failures.
    pub async fn list<T: DeserializeOwned>(&self, path: &str) -> Result<KubeList<T>, KubeError> {
        self.get_json(path).await
    }

    /// Fetches and deserializes a JSON resource at `path`.
    ///
    /// # Errors
    ///
    /// Returns [`KubeError`] on transport, auth, API status, or JSON parse failures.
    pub async fn get_json<T: DeserializeOwned>(&self, path: &str) -> Result<T, KubeError> {
        let resp = self
            .send_unary(Method::GET, path, None, "application/json")
            .await?;
        Ok(serde_json::from_slice(&resp)?)
    }

    /// Sends a `POST` creating a new Kubernetes resource at `collection_path`.
    ///
    /// # Errors
    ///
    /// Returns [`KubeError`] on transport, auth, API status, or JSON failures.
    pub async fn create_json<B: Serialize, T: DeserializeOwned>(
        &self,
        collection_path: &str,
        body: &B,
    ) -> Result<T, KubeError> {
        let bytes = serde_json::to_vec(body)?;
        let resp = self
            .send_unary(
                Method::POST,
                collection_path,
                Some(Bytes::from(bytes)),
                "application/json",
            )
            .await?;
        Ok(serde_json::from_slice(&resp)?)
    }

    /// Sends a `PUT` replacing an existing Kubernetes resource at `path`.
    ///
    /// # Errors
    ///
    /// Returns [`KubeError`] on transport, auth, conflict (`409`), API status, or JSON failures.
    pub async fn replace_json<B: Serialize, T: DeserializeOwned>(
        &self,
        path: &str,
        body: &B,
    ) -> Result<T, KubeError> {
        let bytes = serde_json::to_vec(body)?;
        let resp = self
            .send_unary(
                Method::PUT,
                path,
                Some(Bytes::from(bytes)),
                "application/json",
            )
            .await?;
        Ok(serde_json::from_slice(&resp)?)
    }

    /// Sends a JSON Merge Patch (`application/merge-patch+json`) to `path`.
    ///
    /// # Errors
    ///
    /// Returns [`KubeError`] on transport, auth, API status, or JSON failures.
    pub async fn patch_merge<B: Serialize, T: DeserializeOwned>(
        &self,
        path: &str,
        body: &B,
    ) -> Result<T, KubeError> {
        let bytes = serde_json::to_vec(body)?;
        let resp = self
            .send_unary(
                Method::PATCH,
                path,
                Some(Bytes::from(bytes)),
                "application/merge-patch+json",
            )
            .await?;
        Ok(serde_json::from_slice(&resp)?)
    }

    /// Sends a JSON Merge Patch to `<resource_path>/status`.
    ///
    /// # Errors
    ///
    /// Returns [`KubeError`] on transport, auth, API status, or JSON failures.
    pub async fn patch_status_merge<B: Serialize>(
        &self,
        resource_path: &str,
        body: &B,
    ) -> Result<(), KubeError> {
        let status_path = format!("{}/status", resource_path.trim_end_matches('/'));
        let bytes = serde_json::to_vec(body)?;
        let _ = self
            .send_unary(
                Method::PATCH,
                &status_path,
                Some(Bytes::from(bytes)),
                "application/merge-patch+json",
            )
            .await?;
        Ok(())
    }

    /// Deletes a resource at `path`.
    ///
    /// # Errors
    ///
    /// Returns [`KubeError`] on transport, auth, or non-2xx status.
    pub async fn delete(&self, path: &str) -> Result<(), KubeError> {
        self.send_unary(Method::DELETE, path, None, "application/json")
            .await?;
        Ok(())
    }

    #[doc = "Delete exactly the version previously read by this controller."]
    #[doc = "# Errors"]
    #[doc = "Missing preconditions and changes to either the UID or resource version reject deletion."]
    pub async fn delete_version(
        &self,
        path: &str,
        uid: &str,
        resource_version: &str,
    ) -> Result<(), KubeError> {
        if uid.is_empty() || resource_version.is_empty() {
            return Err(KubeError::Config("missing deletion preconditions".into()));
        }
        let body = serde_json::to_vec(&serde_json::json!({
            "apiVersion":"v1", "kind":"DeleteOptions",
            "preconditions": {"uid":uid,"resourceVersion":resource_version}
        }))?;
        self.send_unary(
            Method::DELETE,
            path,
            Some(Bytes::from(body)),
            "application/json",
        )
        .await?;
        Ok(())
    }

    /// Opens a streaming NDJSON Watch request with `allowWatchBookmarks=true`.
    ///
    /// # Errors
    ///
    /// Returns [`KubeError::Gone410`] when the server rejects `resource_version` with `410 Gone`,
    /// or other [`KubeError`] variants on transport/auth/TLS failure.
    pub async fn watch_stream(
        &self,
        path: &str,
        resource_version: &str,
    ) -> Result<WatchStream, KubeError> {
        let sep = if path.contains('?') { '&' } else { '?' };
        let watch_path = if resource_version.is_empty() {
            format!("{path}{sep}watch=true&allowWatchBookmarks=true")
        } else {
            format!(
                "{path}{sep}watch=true&allowWatchBookmarks=true&resourceVersion={resource_version}"
            )
        };
        let resp = self
            .send_raw(Method::GET, &watch_path, None, "application/json")
            .await?;
        let status = resp.status();
        if status == StatusCode::GONE {
            return Err(KubeError::Gone410);
        }
        if !status.is_success() {
            let body = resp
                .into_body()
                .collect()
                .await
                .map_err(|err| KubeError::Http(err.to_string()))?
                .to_bytes();
            return Err(parse_api_status(status.as_u16(), &body));
        }
        Ok(WatchStream {
            body: resp.into_body(),
            buf: BytesMut::with_capacity(8192),
        })
    }

    async fn send_unary(
        &self,
        method: Method,
        path: &str,
        body: Option<Bytes>,
        content_type: &str,
    ) -> Result<Bytes, KubeError> {
        let timeout = self.inner.request_timeout;
        let resp = tokio::time::timeout(timeout, self.send_raw(method, path, body, content_type))
            .await
            .map_err(|_| KubeError::Http("request timed out".to_owned()))??;
        let status = resp.status();
        let bytes = tokio::time::timeout(timeout, resp.into_body().collect())
            .await
            .map_err(|_| KubeError::Http("response body timed out".to_owned()))?
            .map_err(|err| KubeError::Http(err.to_string()))?
            .to_bytes();
        if status == StatusCode::GONE {
            return Err(KubeError::Gone410);
        }
        if !status.is_success() {
            return Err(parse_api_status(status.as_u16(), &bytes));
        }
        Ok(bytes)
    }

    async fn send_raw(
        &self,
        method: Method,
        path: &str,
        body: Option<Bytes>,
        content_type: &str,
    ) -> Result<http::Response<Incoming>, KubeError> {
        let mut req_builder = Request::builder()
            .method(method)
            .uri(path)
            .header(HOST, &self.inner.host_header)
            .header(ACCEPT, "application/json");
        if let Some(token) = self.current_bearer_token()? {
            let hdr = HeaderValue::from_str(&format!("Bearer {token}"))
                .map_err(|err| KubeError::Auth(format!("invalid bearer token header: {err}")))?;
            req_builder = req_builder.header(AUTHORIZATION, hdr);
        }
        if body.is_some() {
            req_builder = req_builder.header(CONTENT_TYPE, content_type);
        }
        let req = req_builder
            .body(Full::new(body.unwrap_or_default()))
            .map_err(|err| KubeError::Http(err.to_string()))?;

        let tcp = TcpStream::connect(&self.inner.connect_addr).await?;
        let _ = tcp.set_nodelay(true);

        if self.inner.is_https {
            let connector = self.current_tls_connector()?;
            let host = self
                .inner
                .base_url
                .host_str()
                .ok_or_else(|| KubeError::Config("missing host".to_owned()))?;
            let server_name = parse_server_name(host)?;
            let tls = connector
                .connect(server_name, tcp)
                .await
                .map_err(|err| KubeError::Tls(err.to_string()))?;
            let (mut sender, conn) = http1::handshake(TokioIo::new(tls))
                .await
                .map_err(|err| KubeError::Http(err.to_string()))?;
            tokio::spawn(async move {
                let _ = conn.await;
            });
            sender
                .send_request(req)
                .await
                .map_err(|err| KubeError::Http(err.to_string()))
        } else {
            let (mut sender, conn) = http1::handshake(TokioIo::new(tcp))
                .await
                .map_err(|err| KubeError::Http(err.to_string()))?;
            tokio::spawn(async move {
                let _ = conn.await;
            });
            sender
                .send_request(req)
                .await
                .map_err(|err| KubeError::Http(err.to_string()))
        }
    }

    fn current_bearer_token(&self) -> Result<Option<String>, KubeError> {
        match &self.inner.auth {
            KubeAuthMode::None | KubeAuthMode::ClientCert { .. } => Ok(None),
            KubeAuthMode::BearerToken(t) => Ok(Some(t.clone())),
            KubeAuthMode::TokenFile {
                path,
                reload_interval,
            } => {
                if let Some(cached) = self.inner.cached_token.read().as_ref()
                    && cached.loaded_at.elapsed() < *reload_interval
                {
                    return Ok(Some(cached.value.clone()));
                }
                let content = fs::read_to_string(path).map_err(|err| {
                    KubeError::Auth(format!(
                        "failed to read ServiceAccount token {}: {err}",
                        path.display()
                    ))
                })?;
                let token = content.trim().to_owned();
                *self.inner.cached_token.write() = Some(CachedToken {
                    value: token.clone(),
                    loaded_at: Instant::now(),
                });
                Ok(Some(token))
            }
        }
    }

    fn current_tls_connector(&self) -> Result<TlsConnector, KubeError> {
        let reload_interval = match &self.inner.ca_source {
            KubeCaSource::File {
                reload_interval, ..
            } => Some(*reload_interval),
            _ => None,
        };
        if let Some(cached) = self.inner.cached_tls.read().as_ref()
            && reload_interval.is_none_or(|iv| cached.loaded_at.elapsed() < iv)
        {
            return Ok(cached.connector.clone());
        }
        let connector = build_tls_connector(&self.inner.ca_source, &self.inner.auth)?;
        *self.inner.cached_tls.write() = Some(CachedTls {
            connector: connector.clone(),
            loaded_at: Instant::now(),
        });
        Ok(connector)
    }
}

/// Streaming NDJSON Watch response reader.
pub struct WatchStream {
    body: Incoming,
    buf: BytesMut,
}

impl std::fmt::Debug for WatchStream {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("WatchStream")
            .field("buffered_bytes", &self.buf.len())
            .finish_non_exhaustive()
    }
}

impl WatchStream {
    /// Reads the next NDJSON [`WatchEvent`] from the stream.
    ///
    /// Returns `Ok(None)` on clean EOF, or `Err(KubeError::Gone410)` when the `APIServer` emits an
    /// `ERROR` event with `code == 410` or `reason == "Expired"`.
    ///
    /// # Errors
    ///
    /// Returns [`KubeError`] on stream, JSON, oversized-line, or `410 Gone` failures.
    pub async fn next_event(&mut self) -> Result<Option<WatchEvent<serde_json::Value>>, KubeError> {
        loop {
            if let Some(nl_pos) = self.buf.iter().position(|&b| b == b'\n') {
                let line = self.buf.split_to(nl_pos + 1);
                let trimmed = line.trim_ascii();
                if trimmed.is_empty() {
                    continue;
                }
                let ev: WatchEvent<serde_json::Value> = serde_json::from_slice(trimmed)?;
                if ev.kind == "ERROR" {
                    let st: KubeStatusObject =
                        serde_json::from_value(ev.object.clone()).unwrap_or_default();
                    if st.code == 410 || st.reason == "Expired" {
                        return Err(KubeError::Gone410);
                    }
                    return Err(KubeError::ApiStatus {
                        status: st.code,
                        reason: st.reason,
                        message: st.message,
                    });
                }
                return Ok(Some(ev));
            }
            if self.buf.len() > MAX_WATCH_LINE_BYTES {
                return Err(KubeError::Http(
                    "watch event line exceeded 32 MiB limit".to_owned(),
                ));
            }
            match self.body.frame().await {
                Some(Ok(frame)) => {
                    if let Ok(data) = frame.into_data() {
                        self.buf.extend_from_slice(&data);
                    }
                }
                Some(Err(err)) => return Err(KubeError::Http(err.to_string())),
                None => {
                    if !self.buf.trim_ascii().is_empty() {
                        let line = self.buf.split();
                        let ev: WatchEvent<serde_json::Value> =
                            serde_json::from_slice(line.trim_ascii())?;
                        if ev.kind == "ERROR" {
                            let st: KubeStatusObject =
                                serde_json::from_value(ev.object).unwrap_or_default();
                            if st.code == 410 || st.reason == "Expired" {
                                return Err(KubeError::Gone410);
                            }
                            return Err(KubeError::ApiStatus {
                                status: st.code,
                                reason: st.reason,
                                message: st.message,
                            });
                        }
                        return Ok(Some(ev));
                    }
                    return Ok(None);
                }
            }
        }
    }
}

fn parse_api_status(status: u16, body: &[u8]) -> KubeError {
    if let Ok(st) = serde_json::from_slice::<KubeStatusObject>(body)
        && (!st.reason.is_empty() || !st.message.is_empty())
    {
        if status == 410 || st.code == 410 || st.reason == "Expired" {
            return KubeError::Gone410;
        }
        return KubeError::ApiStatus {
            status: if st.code != 0 { st.code } else { status },
            reason: st.reason,
            message: st.message,
        };
    }
    let msg = String::from_utf8_lossy(body).into_owned();
    KubeError::ApiStatus {
        status,
        reason: String::new(),
        message: msg,
    }
}

fn parse_server_name(host: &str) -> Result<ServerName<'static>, KubeError> {
    if let Ok(ip) = host.parse::<std::net::IpAddr>() {
        return Ok(ServerName::IpAddress(ip.into()));
    }
    ServerName::try_from(host.to_owned())
        .map_err(|_| KubeError::Tls(format!("invalid TLS server name `{host}`")))
}

fn build_tls_connector(
    ca_source: &KubeCaSource,
    auth: &KubeAuthMode,
) -> Result<TlsConnector, KubeError> {
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let base_builder = ClientConfig::builder_with_provider(Arc::clone(&provider))
        .with_safe_default_protocol_versions()
        .map_err(|err| KubeError::Tls(err.to_string()))?;

    let wants_auth_builder = match ca_source {
        KubeCaSource::InsecureSkipVerify => base_builder
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(SkipVerify)),
        KubeCaSource::WebPkiRoots => {
            let mut roots = RootCertStore::empty();
            roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
            base_builder.with_root_certificates(roots)
        }
        KubeCaSource::InlinePem(pem) => {
            let roots = parse_ca_roots(pem)?;
            base_builder.with_root_certificates(roots)
        }
        KubeCaSource::File { path, .. } => {
            let pem = fs::read_to_string(path).map_err(|err| {
                KubeError::Tls(format!("failed to read CA file {}: {err}", path.display()))
            })?;
            let roots = parse_ca_roots(&pem)?;
            base_builder.with_root_certificates(roots)
        }
    };

    let client_cfg = match auth {
        KubeAuthMode::ClientCert { cert_pem, key_pem } => {
            let certs: Vec<CertificateDer<'static>> =
                CertificateDer::pem_slice_iter(cert_pem.as_bytes())
                    .collect::<Result<Vec<_>, _>>()
                    .map_err(|err| KubeError::Tls(format!("invalid client cert PEM: {err}")))?;
            let key = Zeroizing::new(
                PrivateKeyDer::from_pem_slice(key_pem.as_bytes())
                    .map_err(|err| KubeError::Tls(format!("invalid client key PEM: {err}")))?,
            );
            wants_auth_builder
                .with_client_auth_cert(certs, key.clone_key())
                .map_err(|err| KubeError::Tls(err.to_string()))?
        }
        _ => wants_auth_builder.with_no_client_auth(),
    };

    Ok(TlsConnector::from(Arc::new(client_cfg)))
}

fn parse_ca_roots(pem: &str) -> Result<RootCertStore, KubeError> {
    let certs: Vec<CertificateDer<'static>> = CertificateDer::pem_slice_iter(pem.as_bytes())
        .collect::<Result<Vec<_>, _>>()
        .map_err(|err| KubeError::Tls(format!("invalid CA PEM: {err}")))?;
    if certs.is_empty() {
        return Err(KubeError::Tls("CA PEM bundle is empty".to_owned()));
    }
    let mut roots = RootCertStore::empty();
    for cert in certs {
        roots
            .add(cert)
            .map_err(|err| KubeError::Tls(format!("failed to add CA cert: {err}")))?;
    }
    Ok(roots)
}

#[derive(Debug)]
struct SkipVerify;

impl rustls::client::danger::ServerCertVerifier for SkipVerify {
    fn verify_server_cert(
        &self,
        _end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: rustls_pki_types::UnixTime,
    ) -> Result<rustls::client::danger::ServerCertVerified, rustls::Error> {
        Ok(rustls::client::danger::ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        Ok(rustls::client::danger::HandshakeSignatureValid::assertion())
    }

    fn verify_tls13_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        Ok(rustls::client::danger::HandshakeSignatureValid::assertion())
    }

    fn supported_verify_schemes(&self) -> Vec<rustls::SignatureScheme> {
        rustls::crypto::aws_lc_rs::default_provider()
            .signature_verification_algorithms
            .supported_schemes()
    }
}
