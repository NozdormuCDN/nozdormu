//! Control-plane HTTP-01 fallback client querying `nozdormu-ctrl-hub` when an edge node lacks
//! a local `Http01Responder` lease for `/.well-known/acme-challenge/<token>`.

use std::sync::Arc;
use std::time::Duration;

use bytes::Bytes;
use http::header::HOST;
use http::{Method, Request, StatusCode};
use http_body_util::{BodyExt as _, Empty};
use hyper_util::rt::TokioIo;
use nozdormu_edge_proxy::{BoxFuture, Http01FallbackClient};
use rustls::ClientConfig;
use tokio::net::TcpStream;
use tokio_rustls::TlsConnector;

use crate::error::AgentError;
use crate::identity::{ParsedEndpoint, build_server_auth_client_config};

const FALLBACK_TIMEOUT: Duration = Duration::from_secs(3);
const MAX_KEY_AUTH_BYTES: usize = 8192;

/// HTTP/HTTPS client querying `nozdormu-ctrl-hub`'s `/.well-known/acme-challenge/<token>`
/// fallback endpoint.
#[derive(Clone)]
pub struct HubHttp01FallbackClient {
    endpoint: ParsedEndpoint,
    tls_config: Option<Arc<ClientConfig>>,
}

impl std::fmt::Debug for HubHttp01FallbackClient {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("HubHttp01FallbackClient")
            .field("endpoint", &self.endpoint)
            .field("is_tls", &self.tls_config.is_some())
            .finish()
    }
}

impl HubHttp01FallbackClient {
    /// Creates a [`HubHttp01FallbackClient`] targeting `base_url` (`http://...` or `https://...`)
    /// with optional custom root CA PEM for HTTPS endpoints.
    ///
    /// # Errors
    ///
    /// Returns [`AgentError`] if `base_url` or `ca_pem` is invalid.
    pub fn new(base_url: &str, ca_pem: Option<&str>) -> Result<Self, AgentError> {
        let endpoint = ParsedEndpoint::parse(base_url, false)?;
        let tls_config = if endpoint.is_tls {
            Some(build_server_auth_client_config(ca_pem)?)
        } else {
            None
        };
        Ok(Self {
            endpoint,
            tls_config,
        })
    }

    async fn fetch_inner(&self, host: &str, token: &str) -> Option<String> {
        let path = format!("/.well-known/acme-challenge/{token}");
        let req = Request::builder()
            .method(Method::GET)
            .uri(&path)
            .header(
                HOST,
                if host.contains(':') {
                    format!("[{host}]")
                } else {
                    host.to_owned()
                },
            )
            .body(Empty::<Bytes>::new())
            .ok()?;

        let target = self.endpoint.socket_target();
        let tcp = tokio::time::timeout(FALLBACK_TIMEOUT, TcpStream::connect(target))
            .await
            .ok()?
            .ok()?;

        let resp = if let Some(tls_cfg) = &self.tls_config {
            let connector = TlsConnector::from(Arc::clone(tls_cfg));
            let server_name = self.endpoint.server_name().ok()?;
            let tls_stream =
                tokio::time::timeout(FALLBACK_TIMEOUT, connector.connect(server_name, tcp))
                    .await
                    .ok()?
                    .ok()?;
            let (mut sender, conn) =
                hyper::client::conn::http1::handshake(TokioIo::new(tls_stream))
                    .await
                    .ok()?;
            tokio::spawn(async move {
                let _ = conn.await;
            });
            tokio::time::timeout(FALLBACK_TIMEOUT, sender.send_request(req))
                .await
                .ok()?
                .ok()?
        } else {
            let (mut sender, conn) = hyper::client::conn::http1::handshake(TokioIo::new(tcp))
                .await
                .ok()?;
            tokio::spawn(async move {
                let _ = conn.await;
            });
            tokio::time::timeout(FALLBACK_TIMEOUT, sender.send_request(req))
                .await
                .ok()?
                .ok()?
        };

        if resp.status() != StatusCode::OK {
            return None;
        }
        let body = tokio::time::timeout(FALLBACK_TIMEOUT, resp.into_body().collect())
            .await
            .ok()?
            .ok()?
            .to_bytes();
        if body.is_empty() || body.len() > MAX_KEY_AUTH_BYTES {
            return None;
        }
        String::from_utf8(body.to_vec()).ok()
    }
}

impl Http01FallbackClient for HubHttp01FallbackClient {
    fn fetch_key_authorization<'a>(
        &'a self,
        host: &'a str,
        token: &'a str,
    ) -> BoxFuture<'a, Option<String>> {
        Box::pin(async move { self.fetch_inner(host, token).await })
    }
}
