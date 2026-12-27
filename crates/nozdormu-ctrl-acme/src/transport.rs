//! Post-quantum `reqwest` + `rustls` implementation of [`lers::core::HttpTransport`].

use std::sync::Arc;

use http::{Request, Response};
use lers::core::{HttpError, HttpTransport, TransportOptions, TrustAnchors};
use nozdormu_proto::tls::provider_for_pqc_strict;
use rustls::client::WebPkiServerVerifier;
use rustls::client::danger::ServerCertVerifier;
use rustls::crypto::CryptoProvider;
use rustls::{ClientConfig, RootCertStore};
use rustls_platform_verifier::Verifier;

/// Upper bound on ACME HTTP response bodies (matches `lers-http`).
const MAX_RESPONSE_BYTES: usize = 1024 * 1024;

/// `reqwest` + `rustls` ACME HTTP transport configured with NozdormuCDN's post-quantum
/// [`CryptoProvider`] (preferring `ML-KEM` / hybrid key exchange, or enforcing PQC-only when
/// `pqc_strict` is enabled), with zero environment variable reads.
#[derive(Clone, Debug)]
pub struct PqcReqwestTransport {
    client: reqwest::Client,
}

impl PqcReqwestTransport {
    /// Builds a [`PqcReqwestTransport`] from `options` and `pqc_strict`.
    ///
    /// When `pqc_strict` is `false`, uses [`nozdormu_proto::tls::pqc_priority_provider()`]; when
    /// `pqc_strict` is `true`, uses [`nozdormu_proto::tls::pqc_strict_provider()`].
    ///
    /// # Errors
    ///
    /// Returns [`HttpError::Tls`] if the trust anchors or TLS configuration are invalid,
    /// [`HttpError::InvalidProxy`] if proxy configuration is unsupported, or
    /// [`HttpError::Transport`] if building the `reqwest::Client` fails.
    pub fn new(options: &TransportOptions, pqc_strict: bool) -> Result<Self, HttpError> {
        let provider = provider_for_pqc_strict(pqc_strict);
        let verifier = server_cert_verifier(&options.trust_anchors, &provider)?;
        let mut tls = ClientConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()?
            .dangerous()
            .with_custom_certificate_verifier(verifier)
            .with_no_client_auth();
        tls.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];

        let builder = reqwest::Client::builder().no_proxy();
        let builder = match &options.proxy {
            Some(proxy) => {
                if proxy.username().is_some() {
                    return Err(HttpError::InvalidProxy {
                        reason: "proxy basic auth credentials cannot be forwarded outside lers-http",
                    });
                }
                let rq_proxy =
                    reqwest::Proxy::all(proxy.url().as_str()).map_err(transport_error)?;
                builder.proxy(rq_proxy)
            }
            None => builder,
        };

        let client = builder
            .tls_backend_preconfigured(tls)
            .user_agent(options.user_agent.as_str())
            .timeout(options.timeout)
            .build()
            .map_err(transport_error)?;

        Ok(Self { client })
    }
}

impl HttpTransport for PqcReqwestTransport {
    async fn send(&self, request: Request<Vec<u8>>) -> Result<Response<Vec<u8>>, HttpError> {
        let request = reqwest::Request::try_from(request).map_err(transport_error)?;
        let mut response = self
            .client
            .execute(request)
            .await
            .map_err(transport_error)?;
        let mut body = Vec::new();
        while let Some(chunk) = response.chunk().await.map_err(transport_error)? {
            if body.len().saturating_add(chunk.len()) > MAX_RESPONSE_BYTES {
                return Err(HttpError::ResponseTooLarge {
                    limit: MAX_RESPONSE_BYTES,
                });
            }
            body.extend_from_slice(&chunk);
        }
        let mut converted = Response::new(body);
        *converted.status_mut() = response.status();
        *converted.headers_mut() = response.headers().clone();
        Ok(converted)
    }
}

fn server_cert_verifier(
    anchors: &TrustAnchors,
    provider: &Arc<CryptoProvider>,
) -> Result<Arc<dyn ServerCertVerifier>, HttpError> {
    match anchors {
        TrustAnchors::Platform => Ok(Arc::new(Verifier::new(Arc::clone(provider))?)),
        TrustAnchors::PlatformWith(roots) => Ok(Arc::new(Verifier::new_with_extra_roots(
            roots.iter().cloned(),
            Arc::clone(provider),
        )?)),
        TrustAnchors::Only(roots) => {
            let mut store = RootCertStore::empty();
            for root in roots {
                store.add(root.clone())?;
            }
            WebPkiServerVerifier::builder_with_provider(Arc::new(store), Arc::clone(provider))
                .build()
                .map_err(|error| HttpError::Tls(rustls::Error::General(error.to_string())))
                .map(|verifier| verifier as Arc<dyn ServerCertVerifier>)
        }
        _ => Err(HttpError::Tls(rustls::Error::General(
            "unsupported trust anchors configuration".to_owned(),
        ))),
    }
}

fn transport_error(error: impl std::error::Error + Send + Sync + 'static) -> HttpError {
    HttpError::Transport(Box::new(error))
}
