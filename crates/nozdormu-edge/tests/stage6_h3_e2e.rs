//! Stage 6 end-to-end integration tests:
//! - `Alt-Svc: h3=":<port>"; ma=86400` header injection on H1/H2 HTTPS responses & preservation
//! - Native UDP HTTP/3 (`quinn` `rustls-aws-lc-rs` + `h3` + `h3-quinn`) through `ProxyPipeline`
//! - Origin MISS -> Cache HIT (`X-Cache: HIT`), `dredge` rule rewrite, Gzip/Brotli compression,
//!   and `SniCertRouter` hot-reloaded cert reflected on new QUIC handshakes
//! - `zephrys` WAF 403 block + OCSF (`class_uid: 4002`) audit event vs exempt site pass, plus
//!   Prometheus `/metrics` and JSON-lines Access Log recording `HTTP/3`
//! - Graceful Drain closing H3 cleanly without panics (draining in-flight H3 requests)
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::too_many_lines,
    clippy::similar_names
)]

use std::convert::Infallible;
use std::io::Read as _;
use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use brotli::Decompressor;
use bytes::{Buf as _, Bytes};
use flate2::read::GzDecoder;
use http::header::{
    ACCEPT_ENCODING, ALT_SVC, CACHE_CONTROL, CONTENT_ENCODING, CONTENT_LENGTH, CONTENT_TYPE, HOST,
};
use http::{Method, Request, Response, StatusCode};
use http_body_util::{BodyExt as _, Empty, Full};
use hyper::body::Incoming;
use hyper::client::conn::{http1, http2};
use hyper::service::service_fn;
use hyper_util::rt::{TokioExecutor, TokioIo};
use hyper_util::server::conn::auto;
use nozdormu_edge::{
    AdminConfig, EdgeAccessLogConfig, EdgeConfig, EdgeMode, EdgeRuntime, ListenersConfig,
    StandaloneCacheConfig, StandaloneCertConfig, StandaloneHealthCheckConfig, StandaloneLbPolicy,
    StandaloneSiteCachePolicy, StandaloneSiteConfig, StandaloneSiteGovernanceConfig,
    StandaloneUpstreamConfig, StandaloneWafProfileConfig, TlsConfig, UpstreamEndpointConfig,
};
use nozdormu_edge_cache::X_CACHE_HEADER;
use nozdormu_edge_tls::certified_key_from_pem_strs;
use nozdormu_edge_waf::{MemoryWafAuditSink, WafAuditSink, compute_bundle_sha256};
use nozdormu_proto::tls::{CLASSICAL_KX_GROUPS, pqc_priority_provider};
use nozdormu_proto::{
    CompressionConfig, EdgeRuleAction, EdgeRuleConfig, SiteWafBinding, WafMode, WafProfileId,
};
use rustls::ClientConfig;
use rustls::pki_types::pem::PemObject as _;
use rustls::pki_types::{CertificateDer, ServerName};
use tempfile::TempDir;
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::Notify;
use tokio_rustls::TlsConnector;

#[derive(Debug)]
struct CaptureServerCertVerifier {
    seen: std::sync::Mutex<Vec<CertificateDer<'static>>>,
    classical_only_schemes: bool,
}

impl CaptureServerCertVerifier {
    fn new() -> Self {
        Self {
            seen: std::sync::Mutex::new(Vec::new()),
            classical_only_schemes: false,
        }
    }

    fn classical_only() -> Self {
        Self {
            seen: std::sync::Mutex::new(Vec::new()),
            classical_only_schemes: true,
        }
    }

    fn last_cert(&self) -> Option<CertificateDer<'static>> {
        self.seen.lock().unwrap().last().cloned()
    }
}

impl rustls::client::danger::ServerCertVerifier for CaptureServerCertVerifier {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: rustls_pki_types::UnixTime,
    ) -> Result<rustls::client::danger::ServerCertVerified, rustls::Error> {
        self.seen
            .lock()
            .unwrap()
            .push(end_entity.clone().into_owned());
        Ok(rustls::client::danger::ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls12_signature(
            message,
            cert,
            dss,
            &pqc_priority_provider().signature_verification_algorithms,
        )
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls13_signature(
            message,
            cert,
            dss,
            &pqc_priority_provider().signature_verification_algorithms,
        )
    }

    fn supported_verify_schemes(&self) -> Vec<rustls::SignatureScheme> {
        let schemes = pqc_priority_provider()
            .signature_verification_algorithms
            .supported_schemes();
        if self.classical_only_schemes {
            schemes
                .into_iter()
                .filter(|s| {
                    !matches!(
                        s,
                        rustls::SignatureScheme::ML_DSA_44
                            | rustls::SignatureScheme::ML_DSA_65
                            | rustls::SignatureScheme::ML_DSA_87
                    )
                })
                .collect()
        } else {
            schemes
        }
    }
}

fn gen_cert(san: &str) -> (String, String, CertificateDer<'static>) {
    let rcgen::CertifiedKey { cert, signing_key } =
        rcgen::generate_simple_self_signed(vec![san.to_owned()]).unwrap();
    let pem = cert.pem();
    let der = CertificateDer::pem_slice_iter(pem.as_bytes())
        .next()
        .unwrap()
        .unwrap();
    (pem, signing_key.serialize_pem(), der)
}

fn gen_mldsa65_cert(san: &str) -> (String, String, CertificateDer<'static>) {
    let key = rcgen::KeyPair::generate_for(&rcgen::PKCS_ML_DSA_65).unwrap();
    let cert = rcgen::CertificateParams::new(vec![san.to_owned()])
        .unwrap()
        .self_signed(&key)
        .unwrap();
    let pem = cert.pem();
    let der = CertificateDer::pem_slice_iter(pem.as_bytes())
        .next()
        .unwrap()
        .unwrap();
    (pem, key.serialize_pem(), der)
}

fn tls_client_config(
    alpn: Vec<Vec<u8>>,
    verifier: Arc<CaptureServerCertVerifier>,
) -> Arc<ClientConfig> {
    let mut cfg = ClientConfig::builder_with_provider(pqc_priority_provider())
        .with_safe_default_protocol_versions()
        .unwrap()
        .dangerous()
        .with_custom_certificate_verifier(verifier)
        .with_no_client_auth();
    cfg.alpn_protocols = alpn;
    Arc::new(cfg)
}

fn make_h3_client_endpoint(verifier: Arc<CaptureServerCertVerifier>) -> quinn::Endpoint {
    make_h3_client_endpoint_with_provider(verifier, pqc_priority_provider())
}

fn make_h3_client_endpoint_with_provider(
    verifier: Arc<CaptureServerCertVerifier>,
    provider: Arc<rustls::crypto::CryptoProvider>,
) -> quinn::Endpoint {
    let mut tls_cfg = rustls::ClientConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])
        .unwrap()
        .dangerous()
        .with_custom_certificate_verifier(verifier)
        .with_no_client_auth();
    tls_cfg.alpn_protocols = vec![b"h3".to_vec()];
    tls_cfg.resumption = rustls::client::Resumption::disabled();

    let quic_crypto = quinn::crypto::rustls::QuicClientConfig::try_from(tls_cfg).unwrap();
    let client_cfg = quinn::ClientConfig::new(Arc::new(quic_crypto));

    let mut endpoint = quinn::Endpoint::client(SocketAddr::from(([127, 0, 0, 1], 0))).unwrap();
    endpoint.set_default_client_config(client_cfg);
    endpoint
}

async fn send_h1_tls(
    addr: SocketAddr,
    sni: &str,
    req: Request<Empty<Bytes>>,
) -> (StatusCode, http::HeaderMap, Bytes) {
    let verifier = Arc::new(CaptureServerCertVerifier::new());
    let connector = TlsConnector::from(tls_client_config(vec![b"http/1.1".to_vec()], verifier));
    let tcp = TcpStream::connect(addr).await.unwrap();
    let tls = connector
        .connect(ServerName::try_from(sni.to_owned()).unwrap(), tcp)
        .await
        .unwrap();
    let (mut sender, conn) = http1::handshake(TokioIo::new(tls)).await.unwrap();
    tokio::spawn(async move {
        let _ = conn.await;
    });
    let resp = sender.send_request(req).await.unwrap();
    let status = resp.status();
    let headers = resp.headers().clone();
    let body = resp.into_body().collect().await.unwrap().to_bytes();
    (status, headers, body)
}

async fn send_h2_tls(
    addr: SocketAddr,
    sni: &str,
    req: Request<Empty<Bytes>>,
) -> (StatusCode, http::HeaderMap, Bytes) {
    let verifier = Arc::new(CaptureServerCertVerifier::new());
    let connector = TlsConnector::from(tls_client_config(vec![b"h2".to_vec()], verifier));
    let tcp = TcpStream::connect(addr).await.unwrap();
    let tls = connector
        .connect(ServerName::try_from(sni.to_owned()).unwrap(), tcp)
        .await
        .unwrap();
    let (mut sender, conn) = http2::handshake(TokioExecutor::new(), TokioIo::new(tls))
        .await
        .unwrap();
    tokio::spawn(async move {
        let _ = conn.await;
    });
    let resp = sender.send_request(req).await.unwrap();
    let status = resp.status();
    let headers = resp.headers().clone();
    let body = resp.into_body().collect().await.unwrap().to_bytes();
    (status, headers, body)
}

async fn send_h1_plain(
    addr: SocketAddr,
    req: Request<Empty<Bytes>>,
) -> (StatusCode, http::HeaderMap, Bytes) {
    let tcp = TcpStream::connect(addr).await.unwrap();
    let (mut sender, conn) = http1::handshake(TokioIo::new(tcp)).await.unwrap();
    tokio::spawn(async move {
        let _ = conn.await;
    });
    let resp = sender.send_request(req).await.unwrap();
    let status = resp.status();
    let headers = resp.headers().clone();
    let body = resp.into_body().collect().await.unwrap().to_bytes();
    (status, headers, body)
}

async fn send_h3_get(
    send_req: &mut h3::client::SendRequest<h3_quinn::OpenStreams, Bytes>,
    req: Request<()>,
) -> (StatusCode, http::HeaderMap, Bytes) {
    let mut stream = send_req.send_request(req).await.unwrap();
    stream.finish().await.unwrap();
    let resp = stream.recv_response().await.unwrap();
    let status = resp.status();
    let headers = resp.headers().clone();
    let mut body = Vec::new();
    while let Some(mut chunk) = stream.recv_data().await.unwrap() {
        body.extend_from_slice(&chunk.copy_to_bytes(chunk.remaining()));
    }
    (status, headers, Bytes::from(body))
}

async fn spawn_stage6_origin(slow_notify: Arc<Notify>) -> (SocketAddr, Arc<AtomicUsize>) {
    let hits = Arc::new(AtomicUsize::new(0));
    let hits_srv = Arc::clone(&hits);
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();

    tokio::spawn(async move {
        let server = auto::Builder::new(TokioExecutor::new());
        while let Ok((stream, _)) = listener.accept().await {
            let hits = Arc::clone(&hits_srv);
            let slow_notify = Arc::clone(&slow_notify);
            let server = server.clone();
            tokio::spawn(async move {
                let svc = service_fn(move |req: Request<Incoming>| {
                    let hits = Arc::clone(&hits);
                    let slow_notify = Arc::clone(&slow_notify);
                    async move {
                        let n = hits.fetch_add(1, Ordering::SeqCst) + 1;
                        let path = req.uri().path().to_owned();
                        let query = req.uri().query().unwrap_or("").to_owned();

                        match path.as_str() {
                            "/upstream-alt-svc" => Ok::<_, Infallible>(
                                Response::builder()
                                    .status(StatusCode::OK)
                                    .header(CONTENT_TYPE, "text/plain")
                                    .header(CACHE_CONTROL, "no-store")
                                    .header(ALT_SVC, "h3=\":443\"; ma=3600")
                                    .body(
                                        Full::new(Bytes::from_static(b"preserved"))
                                            .map_err(|e| match e {})
                                            .boxed(),
                                    )
                                    .unwrap(),
                            ),
                            "/big-text" => {
                                let payload = "NozdormuCDN-HTTP3-Compression-Payload-".repeat(40);
                                Ok::<_, Infallible>(
                                    Response::builder()
                                        .status(StatusCode::OK)
                                        .header(CONTENT_TYPE, "text/plain; charset=utf-8")
                                        .header(CONTENT_LENGTH, payload.len())
                                        .header(CACHE_CONTROL, "no-store")
                                        .body(
                                            Full::new(Bytes::from(payload))
                                                .map_err(|e| match e {})
                                                .boxed(),
                                        )
                                        .unwrap(),
                                )
                            }
                            "/slow-drain" => {
                                slow_notify.notify_one();
                                tokio::time::sleep(Duration::from_millis(120)).await;
                                Ok::<_, Infallible>(
                                    Response::builder()
                                        .status(StatusCode::OK)
                                        .header(CONTENT_TYPE, "text/plain")
                                        .header(CACHE_CONTROL, "no-store")
                                        .body(
                                            Full::new(Bytes::from_static(b"drained-ok"))
                                                .map_err(|e| match e {})
                                                .boxed(),
                                        )
                                        .unwrap(),
                                )
                            }
                            _ => {
                                let body = format!("origin:{n}:{path}?{query}");
                                Ok::<_, Infallible>(
                                    Response::builder()
                                        .status(StatusCode::OK)
                                        .header(CONTENT_TYPE, "text/plain")
                                        .header(CACHE_CONTROL, "public, max-age=60")
                                        .body(
                                            Full::new(Bytes::from(body))
                                                .map_err(|e| match e {})
                                                .boxed(),
                                        )
                                        .unwrap(),
                                )
                            }
                        }
                    }
                });
                let _ = server.serve_connection(TokioIo::new(stream), svc).await;
            });
        }
    });

    (addr, hits)
}

#[tokio::test]
async fn stage6_h3_alt_svc_cache_rules_compression_waf_metrics_logs_and_drain() {
    let slow_notify = Arc::new(Notify::new());
    let (origin_addr, origin_hits) = spawn_stage6_origin(Arc::clone(&slow_notify)).await;

    let tmp = TempDir::new().unwrap();
    let access_log_path = tmp.path().join("edge-h3-access.log");

    let (pem1, key1, der1) = gen_cert("h3.example.com");
    let (pem2, key2, der2) = gen_cert("h3.example.com");
    let (exempt_pem, exempt_key, _) = gen_cert("exempt.example.com");
    let cert2 = certified_key_from_pem_strs(&pem2, &key2).unwrap();

    let waf_directives = r#"
SecRuleEngine On
SecRule REQUEST_URI "@contains /admin/sql" "id:6001,phase:1,deny,status:403,log,msg:'H3 SQL block'"
"#;
    let waf_bundle = vec![("/waf.conf".to_owned(), waf_directives.as_bytes().to_vec())];
    let waf_sha = compute_bundle_sha256(&waf_bundle);
    let waf_sink = Arc::new(MemoryWafAuditSink::new(128));

    let cfg = EdgeConfig {
        mode: EdgeMode::Standalone,
        workers: Some(2),
        drain_timeout_secs: 4,
        reuse_port: true,
        listeners_per_addr: 1,
        log_level: "warn".to_owned(),
        listeners: ListenersConfig {
            http: vec![],
            https: vec![SocketAddr::from(([127, 0, 0, 1], 0))],
        },
        h3_listen_addrs: vec![SocketAddr::from(([127, 0, 0, 1], 0))],
        admin: AdminConfig {
            listen_addr: Some(SocketAddr::from(([127, 0, 0, 1], 0))),
        },
        access_log: EdgeAccessLogConfig {
            enabled: true,
            path: Some(access_log_path.clone()),
            sink: None,
            format: None,
            channel_capacity: 1024,
            flush_interval_ms: 25,
            batch_size: 32,
        },
        tls: TlsConfig {
            auto_tls: None,
            pqc_strict: false,
            fallback_cert: None,
            fallback_certs: Vec::new(),
            certificates: vec![
                StandaloneCertConfig {
                    id: "h3-cert".to_owned(),
                    subjects: vec!["h3.example.com".to_owned()],
                    cert_pem: Some(pem1),
                    cert_path: None,
                    key_pem: Some(key1),
                    key_path: None,
                },
                StandaloneCertConfig {
                    id: "exempt-cert".to_owned(),
                    subjects: vec!["exempt.example.com".to_owned()],
                    cert_pem: Some(exempt_pem),
                    cert_path: None,
                    key_pem: Some(exempt_key),
                    key_path: None,
                },
            ],
        },
        cache: StandaloneCacheConfig {
            enabled: true,
            l1_max_bytes: 4 * 1024 * 1024,
            l1_max_entries: 1024,
            shards: 4,
            ..Default::default()
        },
        upstreams: vec![StandaloneUpstreamConfig {
            id: "origin".to_owned(),
            endpoints: vec![UpstreamEndpointConfig {
                addr: origin_addr.to_string(),
                weight: 1,
                tls: false,
            }],
            lb_policy: StandaloneLbPolicy::P2cEwma,
            health_check: StandaloneHealthCheckConfig {
                enabled: false,
                ..Default::default()
            },
            origin_sni: None,
            origin_mtls: None,
            pqc_strict: false,
        }],
        waf_profiles: vec![StandaloneWafProfileConfig {
            id: "crs-basic".to_owned(),
            content_sha256: Some(waf_sha),
            directives: Some(waf_directives.to_owned()),
            files: Vec::new(),
            ..Default::default()
        }],
        sites: vec![
            StandaloneSiteConfig {
                id: "site-h3".to_owned(),
                hosts: vec!["h3.example.com".to_owned()],
                upstream_pool: "origin".to_owned(),
                origin_shield: None,
                h3_alt_svc: true,
                cache_policy: Some(StandaloneSiteCachePolicy {
                    enabled: true,
                    default_ttl_secs: 60,
                    ..Default::default()
                }),
            },
            StandaloneSiteConfig {
                id: "site-exempt".to_owned(),
                hosts: vec!["exempt.example.com".to_owned()],
                upstream_pool: "origin".to_owned(),
                origin_shield: None,
                h3_alt_svc: false,
                cache_policy: Some(StandaloneSiteCachePolicy {
                    enabled: false,
                    ..Default::default()
                }),
            },
        ],
        site_governance: vec![
            StandaloneSiteGovernanceConfig {
                site_id: "site-h3".to_owned(),
                rules: vec![EdgeRuleConfig {
                    id: 1,
                    priority: 10,
                    match_host: None,
                    path_regex: r"^/legacy/(.*)$".to_owned(),
                    caseless: false,
                    action: EdgeRuleAction::RewritePath {
                        template: "/v2/$1".to_owned(),
                    },
                }],
                compression: CompressionConfig {
                    gzip: true,
                    brotli: true,
                    min_bytes: 128,
                    level: 4,
                },
                waf: SiteWafBinding {
                    profile_id: Some(WafProfileId::new("crs-basic")),
                    mode: WafMode::On,
                    disabled_rule_ids: Vec::new(),
                    disabled_rule_ranges: Vec::new(),
                    disabled_tags: Vec::new(),
                },
                ..Default::default()
            },
            StandaloneSiteGovernanceConfig {
                site_id: "site-exempt".to_owned(),
                waf: SiteWafBinding {
                    profile_id: Some(WafProfileId::new("crs-basic")),
                    mode: WafMode::On,
                    disabled_rule_ids: vec![6001],
                    disabled_rule_ranges: Vec::new(),
                    disabled_tags: Vec::new(),
                },
                ..Default::default()
            },
        ],
        ..Default::default()
    };

    let handle =
        EdgeRuntime::start_with_waf_sink(&cfg, Arc::clone(&waf_sink) as Arc<dyn WafAuditSink>)
            .expect("start edge with h3");
    let admin_handle = nozdormu_edge_agent::spawn_admin_server(
        cfg.admin.to_admin_server_config().unwrap(),
        Arc::clone(handle.metrics()),
        Arc::new(nozdormu_edge_agent::AgentStatus::default()),
    )
    .await
    .unwrap();
    let admin_addr = admin_handle.listen_addr();

    let https_addr = handle.https_addrs()[0];
    let h3_addr = handle.h3_addrs()[0];
    let expected_alt_svc = format!("h3=\":{}\"; ma=86400", h3_addr.port());

    // --- 1. Alt-Svc injection on H1/H2 HTTPS responses ---
    let (st, hdrs, _) = send_h1_tls(
        https_addr,
        "h3.example.com",
        Request::builder()
            .method(Method::GET)
            .uri("/alt-check-h1")
            .header(HOST, "h3.example.com")
            .body(Empty::new())
            .unwrap(),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(
        hdrs.get(ALT_SVC).and_then(|v| v.to_str().ok()),
        Some(expected_alt_svc.as_str())
    );

    let (st, hdrs, _) = send_h2_tls(
        https_addr,
        "h3.example.com",
        Request::builder()
            .method(Method::GET)
            .uri("/alt-check-h2")
            .header(HOST, "h3.example.com")
            .body(Empty::new())
            .unwrap(),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(
        hdrs.get(ALT_SVC).and_then(|v| v.to_str().ok()),
        Some(expected_alt_svc.as_str())
    );

    // Existing Alt-Svc from upstream is preserved
    let (st, hdrs, _) = send_h2_tls(
        https_addr,
        "h3.example.com",
        Request::builder()
            .method(Method::GET)
            .uri("/upstream-alt-svc")
            .header(HOST, "h3.example.com")
            .body(Empty::new())
            .unwrap(),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(
        hdrs.get(ALT_SVC).and_then(|v| v.to_str().ok()),
        Some("h3=\":443\"; ma=3600")
    );

    // Site with h3_alt_svc = false does NOT receive Alt-Svc
    let (st, hdrs, _) = send_h2_tls(
        https_addr,
        "exempt.example.com",
        Request::builder()
            .method(Method::GET)
            .uri("/no-alt")
            .header(HOST, "exempt.example.com")
            .body(Empty::new())
            .unwrap(),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert!(!hdrs.contains_key(ALT_SVC));

    // --- 2. HTTP/3 client: Cache MISS -> HIT, dredge rewrite, Gzip & Brotli, cert hot-reload ---
    let verifier = Arc::new(CaptureServerCertVerifier::new());
    let client_ep = make_h3_client_endpoint(Arc::clone(&verifier));

    let conn1 = client_ep
        .connect(h3_addr, "h3.example.com")
        .unwrap()
        .await
        .unwrap();
    assert_eq!(verifier.last_cert(), Some(der1));

    let (mut driver1, mut send_req1) = h3::client::new(h3_quinn::Connection::new(conn1))
        .await
        .unwrap();
    let driver1_task = tokio::spawn(async move {
        let _ = std::future::poll_fn(|cx| driver1.poll_close(cx)).await;
    });

    let hits_before = origin_hits.load(Ordering::SeqCst);

    // 2a. First GET /legacy/asset -> dredge rewrites to /v2/asset, Cache MISS
    let (st, hdrs, body) = send_h3_get(
        &mut send_req1,
        Request::builder()
            .method(Method::GET)
            .uri("https://h3.example.com/legacy/asset")
            .body(())
            .unwrap(),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(
        hdrs.get(X_CACHE_HEADER).and_then(|v| v.to_str().ok()),
        Some("MISS")
    );
    assert!(!hdrs.contains_key(ALT_SVC));
    assert!(
        String::from_utf8_lossy(&body).contains(":/v2/asset?"),
        "expected dredge rewritten path, got {}",
        String::from_utf8_lossy(&body)
    );
    assert_eq!(origin_hits.load(Ordering::SeqCst), hits_before + 1);

    // 2b. Second GET /legacy/asset -> Cache HIT without touching origin
    let (st, hdrs, body2) = send_h3_get(
        &mut send_req1,
        Request::builder()
            .method(Method::GET)
            .uri("https://h3.example.com/legacy/asset")
            .body(())
            .unwrap(),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(
        hdrs.get(X_CACHE_HEADER).and_then(|v| v.to_str().ok()),
        Some("HIT")
    );
    assert_eq!(body2, body);
    assert_eq!(origin_hits.load(Ordering::SeqCst), hits_before + 1);

    // 2c. Brotli & Gzip dynamic compression over HTTP/3
    let (st, hdrs, br_body) = send_h3_get(
        &mut send_req1,
        Request::builder()
            .method(Method::GET)
            .uri("https://h3.example.com/big-text")
            .header(ACCEPT_ENCODING, "br, gzip")
            .body(())
            .unwrap(),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(
        hdrs.get(CONTENT_ENCODING).and_then(|v| v.to_str().ok()),
        Some("br")
    );
    let mut br_decoded = String::new();
    Decompressor::new(br_body.as_ref(), 4096)
        .read_to_string(&mut br_decoded)
        .unwrap();
    assert!(br_decoded.starts_with("NozdormuCDN-HTTP3-Compression-Payload-"));

    let (st, hdrs, gz_body) = send_h3_get(
        &mut send_req1,
        Request::builder()
            .method(Method::GET)
            .uri("https://h3.example.com/big-text")
            .header(ACCEPT_ENCODING, "gzip")
            .body(())
            .unwrap(),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(
        hdrs.get(CONTENT_ENCODING).and_then(|v| v.to_str().ok()),
        Some("gzip")
    );
    let mut gz_decoded = String::new();
    GzDecoder::new(gz_body.as_ref())
        .read_to_string(&mut gz_decoded)
        .unwrap();
    assert_eq!(gz_decoded, br_decoded);

    // --- 3. WAF block + OCSF event vs exempt site pass ---
    let (st, _, _) = send_h3_get(
        &mut send_req1,
        Request::builder()
            .method(Method::GET)
            .uri("https://h3.example.com/admin/sql")
            .body(())
            .unwrap(),
    )
    .await;
    assert_eq!(st, StatusCode::FORBIDDEN);

    let ocsf_events = waf_sink.snapshot();
    assert!(
        !ocsf_events.is_empty(),
        "expected OCSF audit event from H3 WAF block"
    );
    let ocsf_json: serde_json::Value = serde_json::from_slice(&ocsf_events[0].1).unwrap();
    assert_eq!(ocsf_json["class_uid"], 4002);

    // Exempt site allows /admin/sql over H3
    let exempt_conn = client_ep
        .connect(h3_addr, "exempt.example.com")
        .unwrap()
        .await
        .unwrap();
    let (mut exempt_driver, mut exempt_send) =
        h3::client::new(h3_quinn::Connection::new(exempt_conn))
            .await
            .unwrap();
    let exempt_driver_task = tokio::spawn(async move {
        let _ = std::future::poll_fn(|cx| exempt_driver.poll_close(cx)).await;
    });
    let (st, _, exempt_body) = send_h3_get(
        &mut exempt_send,
        Request::builder()
            .method(Method::GET)
            .uri("https://exempt.example.com/admin/sql")
            .body(())
            .unwrap(),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert!(String::from_utf8_lossy(&exempt_body).contains(":/admin/sql?"));

    // 2d. Hot-reload SniCertRouter -> new QUIC connection observes cert2
    let mut next_certs = nozdormu_edge_tls::CertRoutingTable::new();
    next_certs
        .insert_subject("h3.example.com", cert2)
        .expect("valid test identity");
    handle.tls_state().reload_table(next_certs);

    let conn2 = client_ep
        .connect(h3_addr, "h3.example.com")
        .unwrap()
        .await
        .unwrap();
    assert_eq!(verifier.last_cert(), Some(der2));
    let (mut driver2, mut send_req2) = h3::client::new(h3_quinn::Connection::new(conn2))
        .await
        .unwrap();
    let driver2_task = tokio::spawn(async move {
        let _ = std::future::poll_fn(|cx| driver2.poll_close(cx)).await;
    });

    // Check Prometheus /metrics reflects H3 traffic + WAF block + Cache HIT
    let (st, _, metrics_body) = send_h1_plain(
        admin_addr,
        Request::builder()
            .method(Method::GET)
            .uri("/metrics")
            .body(Empty::new())
            .unwrap(),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    let prom_text = String::from_utf8_lossy(&metrics_body);
    assert!(prom_text.contains("nozdormu_edge_cache_hits_total 1"));
    assert!(prom_text.contains("nozdormu_edge_waf_blocks_total 1"));

    // --- 4. Graceful Drain: start slow H3 request, shutdown edge, verify clean completion ---
    let mut slow_stream = send_req2
        .send_request(
            Request::builder()
                .method(Method::GET)
                .uri("https://h3.example.com/slow-drain")
                .body(())
                .unwrap(),
        )
        .await
        .unwrap();
    slow_stream.finish().await.unwrap();
    slow_notify.notified().await;

    // Trigger edge shutdown while slow H3 stream is in-flight
    let shutdown_task = tokio::spawn(async move {
        handle.shutdown().await;
    });

    let slow_resp = slow_stream.recv_response().await.unwrap();
    assert_eq!(slow_resp.status(), StatusCode::OK);
    let mut slow_body = Vec::new();
    while let Some(mut chunk) = slow_stream.recv_data().await.unwrap() {
        slow_body.extend_from_slice(&chunk.copy_to_bytes(chunk.remaining()));
    }
    assert_eq!(&slow_body, b"drained-ok");

    drop(send_req1);
    drop(send_req2);
    drop(exempt_send);
    let _ = driver1_task.await;
    let _ = driver2_task.await;
    let _ = exempt_driver_task.await;

    shutdown_task.await.unwrap();
    admin_handle.shutdown().await;
    client_ep.wait_idle().await;

    // Verify Access Log recorded HTTP/3 entries
    let log_raw = std::fs::read_to_string(&access_log_path).unwrap();
    assert!(
        log_raw.contains("\"protocol\":\"HTTP/3\""),
        "expected HTTP/3 entries in access log:\n{log_raw}"
    );
}

#[tokio::test]
async fn stage6_h3_pqc_dual_cert_and_h3_pqc_strict_enforcement() {
    let slow_notify = Arc::new(Notify::new());
    let (origin_addr, _hits) = spawn_stage6_origin(slow_notify).await;

    let (mldsa_pem, mldsa_key, mldsa_der) = gen_mldsa65_cert("h3-dual.example.com");
    let (ecdsa_pem, ecdsa_key, ecdsa_der) = gen_cert("h3-dual.example.com");

    let base_cfg = |h3_pqc_strict: bool| EdgeConfig {
        mode: EdgeMode::Standalone,
        workers: Some(2),
        drain_timeout_secs: 2,
        reuse_port: true,
        listeners_per_addr: 1,
        log_level: "warn".to_owned(),
        listeners: ListenersConfig::default(),
        h3_listen_addrs: vec![SocketAddr::from(([127, 0, 0, 1], 0))],
        h3_pqc_strict,
        tls: TlsConfig {
            auto_tls: None,
            pqc_strict: false,
            fallback_cert: None,
            fallback_certs: Vec::new(),
            certificates: vec![
                StandaloneCertConfig {
                    id: "h3-dual-mldsa".to_owned(),
                    subjects: vec!["h3-dual.example.com".to_owned()],
                    cert_pem: Some(mldsa_pem.clone()),
                    cert_path: None,
                    key_pem: Some(mldsa_key.clone()),
                    key_path: None,
                },
                StandaloneCertConfig {
                    id: "h3-dual-ecdsa".to_owned(),
                    subjects: vec!["h3-dual.example.com".to_owned()],
                    cert_pem: Some(ecdsa_pem.clone()),
                    cert_path: None,
                    key_pem: Some(ecdsa_key.clone()),
                    key_path: None,
                },
            ],
        },
        cache: StandaloneCacheConfig {
            enabled: false,
            ..Default::default()
        },
        upstreams: vec![StandaloneUpstreamConfig {
            id: "origin".to_owned(),
            endpoints: vec![UpstreamEndpointConfig {
                addr: origin_addr.to_string(),
                weight: 1,
                tls: false,
            }],
            lb_policy: StandaloneLbPolicy::P2cEwma,
            health_check: StandaloneHealthCheckConfig {
                enabled: false,
                ..Default::default()
            },
            origin_sni: None,
            origin_mtls: None,
            pqc_strict: false,
        }],
        sites: vec![StandaloneSiteConfig {
            id: "site-h3-dual".to_owned(),
            hosts: vec!["h3-dual.example.com".to_owned()],
            upstream_pool: "origin".to_owned(),
            origin_shield: None,
            h3_alt_svc: false,
            cache_policy: None,
        }],
        ..Default::default()
    };

    // 1. Default h3_pqc_strict = false: PQC client gets ML-DSA-65, classical client falls back to ECDSA
    let edge_flex = EdgeRuntime::start(&base_cfg(false)).unwrap();
    let h3_flex_addr = edge_flex.h3_addrs()[0];

    let pqc_verifier = Arc::new(CaptureServerCertVerifier::new());
    let pqc_ep = make_h3_client_endpoint(Arc::clone(&pqc_verifier));
    let pqc_conn = pqc_ep
        .connect(h3_flex_addr, "h3-dual.example.com")
        .unwrap()
        .await
        .unwrap();
    assert_eq!(pqc_verifier.last_cert(), Some(mldsa_der.clone()));
    let (mut pqc_driver, mut pqc_send) = h3::client::new(h3_quinn::Connection::new(pqc_conn))
        .await
        .unwrap();
    let pqc_task = tokio::spawn(async move {
        let _ = std::future::poll_fn(|cx| pqc_driver.poll_close(cx)).await;
    });
    let (st, _, _) = send_h3_get(
        &mut pqc_send,
        Request::builder()
            .method(Method::GET)
            .uri("https://h3-dual.example.com/dual-pqc")
            .body(())
            .unwrap(),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    drop(pqc_send);
    let _ = pqc_task.await;
    pqc_ep.wait_idle().await;

    let mut classical_provider = (*pqc_priority_provider()).clone();
    classical_provider.kx_groups = CLASSICAL_KX_GROUPS.to_vec();
    let classical_verifier = Arc::new(CaptureServerCertVerifier::classical_only());
    let classical_ep = make_h3_client_endpoint_with_provider(
        Arc::clone(&classical_verifier),
        Arc::new(classical_provider),
    );
    let classical_conn = classical_ep
        .connect(h3_flex_addr, "h3-dual.example.com")
        .unwrap()
        .await
        .unwrap();
    assert_eq!(classical_verifier.last_cert(), Some(ecdsa_der));
    let (mut cls_driver, mut cls_send) = h3::client::new(h3_quinn::Connection::new(classical_conn))
        .await
        .unwrap();
    let cls_task = tokio::spawn(async move {
        let _ = std::future::poll_fn(|cx| cls_driver.poll_close(cx)).await;
    });
    let (st, _, _) = send_h3_get(
        &mut cls_send,
        Request::builder()
            .method(Method::GET)
            .uri("https://h3-dual.example.com/dual-classical")
            .body(())
            .unwrap(),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    drop(cls_send);
    let _ = cls_task.await;
    classical_ep.wait_idle().await;
    edge_flex.shutdown().await;

    // 2. h3_pqc_strict = true: classical-only KX client MUST fail QUIC handshake; PQC client succeeds
    let edge_strict = EdgeRuntime::start(&base_cfg(true)).unwrap();
    let h3_strict_addr = edge_strict.h3_addrs()[0];

    let mut classical_provider_2 = (*pqc_priority_provider()).clone();
    classical_provider_2.kx_groups = CLASSICAL_KX_GROUPS.to_vec();
    let strict_cls_ep = make_h3_client_endpoint_with_provider(
        Arc::new(CaptureServerCertVerifier::classical_only()),
        Arc::new(classical_provider_2),
    );
    let rejected = strict_cls_ep
        .connect(h3_strict_addr, "h3-dual.example.com")
        .unwrap()
        .await;
    assert!(
        rejected.is_err(),
        "classical-only QUIC client must be rejected when h3_pqc_strict = true"
    );
    strict_cls_ep.wait_idle().await;

    let strict_pqc_verifier = Arc::new(CaptureServerCertVerifier::new());
    let strict_pqc_ep = make_h3_client_endpoint(Arc::clone(&strict_pqc_verifier));
    let strict_conn = strict_pqc_ep
        .connect(h3_strict_addr, "h3-dual.example.com")
        .unwrap()
        .await
        .unwrap();
    assert_eq!(strict_pqc_verifier.last_cert(), Some(mldsa_der));
    let (mut sp_driver, mut sp_send) = h3::client::new(h3_quinn::Connection::new(strict_conn))
        .await
        .unwrap();
    let sp_task = tokio::spawn(async move {
        let _ = std::future::poll_fn(|cx| sp_driver.poll_close(cx)).await;
    });
    let (st, _, _) = send_h3_get(
        &mut sp_send,
        Request::builder()
            .method(Method::GET)
            .uri("https://h3-dual.example.com/strict-ok")
            .body(())
            .unwrap(),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    drop(sp_send);
    let _ = sp_task.await;
    strict_pqc_ep.wait_idle().await;
    edge_strict.shutdown().await;
}

#[tokio::test]
async fn edge_config_toml_pqc_flags_and_tcp_tls_pqc_strict_wiring() {
    let (mldsa_pem, mldsa_key, _) = gen_mldsa65_cert("toml-dual.example.com");
    let (ecdsa_pem, ecdsa_key, _) = gen_cert("toml-dual.example.com");

    let raw = format!(
        r#"
mode = "standalone"
h3_listen_addrs = ["127.0.0.1:0"]
h3_pqc_strict = true

[listeners]
https = ["127.0.0.1:0"]

[tls]
pqc_strict = true

[[tls.certificates]]
id = "dual-pq"
subjects = ["toml-dual.example.com"]
cert_pem = '''{mldsa_pem}'''
key_pem = '''{mldsa_key}'''

[[tls.certificates]]
id = "dual-ec"
subjects = ["toml-dual.example.com"]
cert_pem = '''{ecdsa_pem}'''
key_pem = '''{ecdsa_key}'''

[[upstreams]]
id = "origin"
pqc_strict = true
[[upstreams.endpoints]]
addr = "127.0.0.1:1"
tls = true

[[sites]]
id = "site-1"
hosts = ["toml-dual.example.com"]
upstream_pool = "origin"
"#
    );

    let cfg = EdgeConfig::from_toml_str(&raw).unwrap();
    assert!(cfg.tls.pqc_strict);
    assert!(cfg.h3_pqc_strict);
    assert!(cfg.upstreams[0].pqc_strict);
    let compiled = cfg.validate_and_compile().unwrap();
    assert!(compiled.upstream_configs[0].pqc_strict);

    let edge = EdgeRuntime::start(&cfg).unwrap();
    assert!(edge.tls_state().pqc_strict());
    let https_addr = edge.https_addrs()[0];

    // Classical-only TCP H2 client must be rejected when tls.pqc_strict = true
    let mut cls_provider = (*pqc_priority_provider()).clone();
    cls_provider.kx_groups = CLASSICAL_KX_GROUPS.to_vec();
    let cls_tls = ClientConfig::builder_with_provider(Arc::new(cls_provider))
        .with_safe_default_protocol_versions()
        .unwrap()
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(CaptureServerCertVerifier::classical_only()))
        .with_no_client_auth();
    let connector = TlsConnector::from(Arc::new(cls_tls));
    let tcp = TcpStream::connect(https_addr).await.unwrap();
    let rejected = connector
        .connect(ServerName::try_from("toml-dual.example.com").unwrap(), tcp)
        .await;
    assert!(
        rejected.is_err(),
        "tls.pqc_strict = true must reject classical-only TCP TLS client"
    );

    // PQC client succeeds TLS handshake
    let pqc_connector = TlsConnector::from(tls_client_config(
        vec![b"h2".to_vec()],
        Arc::new(CaptureServerCertVerifier::new()),
    ));
    let tcp = TcpStream::connect(https_addr).await.unwrap();
    let pqc_tls = pqc_connector
        .connect(ServerName::try_from("toml-dual.example.com").unwrap(), tcp)
        .await
        .unwrap();
    assert_eq!(
        pqc_tls
            .get_ref()
            .1
            .negotiated_key_exchange_group()
            .map(rustls::crypto::SupportedKxGroup::name),
        Some(rustls::NamedGroup::X25519MLKEM768)
    );

    edge.shutdown().await;
}
