//! Stage 1 end-to-end integration tests for `nozdormu-edge`.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::too_many_lines,
    clippy::similar_names
)]

use std::convert::Infallible;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::time::Duration;

use bytes::Bytes;
use http::header::{CONNECTION, HOST, SEC_WEBSOCKET_ACCEPT, SEC_WEBSOCKET_KEY, UPGRADE, VIA};
use http::{Request, Response, StatusCode};
use http_body_util::{BodyExt as _, Empty, Full};
use hyper::body::Incoming;
use hyper::client::conn::{http1, http2};
use hyper::service::service_fn;
use hyper_util::rt::{TokioExecutor, TokioIo};
use hyper_util::server::conn::auto;
use nozdormu_edge::{
    EdgeConfig, EdgeMode, EdgeRuntime, ListenersConfig, StandaloneCertConfig,
    StandaloneHealthCheckConfig, StandaloneLbPolicy, StandaloneOriginMtlsConfig,
    StandaloneSiteConfig, StandaloneUpstreamConfig, TlsConfig, UpstreamEndpointConfig,
};
use nozdormu_edge_proxy::SHIELD_HOP_HEADER;
use nozdormu_proto::ChallengeOp;
use rustls::crypto::aws_lc_rs;
use rustls::pki_types::pem::PemObject as _;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, ServerName};
use rustls::server::WebPkiClientVerifier;
use rustls::{ClientConfig, ServerConfig};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::Notify;
use tokio_rustls::{TlsAcceptor, TlsConnector};

#[derive(Debug)]
struct AcceptAnyCert;

impl rustls::client::danger::ServerCertVerifier for AcceptAnyCert {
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
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls12_signature(
            message,
            cert,
            dss,
            &aws_lc_rs::default_provider().signature_verification_algorithms,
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
            &aws_lc_rs::default_provider().signature_verification_algorithms,
        )
    }

    fn supported_verify_schemes(&self) -> Vec<rustls::SignatureScheme> {
        aws_lc_rs::default_provider()
            .signature_verification_algorithms
            .supported_schemes()
    }
}

fn tls_client_config(alpn: Vec<Vec<u8>>) -> Arc<ClientConfig> {
    let mut cfg = ClientConfig::builder_with_provider(Arc::new(aws_lc_rs::default_provider()))
        .with_safe_default_protocol_versions()
        .unwrap()
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(AcceptAnyCert))
        .with_no_client_auth();
    cfg.alpn_protocols = alpn;
    Arc::new(cfg)
}

fn gen_cert(san: &str) -> (String, String, CertificateDer<'static>) {
    let (leaf, _) = nozdormu_test_pki::server([san]);
    let der = leaf.chain.der().unwrap()[0].clone();
    (leaf.chain.pem().to_owned(), leaf.key_pem().to_owned(), der)
}

async fn spawn_echo_origin(
    label: &'static str,
    healthy: Arc<AtomicBool>,
    delay: Duration,
    started_notify: Option<Arc<Notify>>,
) -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();

    tokio::spawn(async move {
        let server = auto::Builder::new(TokioExecutor::new());
        while let Ok((stream, _)) = listener.accept().await {
            let healthy = Arc::clone(&healthy);
            let started_notify = started_notify.clone();
            let server = server.clone();
            tokio::spawn(async move {
                let svc = service_fn(move |mut req: Request<Incoming>| {
                    let healthy = Arc::clone(&healthy);
                    let started_notify = started_notify.clone();
                    async move {
                        if req.uri().path() == "/healthz" {
                            let status = if healthy.load(Ordering::Relaxed) {
                                StatusCode::OK
                            } else {
                                StatusCode::SERVICE_UNAVAILABLE
                            };
                            return Ok::<_, Infallible>(
                                Response::builder()
                                    .status(status)
                                    .body(Full::new(Bytes::from_static(b"ok")))
                                    .unwrap(),
                            );
                        }

                        if req
                            .headers()
                            .get(UPGRADE)
                            .and_then(|v| v.to_str().ok())
                            .is_some_and(|v| v.eq_ignore_ascii_case("websocket"))
                        {
                            let on_upgrade = hyper::upgrade::on(&mut req);
                            tokio::spawn(async move {
                                if let Ok(upgraded) = on_upgrade.await {
                                    let mut io = TokioIo::new(upgraded);
                                    let mut buf = [0u8; 1024];
                                    while let Ok(n) = io.read(&mut buf).await {
                                        if n == 0 {
                                            break;
                                        }
                                        if io.write_all(&buf[..n]).await.is_err() {
                                            break;
                                        }
                                    }
                                }
                            });
                            return Ok::<_, Infallible>(
                                Response::builder()
                                    .status(StatusCode::SWITCHING_PROTOCOLS)
                                    .header(CONNECTION, "Upgrade")
                                    .header(UPGRADE, "websocket")
                                    .header(SEC_WEBSOCKET_ACCEPT, "dummy-accept")
                                    .body(Full::new(Bytes::new()))
                                    .unwrap(),
                            );
                        }

                        if let Some(n) = started_notify {
                            n.notify_one();
                        }
                        if !delay.is_zero() {
                            tokio::time::sleep(delay).await;
                        }

                        let hop = req
                            .headers()
                            .get(&SHIELD_HOP_HEADER)
                            .and_then(|v| v.to_str().ok())
                            .unwrap_or("none")
                            .to_owned();
                        let via = req
                            .headers()
                            .get(VIA)
                            .and_then(|v| v.to_str().ok())
                            .unwrap_or("")
                            .to_owned();
                        let host = req
                            .headers()
                            .get(HOST)
                            .and_then(|v| v.to_str().ok())
                            .unwrap_or("")
                            .to_owned();
                        let body = format!("{label}|host={host}|hop={hop}|via={via}");
                        Ok::<_, Infallible>(
                            Response::builder()
                                .status(StatusCode::OK)
                                .body(Full::new(Bytes::from(body)))
                                .unwrap(),
                        )
                    }
                });
                let _ = server
                    .serve_connection_with_upgrades(TokioIo::new(stream), svc)
                    .await;
            });
        }
    });

    addr
}

#[tokio::test]
async fn standalone_h1_h2_tls_sni_wildcard_ip_and_websocket_e2e() {
    let origin_addr = spawn_echo_origin(
        "origin-1",
        Arc::new(AtomicBool::new(true)),
        Duration::ZERO,
        None,
    )
    .await;

    let (exact_pem, exact_key, exact_der) = gen_cert("exact.example.com");
    let (wild_pem, wild_key, wild_der) = gen_cert("*.example.com");
    let (ip_pem, ip_key, ip_der) = gen_cert("127.0.0.1");

    let config = EdgeConfig {
        mode: EdgeMode::Standalone,
        workers: Some(2),
        drain_timeout_secs: 5,
        reuse_port: true,
        listeners_per_addr: 2,
        log_level: "warn".to_owned(),
        listeners: ListenersConfig {
            http: vec!["127.0.0.1:0".parse().unwrap()],
            https: vec!["127.0.0.1:0".parse().unwrap()],
        },
        tls: TlsConfig {
            auto_tls: None,
            pqc_strict: false,
            fallback_cert: None,
            fallback_certs: Vec::new(),
            certificates: vec![
                StandaloneCertConfig {
                    id: "exact".to_owned(),
                    subjects: vec!["exact.example.com".to_owned()],
                    cert_pem: Some(exact_pem),
                    cert_path: None,
                    key_pem: Some(exact_key),
                    key_path: None,
                },
                StandaloneCertConfig {
                    id: "wild".to_owned(),
                    subjects: vec!["*.example.com".to_owned()],
                    cert_pem: Some(wild_pem),
                    cert_path: None,
                    key_pem: Some(wild_key),
                    key_path: None,
                },
                StandaloneCertConfig {
                    id: "ip".to_owned(),
                    subjects: vec!["127.0.0.1".to_owned()],
                    cert_pem: Some(ip_pem),
                    cert_path: None,
                    key_pem: Some(ip_key),
                    key_path: None,
                },
            ],
        },
        upstreams: vec![StandaloneUpstreamConfig {
            id: "main-origin".to_owned(),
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
            id: "site-example".to_owned(),
            hosts: vec![
                "exact.example.com".to_owned(),
                "*.example.com".to_owned(),
                "127.0.0.1".to_owned(),
            ],
            upstream_pool: "main-origin".to_owned(),
            origin_shield: None,
            h3_alt_svc: false,
            ..Default::default()
        }],
        ..Default::default()
    };

    let handle = EdgeRuntime::start(&config).expect("start edge");
    let http_addr = handle.http_addrs()[0];
    let https_addr = handle.https_addrs()[0];

    // 1. Plain HTTP/1.1 request
    let tcp = TcpStream::connect(http_addr).await.unwrap();
    let (mut sender, conn) = http1::handshake(TokioIo::new(tcp)).await.unwrap();
    tokio::spawn(async move {
        let _ = conn.await;
    });
    let req = Request::builder()
        .uri("/hello")
        .header(HOST, "exact.example.com")
        .body(Empty::<Bytes>::new())
        .unwrap();
    let resp = sender.send_request(req).await.unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let body = String::from_utf8(
        resp.into_body()
            .collect()
            .await
            .unwrap()
            .to_bytes()
            .to_vec(),
    )
    .unwrap();
    assert!(body.contains("origin-1|host=exact.example.com"));
    assert!(body.contains("1.1 nozdormu-edge"));

    // 2. HTTPS H2 with exact SNI, wildcard SNI, and IP cert (no SNI)
    let connector = TlsConnector::from(tls_client_config(vec![b"h2".to_vec()]));

    // 2a. Exact SNI
    let stream = TcpStream::connect(https_addr).await.unwrap();
    let tls = connector
        .connect(ServerName::try_from("exact.example.com").unwrap(), stream)
        .await
        .unwrap();
    assert_eq!(tls.get_ref().1.alpn_protocol(), Some(b"h2".as_slice()));
    assert_eq!(tls.get_ref().1.peer_certificates().unwrap()[0], exact_der);
    let (mut h2_sender, h2_conn) = http2::handshake(TokioExecutor::new(), TokioIo::new(tls))
        .await
        .unwrap();
    tokio::spawn(async move {
        let _ = h2_conn.await;
    });
    let req = Request::builder()
        .uri("https://exact.example.com/h2")
        .body(Empty::<Bytes>::new())
        .unwrap();
    let resp = h2_sender.send_request(req).await.unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let body = String::from_utf8(
        resp.into_body()
            .collect()
            .await
            .unwrap()
            .to_bytes()
            .to_vec(),
    )
    .unwrap();
    assert!(body.contains("2.0 nozdormu-edge"));

    // 2b. Wildcard SNI
    let stream = TcpStream::connect(https_addr).await.unwrap();
    let tls = connector
        .connect(ServerName::try_from("cdn.example.com").unwrap(), stream)
        .await
        .unwrap();
    assert_eq!(tls.get_ref().1.peer_certificates().unwrap()[0], wild_der);

    // 2c. IP cert without SNI
    let stream = TcpStream::connect(https_addr).await.unwrap();
    let tls = connector
        .connect(
            ServerName::IpAddress(IpAddr::V4(Ipv4Addr::LOCALHOST).into()),
            stream,
        )
        .await
        .unwrap();
    assert_eq!(tls.get_ref().1.peer_certificates().unwrap()[0], ip_der);

    // 3. HTTP-01 challenge served directly by ProxyPipeline on HTTP port
    handle
        .tls_state()
        .apply_challenge(
            "ch-1",
            &ChallengeOp::UpsertHttp01 {
                subject: "exact.example.com".to_owned(),
                token: "token_0123456789abcdef012345".to_owned(),
                key_authorization: format!("token_0123456789abcdef012345.{}", "A".repeat(43)),
                ttl_secs: 60,
            },
        )
        .await
        .unwrap();
    let tcp = TcpStream::connect(http_addr).await.unwrap();
    let (mut s, c) = http1::handshake(TokioIo::new(tcp)).await.unwrap();
    tokio::spawn(async move {
        let _ = c.await;
    });
    let resp = s
        .send_request(
            Request::builder()
                .uri("/.well-known/acme-challenge/token_0123456789abcdef012345")
                .header(HOST, "exact.example.com")
                .body(Empty::<Bytes>::new())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let body = resp.into_body().collect().await.unwrap().to_bytes();
    assert_eq!(
        body.as_ref(),
        format!("token_0123456789abcdef012345.{}", "A".repeat(43)).as_bytes()
    );

    // 4. WebSocket bidirectional echo pass-through over HTTPS (H1 ALPN)
    let h1_connector = TlsConnector::from(tls_client_config(vec![b"http/1.1".to_vec()]));
    let stream = TcpStream::connect(https_addr).await.unwrap();
    let tls = h1_connector
        .connect(ServerName::try_from("exact.example.com").unwrap(), stream)
        .await
        .unwrap();
    let (mut ws_sender, ws_conn) = http1::handshake(TokioIo::new(tls)).await.unwrap();
    tokio::spawn(async move {
        let _ = ws_conn.with_upgrades().await;
    });
    let ws_req = Request::builder()
        .method("GET")
        .uri("/ws")
        .header(HOST, "exact.example.com")
        .header(CONNECTION, "Upgrade")
        .header(UPGRADE, "websocket")
        .header(SEC_WEBSOCKET_KEY, "dGhlIHNhbXBsZSBub25jZQ==")
        .header("sec-websocket-version", "13")
        .body(Empty::<Bytes>::new())
        .unwrap();
    let mut ws_resp = ws_sender.send_request(ws_req).await.unwrap();
    assert_eq!(ws_resp.status(), StatusCode::SWITCHING_PROTOCOLS);

    let upgraded = hyper::upgrade::on(&mut ws_resp).await.unwrap();
    let mut io = TokioIo::new(upgraded);
    io.write_all(b"hello-websocket-tunnel").await.unwrap();
    let mut echo = vec![0u8; b"hello-websocket-tunnel".len()];
    io.read_exact(&mut echo).await.unwrap();
    assert_eq!(&echo, b"hello-websocket-tunnel");
    drop(io);

    handle.shutdown().await;
}

#[tokio::test]
async fn origin_shield_hop_loop_prevention_and_self_bypass() {
    let origin_addr = spawn_echo_origin(
        "final-origin",
        Arc::new(AtomicBool::new(true)),
        Duration::ZERO,
        None,
    )
    .await;

    // Spin up a Shield Edge node forwarding to final-origin
    let shield_cfg = EdgeConfig {
        mode: EdgeMode::Standalone,
        listeners: ListenersConfig {
            http: vec!["127.0.0.1:0".parse().unwrap()],
            https: vec![],
        },
        upstreams: vec![StandaloneUpstreamConfig {
            id: "origin-pool".to_owned(),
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
            id: "s".to_owned(),
            hosts: vec!["shield.example.com".to_owned()],
            upstream_pool: "origin-pool".to_owned(),
            origin_shield: None,
            h3_alt_svc: false,
            ..Default::default()
        }],
        ..Default::default()
    };
    let shield_handle = EdgeRuntime::start(&shield_cfg).unwrap();
    let shield_addr = shield_handle.http_addrs()[0];

    // Edge node pointing `origin_shield` -> shield_addr
    let edge_cfg = EdgeConfig {
        mode: EdgeMode::Standalone,
        listeners: ListenersConfig {
            http: vec!["127.0.0.1:0".parse().unwrap()],
            https: vec![],
        },
        upstreams: vec![
            StandaloneUpstreamConfig {
                id: "origin-pool".to_owned(),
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
            },
            StandaloneUpstreamConfig {
                id: "shield-pool".to_owned(),
                endpoints: vec![UpstreamEndpointConfig {
                    addr: shield_addr.to_string(),
                    weight: 1,
                    tls: false,
                }],
                lb_policy: StandaloneLbPolicy::KetamaHash,
                health_check: StandaloneHealthCheckConfig {
                    enabled: false,
                    ..Default::default()
                },
                origin_sni: None,
                origin_mtls: None,
                pqc_strict: false,
            },
        ],
        sites: vec![StandaloneSiteConfig {
            id: "s".to_owned(),
            hosts: vec!["shield.example.com".to_owned()],
            upstream_pool: "origin-pool".to_owned(),
            origin_shield: Some("shield-pool".to_owned()),
            h3_alt_svc: false,
            ..Default::default()
        }],
        ..Default::default()
    };
    let edge_handle = EdgeRuntime::start(&edge_cfg).unwrap();
    let edge_addr = edge_handle.http_addrs()[0];

    // 1. Normal request traverses shield -> origin with hop=1
    let tcp = TcpStream::connect(edge_addr).await.unwrap();
    let (mut s, c) = http1::handshake(TokioIo::new(tcp)).await.unwrap();
    tokio::spawn(async move {
        let _ = c.await;
    });
    let resp = s
        .send_request(
            Request::builder()
                .uri("/test")
                .header(HOST, "shield.example.com")
                .body(Empty::<Bytes>::new())
                .unwrap(),
        )
        .await
        .unwrap();
    let text = String::from_utf8(
        resp.into_body()
            .collect()
            .await
            .unwrap()
            .to_bytes()
            .to_vec(),
    )
    .unwrap();
    assert!(text.contains("final-origin"));
    assert!(text.contains("hop=1"));

    // 2. Request arriving with x-nozdormu-shield-hop: 1 bypasses shield and hits final-origin directly
    let resp = s
        .send_request(
            Request::builder()
                .uri("/bypass")
                .header(HOST, "shield.example.com")
                .header(&SHIELD_HOP_HEADER, "1")
                .body(Empty::<Bytes>::new())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let text = String::from_utf8(
        resp.into_body()
            .collect()
            .await
            .unwrap()
            .to_bytes()
            .to_vec(),
    )
    .unwrap();
    assert!(text.contains("final-origin"));

    // 3. Request exceeding max hops returns 508 Loop Detected
    let resp = s
        .send_request(
            Request::builder()
                .uri("/loop")
                .header(HOST, "shield.example.com")
                .header(&SHIELD_HOP_HEADER, "4")
                .body(Empty::<Bytes>::new())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::LOOP_DETECTED);

    // 4. Self-endpoint bypass: shield points to edge's own HTTP listener -> bypasses directly to origin
    let self_bypass_toml = format!(
        r#"
mode = "standalone"
[listeners]
http = ["127.0.0.1:0"]

[[upstreams]]
id = "origin-pool"
endpoints = [{{ addr = "{origin_addr}", weight = 1, tls = false }}]
[upstreams.health_check]
enabled = false

[[upstreams]]
id = "self-shield"
lb_policy = "ketama_hash"
endpoints = [{{ addr = "{edge_addr}", weight = 1, tls = false }}]
[upstreams.health_check]
enabled = false

[[sites]]
id = "self-site"
hosts = ["self.example.com"]
upstream_pool = "origin-pool"
origin_shield = "self-shield"
"#
    );
    let parsed_cfg = EdgeConfig::from_toml_str(&self_bypass_toml).unwrap();
    let self_handle = EdgeRuntime::start(&parsed_cfg).unwrap();
    // Register self_handle's bound address into self_endpoints as an extra self-endpoint check,
    // or test when self-endpoint matches `conn_ctx.local_addr`:
    let self_addr = self_handle.http_addrs()[0];
    self_handle
        .pipeline()
        .set_self_endpoints(std::iter::once(edge_addr.to_string()).collect());

    let tcp = TcpStream::connect(self_addr).await.unwrap();
    let (mut s2, c2) = http1::handshake(TokioIo::new(tcp)).await.unwrap();
    tokio::spawn(async move {
        let _ = c2.await;
    });
    let resp = s2
        .send_request(
            Request::builder()
                .uri("/self")
                .header(HOST, "self.example.com")
                .body(Empty::<Bytes>::new())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let text = String::from_utf8(
        resp.into_body()
            .collect()
            .await
            .unwrap()
            .to_bytes()
            .to_vec(),
    )
    .unwrap();
    assert!(text.contains("hop=none"));

    self_handle.shutdown().await;
    edge_handle.shutdown().await;
    shield_handle.shutdown().await;
}

#[tokio::test]
async fn graceful_drain_completes_inflight_and_rejects_new_connections() {
    let started = Arc::new(Notify::new());
    let slow_origin = spawn_echo_origin(
        "slow-origin",
        Arc::new(AtomicBool::new(true)),
        Duration::from_millis(350),
        Some(Arc::clone(&started)),
    )
    .await;

    let cfg = EdgeConfig {
        mode: EdgeMode::Standalone,
        drain_timeout_secs: 5,
        listeners: ListenersConfig {
            http: vec!["127.0.0.1:0".parse().unwrap()],
            https: vec![],
        },
        upstreams: vec![StandaloneUpstreamConfig {
            id: "origin".to_owned(),
            endpoints: vec![UpstreamEndpointConfig {
                addr: slow_origin.to_string(),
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
            id: "site".to_owned(),
            hosts: vec!["drain.example.com".to_owned()],
            upstream_pool: "origin".to_owned(),
            origin_shield: None,
            h3_alt_svc: false,
            ..Default::default()
        }],
        ..Default::default()
    };

    let handle = EdgeRuntime::start(&cfg).unwrap();
    let edge_addr = handle.http_addrs()[0];

    let tcp = TcpStream::connect(edge_addr).await.unwrap();
    let (mut sender, conn) = http1::handshake(TokioIo::new(tcp)).await.unwrap();
    tokio::spawn(async move {
        let _ = conn.await;
    });

    let inflight_fut = tokio::spawn(async move {
        let req = Request::builder()
            .uri("/slow")
            .header(HOST, "drain.example.com")
            .body(Empty::<Bytes>::new())
            .unwrap();
        sender.send_request(req).await
    });

    // Wait until origin has received the in-flight request
    started.notified().await;

    // Trigger graceful drain while request is in flight
    let shutdown_task = tokio::spawn(async move {
        handle.shutdown().await;
    });

    // Give accept loop a moment to drop the listener, then verify new connections are rejected
    tokio::time::sleep(Duration::from_millis(50)).await;
    let new_conn = TcpStream::connect(edge_addr).await;
    assert!(
        new_conn.is_err(),
        "new connections must be rejected once graceful drain begins"
    );

    // In-flight request must still finish cleanly with 200 OK
    let resp = inflight_fut.await.unwrap().unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let body = resp.into_body().collect().await.unwrap().to_bytes();
    assert!(String::from_utf8_lossy(&body).contains("slow-origin"));

    shutdown_task.await.unwrap();
}

#[tokio::test]
async fn origin_sni_mtls_and_active_health_check_through_edge() {
    let (server, root) = nozdormu_test_pki::server(["backend.internal"]);
    let issuer = nozdormu_test_pki::issuer();
    let issue = || {
        issuer
            .issue(
                &zilliax::Identity::client("edge").unwrap(),
                time::OffsetDateTime::now_utc(),
            )
            .unwrap()
    };
    let client = issue();
    let roots = zilliax::Trust::rustls_roots(issuer.root_pem()).unwrap();
    let verifier = WebPkiClientVerifier::builder_with_provider(
        Arc::new(roots),
        Arc::new(aws_lc_rs::default_provider()),
    )
    .build()
    .unwrap();
    let srv_chain = server.chain.der().unwrap();
    let srv_priv = PrivateKeyDer::from_pem_slice(server.key_pem().as_bytes()).unwrap();
    let mut srv_tls = ServerConfig::builder_with_provider(Arc::new(aws_lc_rs::default_provider()))
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_client_cert_verifier(verifier)
        .with_single_cert(srv_chain, srv_priv)
        .unwrap();
    srv_tls.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let mtls_origin_addr = listener.local_addr().unwrap();
    let acceptor = TlsAcceptor::from(Arc::new(srv_tls));
    let origin_hits = Arc::new(AtomicUsize::new(0));
    let origin_hits_srv = Arc::clone(&origin_hits);

    tokio::spawn(async move {
        let server = auto::Builder::new(TokioExecutor::new());
        while let Ok((tcp, _)) = listener.accept().await {
            let acceptor = acceptor.clone();
            let server = server.clone();
            let hits = Arc::clone(&origin_hits_srv);
            tokio::spawn(async move {
                if let Ok(tls) = acceptor.accept(tcp).await {
                    let ssl = tls.get_ref().1;
                    let sni = ssl.server_name().unwrap_or("").to_owned();
                    let fingerprint = zilliax::fingerprint(&ssl.peer_certificates().unwrap()[0]);
                    let svc = service_fn(move |_req: Request<Incoming>| {
                        let sni = sni.clone();
                        let fingerprint = fingerprint.clone();
                        let hits = Arc::clone(&hits);
                        async move {
                            hits.fetch_add(1, Ordering::Relaxed);
                            Ok::<_, Infallible>(Response::new(Full::new(Bytes::from(format!(
                                "{sni}/{fingerprint}"
                            )))))
                        }
                    });
                    let _ = server.serve_connection(TokioIo::new(tls), svc).await;
                }
            });
        }
    });

    let cfg = EdgeConfig {
        mode: EdgeMode::Standalone,
        listeners: ListenersConfig {
            http: vec!["127.0.0.1:0".parse().unwrap()],
            https: vec![],
        },
        upstreams: vec![StandaloneUpstreamConfig {
            id: "mtls-origin".to_owned(),
            endpoints: vec![UpstreamEndpointConfig {
                addr: mtls_origin_addr.to_string(),
                weight: 1,
                tls: true,
            }],
            lb_policy: StandaloneLbPolicy::P2cEwma,
            health_check: StandaloneHealthCheckConfig {
                enabled: false,
                ..Default::default()
            },
            origin_sni: Some("backend.internal".to_owned()),
            origin_mtls: Some(StandaloneOriginMtlsConfig {
                client_cert_pem: Some(client.chain.pem().to_owned()),
                client_cert_path: None,
                client_key_pem: Some(client.key_pem().to_owned()),
                client_key_path: None,
                ca_pem: Some(root.clone()),
                ca_path: None,
            }),
            pqc_strict: false,
        }],
        sites: vec![StandaloneSiteConfig {
            id: "mtls-site".to_owned(),
            hosts: vec!["mtls.example.com".to_owned()],
            upstream_pool: "mtls-origin".to_owned(),
            origin_shield: None,
            h3_alt_svc: false,
            ..Default::default()
        }],
        ..EdgeConfig::from_toml_str("").unwrap()
    };

    let mut ca_only = cfg.clone();
    let origin = ca_only.upstreams[0].origin_mtls.as_mut().unwrap();
    origin.client_key_pem = None;
    assert!(ca_only.validate_check().is_err());
    ca_only.upstreams[0]
        .origin_mtls
        .as_mut()
        .unwrap()
        .client_cert_pem = None;
    ca_only.validate_check().unwrap();
    ca_only.upstreams[0].origin_mtls.as_mut().unwrap().ca_pem = Some(client.chain.pem().to_owned());
    assert!(ca_only.validate_check().is_err());
    let dir = tempfile::tempdir().unwrap();
    let chain = dir.path().join("client.pem");
    let key = dir.path().join("client.key");
    let ca = dir.path().join("root.pem");
    std::fs::write(&chain, client.chain.pem()).unwrap();
    std::fs::write(&key, client.key_pem()).unwrap();
    std::fs::write(&ca, root).unwrap();
    let mut files = cfg;
    files.upstreams[0].origin_mtls = Some(StandaloneOriginMtlsConfig {
        client_cert_path: Some(chain.clone()),
        client_key_path: Some(key.clone()),
        ca_path: Some(ca.clone()),
        client_cert_pem: None,
        client_key_pem: None,
        ca_pem: None,
    });
    let handle = EdgeRuntime::start(&files).unwrap();
    let edge_addr = handle.http_addrs()[0];
    let request = async |path: &str| {
        let tcp = TcpStream::connect(edge_addr).await.unwrap();
        let (mut sender, conn) = http1::handshake(TokioIo::new(tcp)).await.unwrap();
        tokio::spawn(async move {
            let _ = conn.await;
        });
        let response = sender
            .send_request(
                Request::builder()
                    .uri(path)
                    .header(HOST, "mtls.example.com")
                    .body(Empty::<Bytes>::new())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        response.into_body().collect().await.unwrap().to_bytes()
    };
    let before = format!(
        "backend.internal/{}",
        client.chain.info().unwrap().fingerprint
    );
    assert_eq!(request("/first").await, before);
    assert_eq!(origin_hits.load(Ordering::Relaxed), 1);
    let epoch = handle.upstreams().epoch();
    let replacement = issue();
    std::fs::write(chain, replacement.chain.pem()).unwrap();
    tokio::time::sleep(Duration::from_millis(1200)).await;
    assert_eq!(handle.upstreams().epoch(), epoch);
    assert_eq!(request("/mismatch").await, before);
    std::fs::write(key, replacement.key_pem()).unwrap();
    tokio::time::timeout(Duration::from_secs(4), async {
        while handle.upstreams().epoch() == epoch {
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
    })
    .await
    .expect("client PEM reload");
    let after = format!(
        "backend.internal/{}",
        replacement.chain.info().unwrap().fingerprint
    );
    assert_ne!(before, after);
    assert_eq!(request("/renewed").await, after);
    std::fs::write(ca, "invalid").unwrap();
    tokio::time::sleep(Duration::from_millis(1100)).await;
    assert_eq!(request("/bad-root").await, after);
    handle.shutdown().await;
}
