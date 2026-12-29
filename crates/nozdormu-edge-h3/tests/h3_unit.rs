//! Integration tests for `nozdormu-edge-h3`: pure-Rust `aws-lc-rs` QUIC/HTTP/3 transport,
//! streaming request/response adaptation, `SniCertRouter` hot-reload, and graceful drain.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::too_many_lines,
    clippy::similar_names
)]

use std::net::{SocketAddr, UdpSocket};
use std::sync::Arc;
use std::time::Duration;

use bytes::{Buf as _, Bytes};
use http::{Method, Request, StatusCode};
use nozdormu_edge_h3::{bind_h3_endpoint, bind_h3_endpoint_with_pqc, serve_h3_endpoint};
use nozdormu_edge_proxy::{ProxyPipeline, ServerDrainConfig, SiteTable};
use nozdormu_edge_tls::{
    CertRoutingTable, SniCertRouter, TlsIngressState, certified_key_from_pem_strs,
};
use nozdormu_edge_upstream::UpstreamPoolManager;
use nozdormu_proto::{
    CachePolicyConfig, CompressionConfig, EdgeSiteConfig, EdgeUpstreamPoolConfig,
    HealthCheckConfig, IpAclConfig, LbPolicy, SiteId, SiteWafBinding, TenantId, UpstreamEndpoint,
    UpstreamPoolId,
};
use rustls::crypto::aws_lc_rs;
use rustls::pki_types::pem::PemObject as _;
use rustls::pki_types::{CertificateDer, ServerName};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio::sync::{Notify, watch};

#[derive(Debug)]
struct CaptureServerCertVerifier {
    seen: std::sync::Mutex<Vec<CertificateDer<'static>>>,
}

impl CaptureServerCertVerifier {
    fn new() -> Self {
        Self {
            seen: std::sync::Mutex::new(Vec::new()),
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

fn make_h3_client_endpoint(verifier: Arc<CaptureServerCertVerifier>) -> quinn::Endpoint {
    let mut tls_cfg =
        rustls::ClientConfig::builder_with_provider(Arc::new(aws_lc_rs::default_provider()))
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

async fn spawn_raw_echo_origin(delay: Duration, started: Option<Arc<Notify>>) -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        while let Ok((mut tcp, _)) = listener.accept().await {
            let started = started.clone();
            tokio::spawn(async move {
                let mut buf = vec![0u8; 4096];
                let n = tcp.read(&mut buf).await.unwrap_or(0);
                if n == 0 {
                    return;
                }
                let raw = String::from_utf8_lossy(&buf[..n]);
                if raw.contains("/drain") {
                    if let Some(n) = started {
                        n.notify_one();
                    }
                    if !delay.is_zero() {
                        tokio::time::sleep(delay).await;
                    }
                }
                let body_part = raw.split("\r\n\r\n").nth(1).unwrap_or("");
                let reply_body = format!("echo:{body_part}");
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                    reply_body.len(),
                    reply_body
                );
                let _ = tcp.write_all(resp.as_bytes()).await;
            });
        }
    });
    addr
}

#[tokio::test]
async fn h3_post_body_cert_hot_reload_and_graceful_drain() {
    let started = Arc::new(Notify::new());
    let origin_addr =
        spawn_raw_echo_origin(Duration::from_millis(80), Some(Arc::clone(&started))).await;

    let (pem1, key1, der1) = gen_cert("h3.example.com");
    let (pem2, key2, der2) = gen_cert("h3.example.com");
    let cert1 = certified_key_from_pem_strs(&pem1, &key1).unwrap();
    let cert2 = certified_key_from_pem_strs(&pem2, &key2).unwrap();

    let mut table1 = CertRoutingTable::new();
    table1
        .insert_subject("h3.example.com", cert1)
        .expect("valid test identity");
    let sni_router = Arc::new(SniCertRouter::with_table(table1));
    let tls_state = Arc::new(TlsIngressState::new(Arc::clone(&sni_router)).unwrap());

    let upstreams = Arc::new(
        UpstreamPoolManager::from_configs(&[EdgeUpstreamPoolConfig {
            id: UpstreamPoolId::new("origin"),
            endpoints: vec![UpstreamEndpoint {
                addr: origin_addr.to_string(),
                weight: 1,
                tls: false,
            }],
            lb_policy: LbPolicy::P2cEwma,
            health_check: HealthCheckConfig {
                enabled: false,
                ..Default::default()
            },
            origin_sni: None,
            origin_mtls: None,
            pqc_strict: false,
        }])
        .unwrap(),
    );

    let pipeline = Arc::new(ProxyPipeline::new(
        upstreams,
        tls_state.challenges().clone(),
    ));
    pipeline.reload_sites(SiteTable::from_sites(&[EdgeSiteConfig {
        automatic_https: std::collections::BTreeMap::new(),
        id: SiteId::new("s1"),
        tenant_id: TenantId::new("t1"),
        hosts: vec!["h3.example.com".to_owned()],
        upstream_pool: UpstreamPoolId::new("origin"),
        origin_shield: None,
        cache_policy: CachePolicyConfig {
            enabled: false,
            ..Default::default()
        },
        rules: Vec::new(),
        acl: IpAclConfig::default(),
        rate_limit: None,
        url_auth: None,
        compression: CompressionConfig::default(),
        waf: SiteWafBinding::default(),
        h3_alt_svc: true,
    }]));

    let udp_sock = UdpSocket::bind("127.0.0.1:0").unwrap();
    udp_sock.set_nonblocking(true).unwrap();
    let h3_addr = udp_sock.local_addr().unwrap();
    let endpoint = bind_h3_endpoint(udp_sock, &tls_state).unwrap();

    let (shutdown_tx, shutdown_rx) = watch::channel(false);
    let server_task = tokio::spawn(serve_h3_endpoint(
        endpoint,
        Arc::clone(&pipeline),
        shutdown_rx,
        ServerDrainConfig {
            drain_timeout: Duration::from_secs(3),
        },
    ));

    // 1. Connect with cert1 and stream a POST body
    let verifier = Arc::new(CaptureServerCertVerifier::new());
    let client_ep = make_h3_client_endpoint(Arc::clone(&verifier));
    let conn = client_ep
        .connect(h3_addr, "h3.example.com")
        .unwrap()
        .await
        .unwrap();
    assert_eq!(verifier.last_cert(), Some(der1));

    let (mut driver, mut send_req) = h3::client::new(h3_quinn::Connection::new(conn))
        .await
        .unwrap();
    let driver_task = tokio::spawn(async move {
        let _ = std::future::poll_fn(|cx| driver.poll_close(cx)).await;
    });

    let req = Request::builder()
        .method(Method::POST)
        .uri("https://h3.example.com/upload")
        .header("content-length", "11")
        .body(())
        .unwrap();
    let mut stream = send_req.send_request(req).await.unwrap();
    stream
        .send_data(Bytes::from_static(b"hello-world"))
        .await
        .unwrap();
    stream.finish().await.unwrap();
    let resp = stream.recv_response().await.unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let mut body = Vec::new();
    while let Some(mut chunk) = stream.recv_data().await.unwrap() {
        body.extend_from_slice(&chunk.copy_to_bytes(chunk.remaining()));
    }
    assert_eq!(&body, b"echo:hello-world");
    drop(send_req);
    let _ = driver_task.await;

    // 2. Hot-reload SniCertRouter -> new QUIC handshake observes cert2
    let mut table2 = CertRoutingTable::new();
    table2
        .insert_subject("h3.example.com", cert2)
        .expect("valid test identity");
    tls_state.reload_table(table2);

    let conn2 = client_ep
        .connect(h3_addr, "h3.example.com")
        .unwrap()
        .await
        .unwrap();
    assert_eq!(verifier.last_cert(), Some(der2));

    // 3. Start an in-flight request, trigger graceful drain, and verify it completes cleanly
    let (mut driver2, mut send_req2) = h3::client::new(h3_quinn::Connection::new(conn2))
        .await
        .unwrap();
    let driver_task2 = tokio::spawn(async move {
        let _ = std::future::poll_fn(|cx| driver2.poll_close(cx)).await;
    });

    let req2 = Request::builder()
        .method(Method::POST)
        .uri("https://h3.example.com/drain")
        .header("content-length", "5")
        .body(())
        .unwrap();
    let mut stream2 = send_req2.send_request(req2).await.unwrap();
    stream2
        .send_data(Bytes::from_static(b"drain"))
        .await
        .unwrap();
    stream2.finish().await.unwrap();

    started.notified().await;
    let _ = shutdown_tx.send(true);

    let resp2 = stream2.recv_response().await.unwrap();
    assert_eq!(resp2.status(), StatusCode::OK);
    let mut body2 = Vec::new();
    while let Some(mut chunk) = stream2.recv_data().await.unwrap() {
        body2.extend_from_slice(&chunk.copy_to_bytes(chunk.remaining()));
    }
    assert_eq!(&body2, b"echo:drain");

    drop(send_req2);
    let _ = driver_task2.await;
    client_ep.wait_idle().await;
    server_task.await.unwrap();
}

#[derive(Debug)]
struct ClassicalOnlyH3Verifier {
    seen: std::sync::Mutex<Vec<CertificateDer<'static>>>,
}

impl ClassicalOnlyH3Verifier {
    fn new() -> Self {
        Self {
            seen: std::sync::Mutex::new(Vec::new()),
        }
    }

    fn last_cert(&self) -> Option<CertificateDer<'static>> {
        self.seen.lock().unwrap().last().cloned()
    }
}

impl rustls::client::danger::ServerCertVerifier for ClassicalOnlyH3Verifier {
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
        vec![
            rustls::SignatureScheme::ECDSA_NISTP256_SHA256,
            rustls::SignatureScheme::ECDSA_NISTP384_SHA384,
            rustls::SignatureScheme::RSA_PSS_SHA256,
        ]
    }
}

fn gen_mldsa65_cert(san: &str) -> (String, String, CertificateDer<'static>) {
    let mut params = rcgen::CertificateParams::new(vec![san.to_owned()]).unwrap();
    params.key_usages = vec![rcgen::KeyUsagePurpose::DigitalSignature];
    params.extended_key_usages = vec![rcgen::ExtendedKeyUsagePurpose::ServerAuth];
    let key = rcgen::KeyPair::generate_for(&rcgen::PKCS_ML_DSA_65).unwrap();
    let cert = params.self_signed(&key).unwrap();
    let pem = cert.pem();
    let der = CertificateDer::pem_slice_iter(pem.as_bytes())
        .next()
        .unwrap()
        .unwrap();
    (pem, key.serialize_pem(), der)
}

fn make_pqc_h3_client_endpoint(verifier: Arc<CaptureServerCertVerifier>) -> quinn::Endpoint {
    let mut tls_cfg =
        rustls::ClientConfig::builder_with_provider(nozdormu_proto::tls::pqc_priority_provider())
            .with_protocol_versions(&[&rustls::version::TLS13])
            .unwrap()
            .dangerous()
            .with_custom_certificate_verifier(verifier)
            .with_no_client_auth();
    tls_cfg.alpn_protocols = vec![b"h3".to_vec()];
    tls_cfg.resumption = rustls::client::Resumption::disabled();

    let quic_crypto = quinn::crypto::rustls::QuicClientConfig::try_from(tls_cfg).unwrap();
    let mut endpoint = quinn::Endpoint::client(SocketAddr::from(([127, 0, 0, 1], 0))).unwrap();
    endpoint.set_default_client_config(quinn::ClientConfig::new(Arc::new(quic_crypto)));
    endpoint
}

fn make_classical_h3_client_endpoint(verifier: Arc<ClassicalOnlyH3Verifier>) -> quinn::Endpoint {
    let mut provider = aws_lc_rs::default_provider();
    provider.kx_groups = nozdormu_proto::tls::CLASSICAL_KX_GROUPS.to_vec();
    let mut tls_cfg = rustls::ClientConfig::builder_with_provider(Arc::new(provider))
        .with_protocol_versions(&[&rustls::version::TLS13])
        .unwrap()
        .dangerous()
        .with_custom_certificate_verifier(verifier)
        .with_no_client_auth();
    tls_cfg.alpn_protocols = vec![b"h3".to_vec()];
    tls_cfg.resumption = rustls::client::Resumption::disabled();

    let quic_crypto = quinn::crypto::rustls::QuicClientConfig::try_from(tls_cfg).unwrap();
    let mut endpoint = quinn::Endpoint::client(SocketAddr::from(([127, 0, 0, 1], 0))).unwrap();
    endpoint.set_default_client_config(quinn::ClientConfig::new(Arc::new(quic_crypto)));
    endpoint
}

#[tokio::test]
async fn h3_pqc_kx_dual_cert_mldsa_and_pqc_strict() {
    let origin_addr = spawn_raw_echo_origin(Duration::ZERO, None).await;

    let (ec_pem, ec_key, ec_der) = gen_cert("h3-dual.example.com");
    let (pq_pem, pq_key, pq_der) = gen_mldsa65_cert("h3-dual.example.com");
    let ec_ck = certified_key_from_pem_strs(&ec_pem, &ec_key).unwrap();
    let pq_ck = certified_key_from_pem_strs(&pq_pem, &pq_key).unwrap();

    let mut table = CertRoutingTable::new();
    table
        .insert_subject("h3-dual.example.com", ec_ck)
        .expect("valid test identity");
    table
        .insert_subject("h3-dual.example.com", pq_ck)
        .expect("valid test identity");
    let sni_router = Arc::new(SniCertRouter::with_table(table));
    let tls_state = Arc::new(TlsIngressState::new(sni_router).unwrap());

    let upstreams = Arc::new(
        UpstreamPoolManager::from_configs(&[EdgeUpstreamPoolConfig {
            id: UpstreamPoolId::new("origin"),
            endpoints: vec![UpstreamEndpoint {
                addr: origin_addr.to_string(),
                weight: 1,
                tls: false,
            }],
            lb_policy: LbPolicy::P2cEwma,
            health_check: HealthCheckConfig {
                enabled: false,
                ..Default::default()
            },
            origin_sni: None,
            origin_mtls: None,
            pqc_strict: false,
        }])
        .unwrap(),
    );
    let pipeline = Arc::new(ProxyPipeline::new(
        upstreams,
        tls_state.challenges().clone(),
    ));
    pipeline.reload_sites(SiteTable::from_sites(&[EdgeSiteConfig {
        automatic_https: std::collections::BTreeMap::new(),
        id: SiteId::new("s1"),
        tenant_id: TenantId::new("t1"),
        hosts: vec!["h3-dual.example.com".to_owned()],
        upstream_pool: UpstreamPoolId::new("origin"),
        origin_shield: None,
        cache_policy: CachePolicyConfig {
            enabled: false,
            ..Default::default()
        },
        rules: Vec::new(),
        acl: IpAclConfig::default(),
        rate_limit: None,
        url_auth: None,
        compression: CompressionConfig::default(),
        waf: SiteWafBinding::default(),
        h3_alt_svc: true,
    }]));

    // 1. Permissive H3 endpoint (pqc_strict = false): PQC client gets ML-DSA-65, classical client falls back to ECDSA
    let udp_perm = UdpSocket::bind("127.0.0.1:0").unwrap();
    udp_perm.set_nonblocking(true).unwrap();
    let addr_perm = udp_perm.local_addr().unwrap();
    let ep_perm = bind_h3_endpoint(udp_perm, &tls_state).unwrap();
    let (tx_perm, rx_perm) = watch::channel(false);
    let srv_perm = tokio::spawn(serve_h3_endpoint(
        ep_perm,
        Arc::clone(&pipeline),
        rx_perm,
        ServerDrainConfig {
            drain_timeout: Duration::from_secs(2),
        },
    ));

    let pqc_verifier = Arc::new(CaptureServerCertVerifier::new());
    let pqc_client = make_pqc_h3_client_endpoint(Arc::clone(&pqc_verifier));
    let conn_pqc = pqc_client
        .connect(addr_perm, "h3-dual.example.com")
        .unwrap()
        .await
        .unwrap();
    assert_eq!(pqc_verifier.last_cert(), Some(pq_der.clone()));
    let (mut drv, mut send_req) = h3::client::new(h3_quinn::Connection::new(conn_pqc))
        .await
        .unwrap();
    let drv_task = tokio::spawn(async move {
        let _ = std::future::poll_fn(|cx| drv.poll_close(cx)).await;
    });
    let mut stream = send_req
        .send_request(
            Request::builder()
                .method(Method::GET)
                .uri("https://h3-dual.example.com/ok")
                .body(())
                .unwrap(),
        )
        .await
        .unwrap();
    stream.finish().await.unwrap();
    assert_eq!(
        stream.recv_response().await.unwrap().status(),
        StatusCode::OK
    );
    drop(send_req);
    let _ = drv_task.await;

    let cls_verifier = Arc::new(ClassicalOnlyH3Verifier::new());
    let cls_client = make_classical_h3_client_endpoint(Arc::clone(&cls_verifier));
    let conn_cls = cls_client
        .connect(addr_perm, "h3-dual.example.com")
        .unwrap()
        .await
        .unwrap();
    assert_eq!(cls_verifier.last_cert(), Some(ec_der));
    conn_cls.close(0u32.into(), b"done");

    let _ = tx_perm.send(true);
    srv_perm.await.unwrap();

    // 2. Strict H3 endpoint (pqc_strict = true): PQC client succeeds, classical-only client is rejected
    let udp_strict = UdpSocket::bind("127.0.0.1:0").unwrap();
    udp_strict.set_nonblocking(true).unwrap();
    let addr_strict = udp_strict.local_addr().unwrap();
    let ep_strict = bind_h3_endpoint_with_pqc(udp_strict, &tls_state, true).unwrap();
    let (tx_strict, rx_strict) = watch::channel(false);
    let srv_strict = tokio::spawn(serve_h3_endpoint(
        ep_strict,
        Arc::clone(&pipeline),
        rx_strict,
        ServerDrainConfig {
            drain_timeout: Duration::from_secs(2),
        },
    ));

    let conn_strict_pqc = pqc_client
        .connect(addr_strict, "h3-dual.example.com")
        .unwrap()
        .await
        .unwrap();
    assert_eq!(pqc_verifier.last_cert(), Some(pq_der));
    conn_strict_pqc.close(0u32.into(), b"done");

    let conn_strict_cls = tokio::time::timeout(
        Duration::from_secs(2),
        cls_client
            .connect(addr_strict, "h3-dual.example.com")
            .unwrap(),
    )
    .await;
    // Handshake alert error or timeout both confirm rejection
    if let Ok(res) = conn_strict_cls {
        assert!(res.is_err(), "pqc_strict H3 must reject classical KX");
    }

    let _ = tx_strict.send(true);
    pqc_client.wait_idle().await;
    cls_client.wait_idle().await;
    srv_strict.await.unwrap();
}
