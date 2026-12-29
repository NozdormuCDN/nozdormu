#![allow(clippy::unwrap_used, clippy::expect_used, clippy::too_many_lines)]
//! Gate 2 Challenger empirical probes for `nozdormu-edge-h3`:
//! - Unknown host -> 404 over HTTP/3
//! - Hop-by-hop headers (`Connection`, `Transfer-Encoding`, `Keep-Alive`) from origin stripped cleanly
//! - Large (> 2 MiB) HTTP/3 POST upload and response streaming
//! - Abrupt QUIC stream reset (`stop_sending`) mid-request leaving H3 endpoint healthy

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
use nozdormu_proto::tls::{CLASSICAL_KX_GROUPS, pqc_priority_provider};
use nozdormu_proto::{
    CachePolicyConfig, CompressionConfig, EdgeSiteConfig, EdgeUpstreamPoolConfig,
    HealthCheckConfig, IpAclConfig, LbPolicy, SiteId, SiteWafBinding, TenantId, UpstreamEndpoint,
    UpstreamPoolId,
};
use rcgen::{
    CertificateParams, ExtendedKeyUsagePurpose, KeyPair, KeyUsagePurpose, PKCS_ECDSA_P256_SHA256,
    PKCS_ML_DSA_65,
};
use rustls::SignatureScheme;
use rustls::crypto::aws_lc_rs;
use rustls::pki_types::CertificateDer;
use rustls::pki_types::ServerName;
use rustls::pki_types::pem::PemObject as _;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio::sync::watch;
use tokio::task::JoinSet;

#[derive(Debug)]
struct TrustAll;

impl rustls::client::danger::ServerCertVerifier for TrustAll {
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

async fn spawn_echo_len_origin() -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        while let Ok((mut tcp, _)) = listener.accept().await {
            tokio::spawn(async move {
                let mut buf = Vec::new();
                let mut tmp = vec![0u8; 64 * 1024];
                let mut header_end = None;
                let mut content_len = 0usize;
                loop {
                    let n = tcp.read(&mut tmp).await.unwrap_or(0);
                    if n == 0 {
                        return;
                    }
                    buf.extend_from_slice(&tmp[..n]);
                    if header_end.is_none()
                        && let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n")
                    {
                        header_end = Some(pos + 4);
                        let hdr_str = String::from_utf8_lossy(&buf[..pos]);
                        for line in hdr_str.lines() {
                            if let Some((k, v)) = line.split_once(':')
                                && k.trim().eq_ignore_ascii_case("content-length")
                            {
                                content_len = v.trim().parse().unwrap_or(0);
                            }
                        }
                    }
                    if let Some(hend) = header_end
                        && buf.len() >= hend + content_len
                    {
                        break;
                    }
                }
                let hend = header_end.unwrap();
                let body_len = buf.len() - hend;
                // Intentionally emit hop-by-hop headers to verify H3 strips them cleanly
                let reply = format!("len={body_len}");
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nConnection: keep-alive\r\nKeep-Alive: timeout=5\r\nContent-Length: {}\r\n\r\n{}",
                    reply.len(),
                    reply
                );
                let _ = tcp.write_all(resp.as_bytes()).await;
            });
        }
    });
    addr
}

#[tokio::test]
async fn h3_handles_unknown_host_hop_by_hop_stripping_large_body_and_abrupt_reset() {
    let origin_addr = spawn_echo_len_origin().await;

    let rcgen::CertifiedKey { cert, signing_key } =
        rcgen::generate_simple_self_signed(vec!["h3-probe.example.com".to_owned()]).unwrap();
    let ck = certified_key_from_pem_strs(&cert.pem(), &signing_key.serialize_pem()).unwrap();
    let mut table = CertRoutingTable::new();
    table
        .insert_subject("h3-probe.example.com", ck)
        .expect("valid test identity");
    let tls_state =
        Arc::new(TlsIngressState::new(Arc::new(SniCertRouter::with_table(table))).unwrap());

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
        hosts: vec!["h3-probe.example.com".to_owned()],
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
        h3_alt_svc: false,
    }]));

    let udp = UdpSocket::bind("127.0.0.1:0").unwrap();
    udp.set_nonblocking(true).unwrap();
    let h3_addr = udp.local_addr().unwrap();
    let endpoint = bind_h3_endpoint(udp, &tls_state).unwrap();
    let (shutdown_tx, shutdown_rx) = watch::channel(false);
    let srv_task = tokio::spawn(serve_h3_endpoint(
        endpoint,
        pipeline,
        shutdown_rx,
        ServerDrainConfig {
            drain_timeout: Duration::from_secs(2),
        },
    ));

    let mut tls_cfg =
        rustls::ClientConfig::builder_with_provider(Arc::new(aws_lc_rs::default_provider()))
            .with_protocol_versions(&[&rustls::version::TLS13])
            .unwrap()
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(TrustAll))
            .with_no_client_auth();
    tls_cfg.alpn_protocols = vec![b"h3".to_vec()];
    let mut client_ep = quinn::Endpoint::client(SocketAddr::from(([127, 0, 0, 1], 0))).unwrap();
    client_ep.set_default_client_config(quinn::ClientConfig::new(Arc::new(
        quinn::crypto::rustls::QuicClientConfig::try_from(tls_cfg).unwrap(),
    )));

    let conn = client_ep
        .connect(h3_addr, "h3-probe.example.com")
        .unwrap()
        .await
        .unwrap();
    let (mut driver, mut send_req) = h3::client::new(h3_quinn::Connection::new(conn))
        .await
        .unwrap();
    let driver_task = tokio::spawn(async move {
        let _ = std::future::poll_fn(|cx| driver.poll_close(cx)).await;
    });

    // 1. Unknown Host -> 404 cleanly
    let mut s_unknown = send_req
        .send_request(
            Request::builder()
                .method(Method::GET)
                .uri("https://unknown.example.com/test")
                .body(())
                .unwrap(),
        )
        .await
        .unwrap();
    s_unknown.finish().await.unwrap();
    let r_unknown = s_unknown.recv_response().await.unwrap();
    assert_eq!(r_unknown.status(), StatusCode::NOT_FOUND);

    // 2. Abrupt client stream drop mid-body without finish()
    let mut s_abort = send_req
        .send_request(
            Request::builder()
                .method(Method::POST)
                .uri("https://h3-probe.example.com/abort")
                .header("content-length", "1000")
                .body(())
                .unwrap(),
        )
        .await
        .unwrap();
    s_abort
        .send_data(Bytes::from_static(b"partial"))
        .await
        .unwrap();
    s_abort.stop_sending(h3::error::Code::H3_REQUEST_CANCELLED);
    drop(s_abort);

    // 3. Large 2.5 MiB POST body over H3 + hop-by-hop headers stripped from response
    let large_len = 2 * 1024 * 1024 + 512 * 1024;
    let large_body = vec![0x41u8; large_len];
    let mut s_large = send_req
        .send_request(
            Request::builder()
                .method(Method::POST)
                .uri("https://h3-probe.example.com/large")
                .header("content-length", large_len.to_string())
                .body(())
                .unwrap(),
        )
        .await
        .unwrap();
    for chunk in large_body.chunks(128 * 1024) {
        s_large
            .send_data(Bytes::copy_from_slice(chunk))
            .await
            .unwrap();
    }
    s_large.finish().await.unwrap();
    let r_large = s_large.recv_response().await.unwrap();
    assert_eq!(r_large.status(), StatusCode::OK);
    assert!(!r_large.headers().contains_key(http::header::CONNECTION));
    assert!(!r_large.headers().contains_key("keep-alive"));
    let mut resp_bytes = Vec::new();
    while let Some(mut d) = s_large.recv_data().await.unwrap() {
        resp_bytes.extend_from_slice(&d.copy_to_bytes(d.remaining()));
    }
    assert_eq!(
        String::from_utf8_lossy(&resp_bytes),
        format!("len={large_len}")
    );

    drop(send_req);
    let _ = driver_task.await;
    let _ = shutdown_tx.send(true);
    client_ep.wait_idle().await;
    srv_task.await.unwrap();
}

#[derive(Debug)]
struct SchemeObservingVerifier {
    allow_mldsa: bool,
    seen: std::sync::Mutex<Vec<(CertificateDer<'static>, Option<SignatureScheme>)>>,
}

impl SchemeObservingVerifier {
    fn new(allow_mldsa: bool) -> Self {
        Self {
            allow_mldsa,
            seen: std::sync::Mutex::new(Vec::new()),
        }
    }

    fn observations(&self) -> Vec<(CertificateDer<'static>, Option<SignatureScheme>)> {
        self.seen.lock().unwrap().clone()
    }
}

impl rustls::client::danger::ServerCertVerifier for SchemeObservingVerifier {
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
            .push((end_entity.clone().into_owned(), None));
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
        if let Some(last) = self.seen.lock().unwrap().last_mut() {
            last.1 = Some(dss.scheme);
        }
        rustls::crypto::verify_tls13_signature(
            message,
            cert,
            dss,
            &pqc_priority_provider().signature_verification_algorithms,
        )
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        let schemes = pqc_priority_provider()
            .signature_verification_algorithms
            .supported_schemes();
        if self.allow_mldsa {
            schemes
        } else {
            schemes
                .into_iter()
                .filter(|s| {
                    !matches!(
                        s,
                        SignatureScheme::ML_DSA_44
                            | SignatureScheme::ML_DSA_65
                            | SignatureScheme::ML_DSA_87
                    )
                })
                .collect()
        }
    }
}

fn gen_cert_with_alg(
    san: &str,
    alg: &'static rcgen::SignatureAlgorithm,
) -> (String, String, CertificateDer<'static>) {
    let mut params = CertificateParams::new(vec![san.to_owned()]).unwrap();
    params.key_usages = vec![KeyUsagePurpose::DigitalSignature];
    params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];
    let key = KeyPair::generate_for(alg).unwrap();
    let cert = params.self_signed(&key).unwrap();
    let pem = cert.pem();
    let der = CertificateDer::pem_slice_iter(pem.as_bytes())
        .next()
        .unwrap()
        .unwrap();
    (pem, key.serialize_pem(), der)
}

fn build_h3_client_endpoint(
    pqc_kx: bool,
    allow_mldsa: bool,
) -> (quinn::Endpoint, Arc<SchemeObservingVerifier>) {
    let verifier = Arc::new(SchemeObservingVerifier::new(allow_mldsa));
    let provider = if pqc_kx {
        pqc_priority_provider()
    } else {
        let mut p = aws_lc_rs::default_provider();
        p.kx_groups = CLASSICAL_KX_GROUPS.to_vec();
        Arc::new(p)
    };
    let mut tls_cfg = rustls::ClientConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])
        .unwrap()
        .dangerous()
        .with_custom_certificate_verifier(Arc::clone(&verifier) as Arc<_>)
        .with_no_client_auth();
    tls_cfg.alpn_protocols = vec![b"h3".to_vec()];
    tls_cfg.resumption = rustls::client::Resumption::disabled();

    let quic_crypto = quinn::crypto::rustls::QuicClientConfig::try_from(tls_cfg).unwrap();
    let mut ep = quinn::Endpoint::client(SocketAddr::from(([127, 0, 0, 1], 0))).unwrap();
    ep.set_default_client_config(quinn::ClientConfig::new(Arc::new(quic_crypto)));
    (ep, verifier)
}

async fn run_h3_get(ep: &quinn::Endpoint, addr: SocketAddr, host: &str) -> Result<(), String> {
    let conn = tokio::time::timeout(
        Duration::from_secs(3),
        ep.connect(addr, host).map_err(|e| e.to_string())?,
    )
    .await
    .map_err(|_| "connect timeout".to_owned())?
    .map_err(|e| e.to_string())?;
    let (mut drv, mut send_req) = h3::client::new(h3_quinn::Connection::new(conn))
        .await
        .map_err(|e| e.to_string())?;
    let drv_task = tokio::spawn(async move {
        let _ = std::future::poll_fn(|cx| drv.poll_close(cx)).await;
    });
    let mut stream = send_req
        .send_request(
            Request::builder()
                .method(Method::GET)
                .uri(format!("https://{host}/probe"))
                .body(())
                .map_err(|e| e.to_string())?,
        )
        .await
        .map_err(|e| e.to_string())?;
    stream.finish().await.map_err(|e| e.to_string())?;
    let resp = stream.recv_response().await.map_err(|e| e.to_string())?;
    if resp.status() != StatusCode::OK {
        let mut msg = Vec::new();
        while let Ok(Some(mut chunk)) = stream.recv_data().await {
            let b = chunk.copy_to_bytes(chunk.remaining());
            msg.extend_from_slice(&b);
        }
        return Err(format!(
            "unexpected status {}: {}",
            resp.status(),
            String::from_utf8_lossy(&msg)
        ));
    }
    while let Some(mut chunk) = stream.recv_data().await.map_err(|e| e.to_string())? {
        let _ = chunk.copy_to_bytes(chunk.remaining());
    }
    drop(send_req);
    let _ = drv_task.await;
    Ok(())
}

#[tokio::test]
async fn h3_concurrent_dual_cert_pqc_vs_classical_and_strict_enforcement() {
    let origin_addr = spawn_echo_len_origin().await;

    let (ec_pem, ec_key, ec_der) =
        gen_cert_with_alg("h3-conc.example.com", &PKCS_ECDSA_P256_SHA256);
    let (pq_pem, pq_key, pq_der) = gen_cert_with_alg("h3-conc.example.com", &PKCS_ML_DSA_65);
    let (ip_ec_pem, ip_ec_key, ip_ec_der) = gen_cert_with_alg("127.0.0.1", &PKCS_ECDSA_P256_SHA256);
    let (ip_pq_pem, ip_pq_key, ip_pq_der) = gen_cert_with_alg("127.0.0.1", &PKCS_ML_DSA_65);

    let mut table = CertRoutingTable::new();
    table
        .insert_subject(
            "h3-conc.example.com",
            certified_key_from_pem_strs(&ec_pem, &ec_key).unwrap(),
        )
        .expect("valid test identity");
    table
        .insert_subject(
            "h3-conc.example.com",
            certified_key_from_pem_strs(&pq_pem, &pq_key).unwrap(),
        )
        .expect("valid test identity");
    table
        .insert_subject(
            "127.0.0.1",
            certified_key_from_pem_strs(&ip_ec_pem, &ip_ec_key).unwrap(),
        )
        .expect("valid test identity");
    table
        .insert_subject(
            "127.0.0.1",
            certified_key_from_pem_strs(&ip_pq_pem, &ip_pq_key).unwrap(),
        )
        .expect("valid test identity");
    let tls_state =
        Arc::new(TlsIngressState::new(Arc::new(SniCertRouter::with_table(table))).unwrap());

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
        id: SiteId::new("s-conc"),
        tenant_id: TenantId::new("t1"),
        hosts: vec!["h3-conc.example.com".to_owned(), "127.0.0.1".to_owned()],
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
        h3_alt_svc: false,
    }]));

    // 1. Permissive endpoint (h3_pqc_strict = false): 8 PQC + 8 classical clients racing concurrently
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

    let (pqc_ep, pqc_obs) = build_h3_client_endpoint(true, true);
    let (cls_ep, cls_obs) = build_h3_client_endpoint(false, false);

    let mut join_set = JoinSet::new();
    for i in 0..8 {
        let ep = pqc_ep.clone();
        join_set.spawn(async move {
            (
                "pqc",
                i,
                run_h3_get(&ep, addr_perm, "h3-conc.example.com").await,
            )
        });
        let ep2 = cls_ep.clone();
        join_set.spawn(async move {
            (
                "cls",
                i,
                run_h3_get(&ep2, addr_perm, "h3-conc.example.com").await,
            )
        });
    }
    while let Some(res) = join_set.join_next().await {
        let (kind, idx, outcome) = res.unwrap();
        assert!(
            outcome.is_ok(),
            "concurrent {kind} client #{idx} failed: {outcome:?}"
        );
    }

    let pqc_seen = pqc_obs.observations();
    assert_eq!(pqc_seen.len(), 8);
    for (cert, scheme) in pqc_seen {
        assert_eq!(cert, pq_der);
        assert_eq!(scheme, Some(SignatureScheme::ML_DSA_65));
    }
    let cls_seen = cls_obs.observations();
    assert_eq!(cls_seen.len(), 8);
    for (cert, scheme) in cls_seen {
        assert_eq!(cert, ec_der);
        assert_eq!(scheme, Some(SignatureScheme::ECDSA_NISTP256_SHA256));
    }

    // No-SNI IP literal (127.0.0.1) dual-cert over H3
    run_h3_get(&pqc_ep, addr_perm, "127.0.0.1").await.unwrap();
    assert_eq!(pqc_obs.observations().last().unwrap().0, ip_pq_der);
    run_h3_get(&cls_ep, addr_perm, "127.0.0.1").await.unwrap();
    assert_eq!(cls_obs.observations().last().unwrap().0, ip_ec_der);

    let _ = tx_perm.send(true);
    pqc_ep.wait_idle().await;
    cls_ep.wait_idle().await;
    srv_perm.await.unwrap();

    // 2. Strict endpoint (h3_pqc_strict = true): PQC succeeds concurrently; classical-KX rejected
    let udp_strict = UdpSocket::bind("127.0.0.1:0").unwrap();
    udp_strict.set_nonblocking(true).unwrap();
    let addr_strict = udp_strict.local_addr().unwrap();
    let ep_strict = bind_h3_endpoint_with_pqc(udp_strict, &tls_state, true).unwrap();
    let (tx_strict, rx_strict) = watch::channel(false);
    let srv_strict = tokio::spawn(serve_h3_endpoint(
        ep_strict,
        pipeline,
        rx_strict,
        ServerDrainConfig {
            drain_timeout: Duration::from_secs(2),
        },
    ));

    let (pqc_strict_ep, pqc_strict_obs) = build_h3_client_endpoint(true, true);
    let (cls_kx_ec_sig_ep, _) = build_h3_client_endpoint(false, false);
    let (cls_kx_pq_sig_ep, _) = build_h3_client_endpoint(false, true);

    let mut strict_set = JoinSet::new();
    for i in 0..4 {
        let ep_ok = pqc_strict_ep.clone();
        strict_set.spawn(async move {
            (
                "pqc-ok",
                i,
                run_h3_get(&ep_ok, addr_strict, "h3-conc.example.com").await,
            )
        });
        let ep_rej1 = cls_kx_ec_sig_ep.clone();
        strict_set.spawn(async move {
            (
                "cls-kx-ec",
                i,
                run_h3_get(&ep_rej1, addr_strict, "h3-conc.example.com").await,
            )
        });
        let ep_rej2 = cls_kx_pq_sig_ep.clone();
        strict_set.spawn(async move {
            (
                "cls-kx-pq",
                i,
                run_h3_get(&ep_rej2, addr_strict, "h3-conc.example.com").await,
            )
        });
    }

    while let Some(res) = strict_set.join_next().await {
        let (kind, idx, outcome) = res.unwrap();
        if kind == "pqc-ok" {
            assert!(
                outcome.is_ok(),
                "strict PQC H3 client #{idx} failed: {outcome:?}"
            );
        } else {
            assert!(
                outcome.is_err(),
                "h3_pqc_strict=true must reject {kind} client #{idx}"
            );
        }
    }
    assert_eq!(pqc_strict_obs.observations().len(), 4);

    let _ = tx_strict.send(true);
    pqc_strict_ep.wait_idle().await;
    cls_kx_ec_sig_ep.wait_idle().await;
    cls_kx_pq_sig_ep.wait_idle().await;
    srv_strict.await.unwrap();
}
