#![allow(clippy::unwrap_used, clippy::expect_used, clippy::too_many_lines)]
//! Gate 2 Challenger empirical probes for `nozdormu-edge-tls`:
//! - Strict slot precedence: PQ-only `exact` / `wildcard` / `ip` slots reject classical clients
//!   without leaking to wildcard or fallback `ECDSA` certificates
//! - No-SNI `local_ip` dual-cert selection and `pqc_strict = true` enforcement on TCP ingress
//! - Wildcard + exact same-family certificate replacement preserving sibling families, including
//!   atomic hot-reload via `SniCertRouter::reload_from_bundles`

use std::net::{IpAddr, Ipv4Addr};
use std::sync::Arc;

use nozdormu_edge_tls::{
    CertRoutingTable, SniCertRouter, TlsIngressState, certified_key_from_pem_strs,
};
use nozdormu_proto::tls::{CLASSICAL_KX_GROUPS, pqc_priority_provider};
use nozdormu_proto::{CertId, CertSource, EdgeCertificateBundle, SecretText, TenantId};
use rcgen::{
    CertificateParams, ExtendedKeyUsagePurpose, KeyPair, KeyUsagePurpose, PKCS_ECDSA_P256_SHA256,
    PKCS_ML_DSA_65, PKCS_ML_DSA_87,
};
use rustls::crypto::aws_lc_rs;
use rustls::pki_types::ServerName;
use rustls::sign::CertifiedKey;
use rustls::{ClientConfig, NamedGroup, SignatureScheme};
use tokio::io::AsyncWriteExt as _;
use tokio::net::{TcpListener, TcpStream};
use tokio_rustls::TlsConnector;

fn make_cert_with_alg(
    san: &str,
    alg: &'static rcgen::SignatureAlgorithm,
) -> (String, String, Arc<CertifiedKey>) {
    let mut params = CertificateParams::new(vec![san.to_owned()]).unwrap();
    params.key_usages = vec![KeyUsagePurpose::DigitalSignature];
    params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];
    let key = KeyPair::generate_for(alg).unwrap();
    let cert = params.self_signed(&key).unwrap();
    let cert_pem = cert.pem();
    let key_pem = key.serialize_pem();
    let ck = certified_key_from_pem_strs(&cert_pem, &key_pem).unwrap();
    (cert_pem, key_pem, ck)
}

#[derive(Debug)]
struct CustomSchemeVerifier {
    schemes: Vec<SignatureScheme>,
}

impl rustls::client::danger::ServerCertVerifier for CustomSchemeVerifier {
    fn verify_server_cert(
        &self,
        _end_entity: &rustls_pki_types::CertificateDer<'_>,
        _intermediates: &[rustls_pki_types::CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: rustls_pki_types::UnixTime,
    ) -> Result<rustls::client::danger::ServerCertVerified, rustls::Error> {
        Ok(rustls::client::danger::ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &rustls_pki_types::CertificateDer<'_>,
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
        cert: &rustls_pki_types::CertificateDer<'_>,
        dss: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls13_signature(
            message,
            cert,
            dss,
            &pqc_priority_provider().signature_verification_algorithms,
        )
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.schemes.clone()
    }
}

fn make_client_config(pqc_kx: bool, schemes: Vec<SignatureScheme>) -> Arc<ClientConfig> {
    let provider = if pqc_kx {
        pqc_priority_provider()
    } else {
        let mut p = aws_lc_rs::default_provider();
        p.kx_groups = CLASSICAL_KX_GROUPS.to_vec();
        Arc::new(p)
    };
    let mut cfg = ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .unwrap()
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(CustomSchemeVerifier { schemes }))
        .with_no_client_auth();
    cfg.alpn_protocols = vec![b"h2".to_vec()];
    Arc::new(cfg)
}

fn classical_schemes() -> Vec<SignatureScheme> {
    vec![
        SignatureScheme::ECDSA_NISTP256_SHA256,
        SignatureScheme::ECDSA_NISTP384_SHA384,
        SignatureScheme::RSA_PSS_SHA256,
    ]
}

fn pqc_and_classical_schemes() -> Vec<SignatureScheme> {
    vec![
        SignatureScheme::ML_DSA_87,
        SignatureScheme::ML_DSA_65,
        SignatureScheme::ML_DSA_44,
        SignatureScheme::ECDSA_NISTP256_SHA256,
        SignatureScheme::ECDSA_NISTP384_SHA384,
    ]
}

#[tokio::test]
async fn exact_and_wildcard_pq_only_slots_never_leak_to_ecdsa_wildcard_or_fallback() {
    let (_, _, exact_pq) = make_cert_with_alg("api.example.com", &PKCS_ML_DSA_65);
    let (_, _, wildcard_ec) = make_cert_with_alg("*.example.com", &PKCS_ECDSA_P256_SHA256);
    let (_, _, wc_pq_only) = make_cert_with_alg("*.pq.example.com", &PKCS_ML_DSA_65);
    let (_, _, fallback_ec) = make_cert_with_alg("fallback.local", &PKCS_ECDSA_P256_SHA256);

    let mut table = CertRoutingTable::new()
        .with_fallback(Some(Arc::clone(&fallback_ec)))
        .expect("valid test identity");
    table
        .insert_subject("api.example.com", Arc::clone(&exact_pq))
        .expect("valid test identity");
    table
        .insert_subject("*.example.com", Arc::clone(&wildcard_ec))
        .expect("valid test identity");
    table
        .insert_subject("*.pq.example.com", Arc::clone(&wc_pq_only))
        .expect("valid test identity");

    let router = Arc::new(SniCertRouter::with_table(table));

    // Router-level strict slot precedence checks (including case & trailing dot normalization)
    for host in ["api.example.com", "API.EXAMPLE.COM.", "api.example.com."] {
        assert!(
            router
                .resolve_host_for_schemes(host, &classical_schemes())
                .is_none(),
            "ECDSA-only client for `{host}` must get None, not leak to *.example.com or fallback"
        );
        assert!(Arc::ptr_eq(
            &router
                .resolve_host_for_schemes(host, &pqc_and_classical_schemes())
                .expect("PQC client matches exact ML-DSA-65"),
            &exact_pq
        ));
    }
    assert!(
        router
            .resolve_host_for_schemes("svc.pq.example.com", &classical_schemes())
            .is_none(),
        "ECDSA-only client for PQ-only wildcard must get None, not leak to fallback"
    );
    assert!(Arc::ptr_eq(
        &router
            .resolve_host_for_schemes("other.example.com", &classical_schemes())
            .expect("sibling subdomain hits wildcard ECDSA"),
        &wildcard_ec
    ));

    // Real TCP handshake verification via TlsIngressState
    let state = Arc::new(TlsIngressState::new(router).unwrap());
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();

    let srv_state = Arc::clone(&state);
    let srv = tokio::spawn(async move {
        for _ in 0..4 {
            let (tcp, _) = listener.accept().await.unwrap();
            if let Ok(mut tls) = srv_state.accept_tls(tcp).await {
                let _ = tls.shutdown().await;
            }
        }
    });

    // Even a client with PQC KX but ECDSA-only signature schemes must be rejected on api.example.com
    let pqc_kx_ecdsa_sig = TlsConnector::from(make_client_config(true, classical_schemes()));
    let res = pqc_kx_ecdsa_sig
        .connect(
            ServerName::try_from("api.example.com").unwrap(),
            TcpStream::connect(addr).await.unwrap(),
        )
        .await;
    assert!(
        res.is_err(),
        "ECDSA-only sig client must be rejected on PQ-only exact slot"
    );

    let res_wc = pqc_kx_ecdsa_sig
        .connect(
            ServerName::try_from("svc.pq.example.com").unwrap(),
            TcpStream::connect(addr).await.unwrap(),
        )
        .await;
    assert!(
        res_wc.is_err(),
        "ECDSA-only sig client must be rejected on PQ-only wildcard slot"
    );

    // Sibling subdomain resolves to wildcard ECDSA
    let tls_wc = pqc_kx_ecdsa_sig
        .connect(
            ServerName::try_from("other.example.com").unwrap(),
            TcpStream::connect(addr).await.unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(
        tls_wc.get_ref().1.peer_certificates().unwrap()[0],
        wildcard_ec.cert[0]
    );

    // PQC sig client succeeds on api.example.com with exact ML-DSA-65
    let pqc_full = TlsConnector::from(make_client_config(true, pqc_and_classical_schemes()));
    let tls_pq = pqc_full
        .connect(
            ServerName::try_from("api.example.com").unwrap(),
            TcpStream::connect(addr).await.unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(
        tls_pq.get_ref().1.peer_certificates().unwrap()[0],
        exact_pq.cert[0]
    );

    srv.await.unwrap();
    state.shutdown();
}

#[tokio::test]
async fn no_sni_local_ip_dual_cert_selection_and_pqc_strict_matrix() {
    let (_, _, ip_pq) = make_cert_with_alg("127.0.0.1", &PKCS_ML_DSA_65);
    let (_, _, ip_ec) = make_cert_with_alg("127.0.0.1", &PKCS_ECDSA_P256_SHA256);
    let (_, _, fb_ec) = make_cert_with_alg("fallback.local", &PKCS_ECDSA_P256_SHA256);
    let (_, _, ip2_pq_only) = make_cert_with_alg("127.0.0.2", &PKCS_ML_DSA_65);

    let mut table = CertRoutingTable::new()
        .with_fallback(Some(fb_ec))
        .expect("valid test identity");
    table
        .insert_subject("127.0.0.1", Arc::clone(&ip_ec))
        .expect("valid test identity");
    table
        .insert_subject("127.0.0.1", Arc::clone(&ip_pq))
        .expect("valid test identity");
    table
        .insert_subject("127.0.0.2", ip2_pq_only)
        .expect("valid test identity");
    let router = Arc::new(SniCertRouter::with_table(table));

    // PQ-only IP slot must reject ECDSA-only schemes without leaking to fallback ECDSA
    assert!(
        router
            .resolve_with_local_ip_and_schemes(
                None,
                Some(IpAddr::V4(Ipv4Addr::new(127, 0, 0, 2))),
                &classical_schemes(),
            )
            .is_none()
    );

    // 1. Permissive (pqc_strict = false): all 3 valid client profiles succeed with expected certs
    let perm_state = Arc::new(TlsIngressState::new(Arc::clone(&router)).unwrap());
    let perm_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let perm_addr = perm_listener.local_addr().unwrap();
    let srv_perm = Arc::clone(&perm_state);
    let perm_task = tokio::spawn(async move {
        for _ in 0..3 {
            let (tcp, _) = perm_listener.accept().await.unwrap();
            let mut tls = srv_perm.accept_tls(tcp).await.unwrap();
            let _ = tls.shutdown().await;
        }
    });

    // (a) PQC KX + ML-DSA sigs -> ML-DSA-65 + X25519MLKEM768
    let c_pqc_full = TlsConnector::from(make_client_config(true, pqc_and_classical_schemes()));
    let t1 = c_pqc_full
        .connect(
            ServerName::IpAddress(IpAddr::V4(Ipv4Addr::LOCALHOST).into()),
            TcpStream::connect(perm_addr).await.unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(
        t1.get_ref().1.peer_certificates().unwrap()[0],
        ip_pq.cert[0]
    );
    assert_eq!(
        t1.get_ref()
            .1
            .negotiated_key_exchange_group()
            .unwrap()
            .name(),
        NamedGroup::X25519MLKEM768
    );

    // (b) PQC KX + ECDSA-only sigs -> ECDSA + X25519MLKEM768
    let c_pqc_kx_cls_sig = TlsConnector::from(make_client_config(true, classical_schemes()));
    let t2 = c_pqc_kx_cls_sig
        .connect(
            ServerName::IpAddress(IpAddr::V4(Ipv4Addr::LOCALHOST).into()),
            TcpStream::connect(perm_addr).await.unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(
        t2.get_ref().1.peer_certificates().unwrap()[0],
        ip_ec.cert[0]
    );
    assert_eq!(
        t2.get_ref()
            .1
            .negotiated_key_exchange_group()
            .unwrap()
            .name(),
        NamedGroup::X25519MLKEM768
    );

    // (c) Classical KX + ECDSA-only sigs -> ECDSA + classical KX
    let c_cls_full = TlsConnector::from(make_client_config(false, classical_schemes()));
    let t3 = c_cls_full
        .connect(
            ServerName::IpAddress(IpAddr::V4(Ipv4Addr::LOCALHOST).into()),
            TcpStream::connect(perm_addr).await.unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(
        t3.get_ref().1.peer_certificates().unwrap()[0],
        ip_ec.cert[0]
    );
    assert!(
        !t3.get_ref()
            .1
            .negotiated_key_exchange_group()
            .unwrap()
            .name()
            .post_quantum_secure()
    );

    perm_task.await.unwrap();
    perm_state.shutdown();

    // 2. Strict (pqc_strict = true): both Classical-KX+ECDSA AND Classical-KX+ML-DSA MUST fail
    let strict_state = Arc::new(TlsIngressState::new_with_pqc(router, true).unwrap());
    let strict_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let strict_addr = strict_listener.local_addr().unwrap();
    let srv_strict = Arc::clone(&strict_state);
    let strict_task = tokio::spawn(async move {
        for _ in 0..4 {
            let (tcp, _) = strict_listener.accept().await.unwrap();
            if let Ok(mut tls) = srv_strict.accept_tls(tcp).await {
                let _ = tls.shutdown().await;
            }
        }
    });

    let ts1 = c_pqc_full
        .connect(
            ServerName::IpAddress(IpAddr::V4(Ipv4Addr::LOCALHOST).into()),
            TcpStream::connect(strict_addr).await.unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(
        ts1.get_ref().1.peer_certificates().unwrap()[0],
        ip_pq.cert[0]
    );

    let ts2 = c_pqc_kx_cls_sig
        .connect(
            ServerName::IpAddress(IpAddr::V4(Ipv4Addr::LOCALHOST).into()),
            TcpStream::connect(strict_addr).await.unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(
        ts2.get_ref().1.peer_certificates().unwrap()[0],
        ip_ec.cert[0]
    );

    // Classical KX even WITH ML-DSA signature schemes must be rejected on no-SNI local_ip path
    let c_cls_kx_pqc_sig =
        TlsConnector::from(make_client_config(false, pqc_and_classical_schemes()));
    let rej_cls_pqc_sig = c_cls_kx_pqc_sig
        .connect(
            ServerName::IpAddress(IpAddr::V4(Ipv4Addr::LOCALHOST).into()),
            TcpStream::connect(strict_addr).await.unwrap(),
        )
        .await;
    assert!(
        rej_cls_pqc_sig.is_err(),
        "pqc_strict must reject classical KX even when client offers ML-DSA signature schemes on local_ip"
    );

    let rej_cls_full = c_cls_full
        .connect(
            ServerName::IpAddress(IpAddr::V4(Ipv4Addr::LOCALHOST).into()),
            TcpStream::connect(strict_addr).await.unwrap(),
        )
        .await;
    assert!(
        rej_cls_full.is_err(),
        "pqc_strict must reject classical KX + classical sig on local_ip"
    );

    strict_task.await.unwrap();
    strict_state.shutdown();
}

#[test]
fn wildcard_and_bundle_reload_same_family_replacement_keeps_sibling_families() {
    let (ec_pem, ec_key, ec_wc) = make_cert_with_alg("*.example.com", &PKCS_ECDSA_P256_SHA256);
    let (_, _, mldsa87_wc) = make_cert_with_alg("*.example.com", &PKCS_ML_DSA_87);
    let (pq1_pem, pq1_key, mldsa65_wc_v1) = make_cert_with_alg("*.example.com", &PKCS_ML_DSA_65);
    let (pq2_pem, pq2_key, mldsa65_wc_v2) = make_cert_with_alg("*.example.com", &PKCS_ML_DSA_65);

    let mut table = CertRoutingTable::new();
    table
        .insert_subject("*.example.com", Arc::clone(&ec_wc))
        .expect("valid test identity");
    table
        .insert_subject("*.example.com", Arc::clone(&mldsa87_wc))
        .expect("valid test identity");
    table
        .insert_subject("*.example.com", Arc::clone(&mldsa65_wc_v1))
        .expect("valid test identity");
    // Replace ML-DSA-65 only: ML-DSA-87 and ECDSA must stay untouched
    table
        .insert_subject("*.example.com", Arc::clone(&mldsa65_wc_v2))
        .expect("valid test identity");

    assert!(Arc::ptr_eq(
        &table
            .resolve_host_for_schemes("app.example.com", &[SignatureScheme::ML_DSA_65])
            .expect("replaced ml-dsa-65"),
        &mldsa65_wc_v2
    ));
    assert!(Arc::ptr_eq(
        &table
            .resolve_host_for_schemes("app.example.com", &[SignatureScheme::ML_DSA_87])
            .expect("retained ml-dsa-87"),
        &mldsa87_wc
    ));
    assert!(Arc::ptr_eq(
        &table
            .resolve_host_for_schemes("app.example.com", &[SignatureScheme::ECDSA_NISTP256_SHA256])
            .expect("retained ecdsa"),
        &ec_wc
    ));

    // Also test SniCertRouter::reload_from_bundles same-family replacement
    let router = SniCertRouter::new();
    let make_bundle = |id: &str, pem: &str, key: &str| EdgeCertificateBundle {
        delivery: None,
        id: CertId::new(id),
        tenant_id: TenantId::new("t1"),
        subjects: vec!["*.example.com".to_owned()],
        chain_pem: pem.to_owned(),
        key_pem: SecretText::new(key),
        not_after_unix: 2_000_000_000,
        source: CertSource::Custom,
    };

    router
        .reload_from_bundles(
            &[
                make_bundle("ec", &ec_pem, &ec_key),
                make_bundle("pq1", &pq1_pem, &pq1_key),
                make_bundle("pq2", &pq2_pem, &pq2_key),
            ],
            None,
        )
        .unwrap();

    let selected_pq = router
        .resolve_host_for_schemes("web.example.com", &[SignatureScheme::ML_DSA_65])
        .unwrap();
    let selected_ec = router
        .resolve_host_for_schemes("web.example.com", &[SignatureScheme::ECDSA_NISTP256_SHA256])
        .unwrap();
    assert_eq!(selected_pq.cert[0], mldsa65_wc_v2.cert[0]);
    assert_ne!(selected_pq.cert[0], mldsa65_wc_v1.cert[0]);
    assert_eq!(selected_ec.cert[0], ec_wc.cert[0]);
}

#[test]
fn external_bundle_rejects_uncovered_names_and_non_server_keys_before_publication() {
    let (chain_pem, key, expected) = make_cert_with_alg("*.example.org", &PKCS_ECDSA_P256_SHA256);
    let router = SniCertRouter::new();
    let mut bundle = EdgeCertificateBundle {
        delivery: None,
        id: CertId::new("vhost"),
        tenant_id: TenantId::new("tenant"),
        subjects: vec!["WWW.example.org".into()],
        chain_pem,
        key_pem: SecretText::new(key),
        not_after_unix: i64::MAX,
        source: CertSource::Custom,
    };
    let publish = |bundle| router.reload_from_bundles(&[bundle], None);
    publish(bundle.clone()).unwrap();
    for other in [
        "a.b.example.org",
        "example.org",
        "unrelated.org",
        "192.0.2.1",
    ] {
        bundle.subjects = vec![other.into()];
        assert!(publish(bundle.clone()).is_err());
        assert!(router.resolve_host(other).is_none());
        assert_eq!(
            router.resolve_host("www.example.org").unwrap().cert,
            expected.cert
        );
    }
    let key = KeyPair::generate().unwrap();
    let mut params = CertificateParams::new(vec!["www.example.org".into()]).unwrap();
    params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ClientAuth];
    let client = params.self_signed(&key).unwrap();
    assert!(certified_key_from_pem_strs(&client.pem(), &key.serialize_pem()).is_err());
    bundle.subjects = vec!["*".into()];
    publish(bundle).unwrap();
    assert_eq!(
        router.resolve_host("example.org").unwrap().cert,
        expected.cert
    );
}

#[test]
fn standalone_identities_reject_duplicate_families_without_losing_dual_cert_support() {
    let (ec, key, _) = make_cert_with_alg("*.example.org", &PKCS_ECDSA_P256_SHA256);
    let (pq, pq_key, _) = make_cert_with_alg("web.example.org", &PKCS_ML_DSA_65);
    let names = ["web.example.org".to_owned()];
    let table = CertRoutingTable::new()
        .with_pem(&names, &ec, &key)
        .unwrap()
        .with_pem(&names, &pq, &pq_key)
        .unwrap();
    assert!(
        table
            .with_pem(&["WEB.EXAMPLE.ORG.".into()], &ec, &key)
            .is_err()
    );
}
