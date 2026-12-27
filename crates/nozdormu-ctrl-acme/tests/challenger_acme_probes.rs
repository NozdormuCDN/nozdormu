#![allow(clippy::unwrap_used, clippy::expect_used, clippy::too_many_lines)]
//! Gate 2 Challenger empirical probes for `nozdormu-ctrl-acme`:
//! - Malformed/corrupted `ML-DSA` custom certificate PEM upload rejections
//! - Cross-algorithm mismatch (`ML-DSA-65` key + `ML-DSA-44` cert, `ML-DSA-87` key + `ML-DSA-65` cert,
//!   `ECDSA P-256` key + `ML-DSA-65` cert)
//! - `parse_key_algorithm` / `detect_cert_key_algorithm_from_pem` boundary probes
//! - `PqcReqwestTransport` `pqc_strict = true` rejecting `SECP384R1`-only TLS server and accepting
//!   `SECP256R1MLKEM768`

use std::convert::Infallible;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use bytes::Bytes;
use http::{Request, Response, StatusCode};
use http_body_util::Full;
use hyper::body::Incoming;
use hyper::service::service_fn;
use hyper_util::rt::{TokioExecutor, TokioIo};
use hyper_util::server::conn::auto;
use lers::core::{HttpTransport as _, TransportOptions, TrustAnchors};
use nozdormu_ctrl_acme::{
    AcmeError, AcmeManager, AcmeManagerConfig, PqcReqwestTransport,
    detect_cert_key_algorithm_from_pem, parse_key_algorithm,
};
use nozdormu_ctrl_hub::{HubServer, HubServerConfig, HubTlsIdentity, WatchHub, WatchHubConfig};
use nozdormu_ctrl_pki::{ClusterCa, ClusterCaConfig};
use nozdormu_ctrl_store::{CtrlStore, EnvelopeCipher, RedbCtrlStore};
use nozdormu_proto::{SecretText, TenantId};
use rcgen::{
    CertificateParams, DnType, KeyPair, PKCS_ECDSA_P256_SHA256, PKCS_ML_DSA_44, PKCS_ML_DSA_65,
    PKCS_ML_DSA_87,
};
use rustls::ServerConfig;
use rustls::crypto::aws_lc_rs;
use rustls::pki_types::pem::PemObject as _;
use rustls::pki_types::{CertificateDer, PrivateKeyDer};
use tempfile::TempDir;
use tokio::net::TcpListener;
use tokio::sync::watch;
use tokio_rustls::TlsAcceptor;
use zeroize::Zeroizing;

async fn setup_manager() -> (
    TempDir,
    nozdormu_ctrl_hub::HubServerHandle,
    AcmeManager<PqcReqwestTransport>,
) {
    let dir = TempDir::new().unwrap();
    let store: Arc<dyn CtrlStore> = Arc::new(
        RedbCtrlStore::open(dir.path().join("acme-probe.redb"))
            .await
            .unwrap(),
    );
    let cipher = Arc::new(EnvelopeCipher::new(1, [0x66u8; 32]).unwrap());
    let ca = Arc::new(
        ClusterCa::load_or_init(
            Arc::clone(&store),
            Arc::clone(&cipher),
            ClusterCaConfig::default(),
        )
        .await
        .unwrap(),
    );
    let tls_identity =
        HubTlsIdentity::generate_self_signed(vec!["localhost".to_owned(), "127.0.0.1".to_owned()])
            .unwrap();
    let hub = WatchHub::new(store, cipher, ca, WatchHubConfig::default());
    let handle = HubServer::new(
        hub.clone(),
        HubServerConfig {
            enroll_addr: SocketAddr::from(([127, 0, 0, 1], 0)),
            mtls_addr: SocketAddr::from(([127, 0, 0, 1], 0)),
            http01_addr: None,
            tls_identity,
            mtls_tls_identity: None,
            provider: None,
        },
    )
    .serve()
    .await
    .unwrap();
    let manager = AcmeManager::with_reqwest_transport(hub, AcmeManagerConfig::default()).unwrap();
    (dir, handle, manager)
}

#[tokio::test]
async fn upload_custom_cert_rejects_malformed_mldsa_pems_and_cross_alg_mismatch() {
    let (_dir, handle, manager) = setup_manager().await;

    let key44 = Zeroizing::new(KeyPair::generate_for(&PKCS_ML_DSA_44).unwrap());
    let cert44 = CertificateParams::new(vec!["mldsa44.example.com".to_owned()])
        .unwrap()
        .self_signed(&*key44)
        .unwrap();
    let cert44_pem = cert44.pem();

    let key65 = Zeroizing::new(KeyPair::generate_for(&PKCS_ML_DSA_65).unwrap());
    let cert65 = CertificateParams::new(vec!["mldsa65.example.com".to_owned()])
        .unwrap()
        .self_signed(&*key65)
        .unwrap();
    let cert65_pem = cert65.pem();
    let key65_pem = SecretText::new(key65.serialize_pem());

    let key87 = Zeroizing::new(KeyPair::generate_for(&PKCS_ML_DSA_87).unwrap());
    let key87_pem = SecretText::new(key87.serialize_pem());

    let key_ec = Zeroizing::new(KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256).unwrap());
    let key_ec_pem = SecretText::new(key_ec.serialize_pem());

    // 1. Cross-algorithm mismatches MUST fail cleanly with AcmeError::Crypto(_).
    for (label, cert_pem, key_pem) in [
        (
            "ml-dsa-44 cert + ml-dsa-65 key",
            cert44_pem.clone(),
            key65_pem.clone(),
        ),
        (
            "ml-dsa-65 cert + ml-dsa-87 key",
            cert65_pem.clone(),
            key87_pem,
        ),
        (
            "ml-dsa-65 cert + ec-p256 key",
            cert65_pem.clone(),
            key_ec_pem,
        ),
    ] {
        let err = manager
            .upload_custom_certificate(
                TenantId::new("t-probe"),
                None,
                Vec::new(),
                cert_pem,
                key_pem,
            )
            .await
            .unwrap_err();
        assert!(
            matches!(err, AcmeError::Crypto(_)),
            "expected AcmeError::Crypto for {label}, got {err:?}"
        );
    }

    // 2. Malformed / truncated / swapped ML-DSA PEM payloads MUST fail cleanly without panic.
    let truncated_cert_pem = cert65_pem[..cert65_pem.len() / 2].to_owned();
    let mut corrupted_b64_pem = cert65_pem.clone();
    let body_idx = corrupted_b64_pem.find("-----END CERTIFICATE-----").unwrap() - 12;
    corrupted_b64_pem.replace_range(body_idx..body_idx + 4, "!!!!");
    let garbage_der_pem =
        "-----BEGIN CERTIFICATE-----\nAQIDBAUGBwgJCgsMDQ4PEA==\n-----END CERTIFICATE-----\n"
            .to_owned();

    for (label, bad_cert, bad_key) in [
        ("empty cert PEM", String::new(), key65_pem.clone()),
        (
            "truncated ML-DSA-65 cert PEM",
            truncated_cert_pem,
            key65_pem.clone(),
        ),
        (
            "corrupted base64 ML-DSA-65 cert PEM",
            corrupted_b64_pem,
            key65_pem.clone(),
        ),
        (
            "garbage DER inside CERTIFICATE PEM",
            garbage_der_pem,
            key65_pem.clone(),
        ),
        (
            "private key PEM passed as certificate",
            key65_pem.expose_secret().to_owned(),
            key65_pem.clone(),
        ),
        (
            "certificate PEM passed as private key",
            cert65_pem.clone(),
            SecretText::new(cert65_pem),
        ),
        (
            "corrupted private key PEM",
            cert44_pem,
            SecretText::new("-----BEGIN PRIVATE KEY-----\nAAAA\n-----END PRIVATE KEY-----\n"),
        ),
    ] {
        let res = manager
            .upload_custom_certificate(
                TenantId::new("t-probe"),
                None,
                vec!["bad.example.com".to_owned()],
                bad_cert,
                bad_key,
            )
            .await;
        assert!(
            matches!(
                res,
                Err(AcmeError::Crypto(_) | AcmeError::InvalidCertificate(_))
            ),
            "expected Crypto/InvalidCertificate rejection for {label}, got {res:?}"
        );
    }

    // 3. Valid ML-DSA-65 cert with NO SANs and NO CN and empty subjects list -> InvalidCertificate.
    let mut no_subject_params = CertificateParams::default();
    no_subject_params.distinguished_name = rcgen::DistinguishedName::new();
    let no_subject_cert = no_subject_params.self_signed(&*key65).unwrap();
    let no_subj_err = manager
        .upload_custom_certificate(
            TenantId::new("t-probe"),
            None,
            Vec::new(),
            no_subject_cert.pem(),
            key65_pem.clone(),
        )
        .await
        .unwrap_err();
    assert!(matches!(no_subj_err, AcmeError::InvalidCertificate(_)));

    // Confirm CN fallback still works for ML-DSA-65 cert with CN only and no SANs.
    let mut cn_only_params = CertificateParams::default();
    cn_only_params.distinguished_name = rcgen::DistinguishedName::new();
    cn_only_params
        .distinguished_name
        .push(DnType::CommonName, "cn-only.example.com");
    let cn_only_cert = cn_only_params.self_signed(&*key65).unwrap();
    let uploaded_cn = manager
        .upload_custom_certificate(
            TenantId::new("t-probe"),
            None,
            Vec::new(),
            cn_only_cert.pem(),
            key65_pem,
        )
        .await
        .unwrap();
    assert_eq!(
        uploaded_cn.certificate.subjects,
        vec!["cn-only.example.com"]
    );
    assert_eq!(
        detect_cert_key_algorithm_from_pem(&uploaded_cn.certificate.chain_pem).as_deref(),
        Some("ml-dsa-65")
    );

    // 4. parse_key_algorithm & detect_cert_key_algorithm_from_pem boundary inputs.
    for invalid in ["", "   ", "ml-dsa-99", "ec-p521", "rsa1024", "rsa-1024"] {
        assert!(
            matches!(
                parse_key_algorithm(invalid),
                Err(AcmeError::InvalidInput(_))
            ),
            "expected InvalidInput for `{invalid}`"
        );
    }
    assert_eq!(detect_cert_key_algorithm_from_pem("not-a-pem"), None);

    handle.shutdown().await;
}

async fn spawn_kx_server(
    kx_groups: Vec<&'static dyn rustls::crypto::SupportedKxGroup>,
) -> (SocketAddr, CertificateDer<'static>, watch::Sender<bool>) {
    let key = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256).unwrap();
    let cert = CertificateParams::new(vec!["localhost".to_owned(), "127.0.0.1".to_owned()])
        .unwrap()
        .self_signed(&key)
        .unwrap();
    let cert_der = cert.der().clone();
    let key_der = PrivateKeyDer::from_pem_slice(key.serialize_pem().as_bytes()).unwrap();

    let mut provider = aws_lc_rs::default_provider();
    provider.kx_groups = kx_groups;
    let mut server_cfg = ServerConfig::builder_with_provider(Arc::new(provider))
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(vec![cert_der.clone()], key_der)
        .unwrap();
    server_cfg.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
    let acceptor = TlsAcceptor::from(Arc::new(server_cfg));

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let (tx, mut rx) = watch::channel(false);

    tokio::spawn(async move {
        loop {
            tokio::select! {
                biased;
                _ = rx.changed() => break,
                res = listener.accept() => {
                    let Ok((tcp, _)) = res else { break; };
                    let acceptor = acceptor.clone();
                    tokio::spawn(async move {
                        if let Ok(tls) = acceptor.accept(tcp).await {
                            let svc = service_fn(|_req: Request<Incoming>| async {
                                Ok::<_, Infallible>(
                                    Response::builder()
                                        .status(StatusCode::OK)
                                        .body(Full::new(Bytes::from_static(b"ok")))
                                        .unwrap(),
                                )
                            });
                            let _ = auto::Builder::new(TokioExecutor::new())
                                .serve_connection(TokioIo::new(tls), svc)
                                .await;
                        }
                    });
                }
            }
        }
    });

    (addr, cert_der, tx)
}

#[tokio::test]
async fn pqc_strict_transport_rejects_secp384r1_only_server_and_accepts_secp256r1mlkem768() {
    let (secp_addr, secp_cert, secp_stop) =
        spawn_kx_server(vec![aws_lc_rs::kx_group::SECP384R1]).await;
    let (hybrid_addr, hybrid_cert, hybrid_stop) =
        spawn_kx_server(vec![aws_lc_rs::kx_group::SECP256R1MLKEM768]).await;

    // 1. pqc_strict = true rejects SECP384R1-only server
    let strict_secp = PqcReqwestTransport::new(
        &TransportOptions {
            trust_anchors: TrustAnchors::Only(vec![secp_cert.clone()]),
            timeout: Duration::from_secs(5),
            ..TransportOptions::default()
        },
        true,
    )
    .unwrap();
    let req_secp = Request::builder()
        .method(http::Method::GET)
        .uri(format!("https://127.0.0.1:{}/dir", secp_addr.port()))
        .body(Vec::new())
        .unwrap();
    assert!(
        strict_secp.send(req_secp).await.is_err(),
        "pqc_strict=true transport must reject SECP384R1-only ACME server"
    );

    // 2. pqc_strict = false falls back cleanly to SECP384R1
    let lenient_secp = PqcReqwestTransport::new(
        &TransportOptions {
            trust_anchors: TrustAnchors::Only(vec![secp_cert]),
            timeout: Duration::from_secs(5),
            ..TransportOptions::default()
        },
        false,
    )
    .unwrap();
    let req_secp_ok = Request::builder()
        .method(http::Method::GET)
        .uri(format!("https://127.0.0.1:{}/dir", secp_addr.port()))
        .body(Vec::new())
        .unwrap();
    let resp = lenient_secp.send(req_secp_ok).await.unwrap();
    assert_eq!(resp.status(), StatusCode::OK);

    // 3. pqc_strict = true accepts SECP256R1MLKEM768 server
    let strict_hybrid = PqcReqwestTransport::new(
        &TransportOptions {
            trust_anchors: TrustAnchors::Only(vec![hybrid_cert]),
            timeout: Duration::from_secs(5),
            ..TransportOptions::default()
        },
        true,
    )
    .unwrap();
    let req_hybrid = Request::builder()
        .method(http::Method::GET)
        .uri(format!("https://127.0.0.1:{}/dir", hybrid_addr.port()))
        .body(Vec::new())
        .unwrap();
    let resp_hybrid = strict_hybrid.send(req_hybrid).await.unwrap();
    assert_eq!(resp_hybrid.status(), StatusCode::OK);

    let _ = secp_stop.send(true);
    let _ = hybrid_stop.send(true);
}
