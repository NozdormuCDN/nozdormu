#![allow(clippy::unwrap_used, clippy::expect_used, clippy::too_many_lines)]
//! Gate 2 Challenger empirical probes for `nozdormu-ctrl-pki`:
//! - Legacy ECDSA P-256 `ClusterCa` reloaded under default PQC config validates BOTH existing
//!   pre-upgrade ECDSA node certs AND newly enrolled `ML-DSA-65` node certs over `cluster_mtls_provider()`
//! - `ClusterCertAlgorithm` boundary parsing / `detect_cert_algorithm` / `parse_cert_not_after_unix`
//! - `verify_edge_peer_san` negative boundary probes on `ML-DSA-65` / `ML-DSA-87` certificates

mod support;
use std::str::FromStr as _;
use std::sync::Arc;

use nozdormu_ctrl_pki::{
    ClusterCa, ClusterCaConfig, ClusterCertAlgorithm, PkiError, detect_cert_algorithm,
    parse_cert_not_after_unix, verify_edge_peer_san,
};
use nozdormu_ctrl_store::{CtrlStore, EnvelopeCipher, RedbCtrlStore};
use nozdormu_proto::NodeId;
use nozdormu_proto::tls::{PQC_KX_GROUPS, cluster_mtls_provider};
use rcgen::{
    CertificateParams, ExtendedKeyUsagePurpose, Issuer, KeyPair, PKCS_ED25519, PKCS_ML_DSA_44,
    SanType, string::Ia5String,
};
use rustls::crypto::aws_lc_rs;
use rustls::pki_types::pem::PemObject as _;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, ServerName};
use rustls::{ClientConfig, ProtocolVersion, ServerConfig};
use tempfile::TempDir;
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
use tokio::net::{TcpListener, TcpStream};
use tokio_rustls::{TlsAcceptor, TlsConnector};

#[tokio::test]
async fn legacy_ecdsa_ca_validates_existing_ecdsa_node_cert_and_enrolls_new_ml_dsa_65_node_cert() {
    let dir = TempDir::new().unwrap();
    let store: Arc<dyn CtrlStore> = Arc::new(
        RedbCtrlStore::open(dir.path().join("pki-legacy.redb"))
            .await
            .unwrap(),
    );
    let cipher = Arc::new(EnvelopeCipher::new(1, [0x33u8; 32]).unwrap());

    // 1. Pre-upgrade: initialize ClusterCa with legacy ECDSA P-256 and enroll an ECDSA node cert.
    let legacy_cfg = ClusterCaConfig {
        ca_algorithm: ClusterCertAlgorithm::EcdsaP256,
        hub_cert_algorithm: ClusterCertAlgorithm::EcdsaP256,
        node_cert_algorithm: ClusterCertAlgorithm::EcdsaP256,
        ..ClusterCaConfig::default()
    };
    let legacy_ca = ClusterCa::load_or_init(Arc::clone(&store), Arc::clone(&cipher), legacy_cfg)
        .await
        .unwrap();
    let jt_legacy = legacy_ca
        .issue_join_token(
            Some(NodeId::new("edge-legacy-ecdsa")),
            nozdormu_proto::NodeRole::Edge,
            300,
        )
        .await
        .unwrap();
    let (request, enrolled_legacy_key) = support::prepare(
        &legacy_ca,
        &NodeId::new("edge-legacy-ecdsa"),
        nozdormu_proto::NodeRole::Edge,
        jt_legacy.raw_token.expose_secret(),
    );
    let enrolled_legacy = legacy_ca.enroll_node(request).await.unwrap();
    let legacy_node_der =
        CertificateDer::from_pem_slice(enrolled_legacy.node_cert_pem.as_bytes()).unwrap();
    assert_eq!(
        detect_cert_algorithm(legacy_node_der.as_ref()).unwrap(),
        ClusterCertAlgorithm::EcdsaP256
    );
    assert_eq!(
        verify_edge_peer_san(legacy_node_der.as_ref()).unwrap(),
        NodeId::new("edge-legacy-ecdsa")
    );

    // 2. Post-upgrade: reload ClusterCa with default PQC ClusterCaConfig (MlDsa87 CA / MlDsa65 leaf)
    // and enroll a new ML-DSA-65 node cert.
    let reloaded = ClusterCa::load_or_init(store, cipher, ClusterCaConfig::default())
        .await
        .unwrap();
    assert_eq!(
        detect_cert_algorithm(reloaded.ca_cert_der().as_ref()).unwrap(),
        ClusterCertAlgorithm::EcdsaP256
    );

    let jt_pqc = reloaded
        .issue_join_token(
            Some(NodeId::new("edge-new-mldsa")),
            nozdormu_proto::NodeRole::Edge,
            300,
        )
        .await
        .unwrap();
    let (request, enrolled_pqc_key) = support::prepare(
        &reloaded,
        &NodeId::new("edge-new-mldsa"),
        nozdormu_proto::NodeRole::Edge,
        jt_pqc.raw_token.expose_secret(),
    );
    let enrolled_pqc = reloaded.enroll_node(request).await.unwrap();
    let pqc_node_der =
        CertificateDer::from_pem_slice(enrolled_pqc.node_cert_pem.as_bytes()).unwrap();
    assert_eq!(
        detect_cert_algorithm(pqc_node_der.as_ref()).unwrap(),
        ClusterCertAlgorithm::MlDsa65
    );

    // 3. Build strict PQC mTLS server using reloaded.build_client_verifier() and verify BOTH
    // the pre-upgrade ECDSA node cert AND the new ML-DSA-65 node cert authenticate cleanly.
    let pqc_provider = cluster_mtls_provider();
    let server_cert = reloaded
        .sign_server_cert("hub", &["hub.internal".to_owned()], 30)
        .unwrap();
    let server_chain: Vec<CertificateDer<'static>> =
        CertificateDer::pem_slice_iter(server_cert.chain_pem.as_bytes())
            .collect::<Result<Vec<_>, _>>()
            .unwrap();
    assert_eq!(
        detect_cert_algorithm(server_chain[0].as_ref()).unwrap(),
        ClusterCertAlgorithm::MlDsa65
    );
    let server_cfg = ServerConfig::builder_with_provider(Arc::clone(&pqc_provider))
        .with_protocol_versions(&[&rustls::version::TLS13])
        .unwrap()
        .with_client_cert_verifier(reloaded.build_client_verifier().unwrap())
        .with_single_cert(
            server_chain,
            PrivateKeyDer::from_pem_slice(server_cert.key_pem.as_bytes()).unwrap(),
        )
        .unwrap();

    let acceptor = TlsAcceptor::from(Arc::new(server_cfg));
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();

    let server_task = tokio::spawn(async move {
        let mut verified_nodes = Vec::new();
        for _ in 0..2 {
            let (stream, _) = listener.accept().await.unwrap();
            let mut tls = acceptor.accept(stream).await.unwrap();
            let (_, conn) = tls.get_ref();
            assert_eq!(conn.protocol_version(), Some(ProtocolVersion::TLSv1_3));
            assert_eq!(
                conn.negotiated_cipher_suite().unwrap().suite(),
                aws_lc_rs::cipher_suite::TLS13_AES_256_GCM_SHA384.suite()
            );
            let kx = conn.negotiated_key_exchange_group().unwrap().name();
            assert!(PQC_KX_GROUPS.iter().any(|g| g.name() == kx));
            let peer_certs = conn.peer_certificates().unwrap();
            verified_nodes.push(verify_edge_peer_san(peer_certs[0].as_ref()).unwrap());
            tls.write_all(b"ok").await.unwrap();
            tls.shutdown().await.unwrap();
        }
        verified_nodes
    });

    for (chain, key_pem) in [
        (enrolled_legacy.node_cert_pem, enrolled_legacy_key),
        (enrolled_pqc.node_cert_pem, enrolled_pqc_key),
    ] {
        let client_cfg = ClientConfig::builder_with_provider(Arc::clone(&pqc_provider))
            .with_protocol_versions(&[&rustls::version::TLS13])
            .unwrap()
            .with_root_certificates(reloaded.root_cert_store().unwrap())
            .with_client_auth_cert(
                CertificateDer::pem_slice_iter(chain.as_bytes())
                    .collect::<Result<Vec<_>, _>>()
                    .unwrap(),
                PrivateKeyDer::from_pem_slice(key_pem.as_bytes()).unwrap(),
            )
            .unwrap();
        let connector = TlsConnector::from(Arc::new(client_cfg));
        let tcp = TcpStream::connect(addr).await.unwrap();
        let mut tls = connector
            .connect(ServerName::try_from("hub.internal").unwrap(), tcp)
            .await
            .unwrap();
        let mut buf = [0u8; 2];
        tls.read_exact(&mut buf).await.unwrap();
        assert_eq!(&buf, b"ok");
    }

    let verified = server_task.await.unwrap();
    assert_eq!(
        verified,
        vec![
            NodeId::new("edge-legacy-ecdsa"),
            NodeId::new("edge-new-mldsa")
        ]
    );
}

#[tokio::test]
async fn cluster_cert_algorithm_and_x509_boundary_probes() {
    // 1. ClusterCertAlgorithm boundary parsing & Display/FromStr roundtrip
    for invalid in ["", "   ", "ml-dsa-44", "ecdsa-p384", "ed25519", "rsa-2048"] {
        assert!(
            matches!(
                ClusterCertAlgorithm::from_str(invalid),
                Err(PkiError::UnsupportedAlgorithm(_))
            ),
            "expected UnsupportedAlgorithm for `{invalid}`"
        );
    }
    for alg in [
        ClusterCertAlgorithm::MlDsa87,
        ClusterCertAlgorithm::MlDsa65,
        ClusterCertAlgorithm::EcdsaP256,
    ] {
        assert_eq!(
            ClusterCertAlgorithm::from_str(&format!("  {}  ", alg.to_string().to_uppercase()))
                .unwrap(),
            alg
        );
        assert_eq!(ClusterCertAlgorithm::from_str(alg.as_str()).unwrap(), alg);
    }

    // 2. detect_cert_algorithm & parse_cert_not_after_unix reject unsupported algorithms and bad DER
    for bad_der in [&b""[..], &b"\x30\x82\x01"[..]] {
        assert!(matches!(
            detect_cert_algorithm(bad_der),
            Err(PkiError::InvalidCertificate(_))
        ));
        assert!(matches!(
            parse_cert_not_after_unix(bad_der),
            Err(PkiError::InvalidCertificate(_))
        ));
    }

    let mldsa44_key = KeyPair::generate_for(&PKCS_ML_DSA_44).unwrap();
    let mldsa44_cert = CertificateParams::new(vec!["unsupported.internal".to_owned()])
        .unwrap()
        .self_signed(&mldsa44_key)
        .unwrap();
    assert!(matches!(
        detect_cert_algorithm(mldsa44_cert.der().as_ref()),
        Err(PkiError::UnsupportedAlgorithm(_))
    ));

    let ed25519_key = KeyPair::generate_for(&PKCS_ED25519).unwrap();
    let ed25519_cert = CertificateParams::new(vec!["ed.internal".to_owned()])
        .unwrap()
        .self_signed(&ed25519_key)
        .unwrap();
    assert!(matches!(
        detect_cert_algorithm(ed25519_cert.der().as_ref()),
        Err(PkiError::UnsupportedAlgorithm(_))
    ));

    // 3. verify_edge_peer_san negative boundary probes on ML-DSA-65 / ML-DSA-87 certificates
    let ca_key = KeyPair::generate_for(ClusterCertAlgorithm::MlDsa87.rcgen_algorithm()).unwrap();
    let mut ca_params = CertificateParams::default();
    ca_params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Constrained(0));
    let ca_cert = ca_params.self_signed(&ca_key).unwrap();
    let issuer = Issuer::from_ca_cert_pem(&ca_cert.pem(), ca_key).unwrap();

    // Missing EKU
    {
        let key = KeyPair::generate_for(ClusterCertAlgorithm::MlDsa65.rcgen_algorithm()).unwrap();
        let mut params = CertificateParams::default();
        params.subject_alt_names = vec![SanType::URI(
            Ia5String::try_from("urn:nozdormu:node:edge-no-eku").unwrap(),
        )];
        let cert = params.signed_by(&key, &issuer).unwrap();
        assert!(matches!(
            verify_edge_peer_san(cert.der().as_ref()),
            Err(PkiError::InvalidCertificate(_))
        ));
    }

    // ServerAuth-only EKU (no ClientAuth)
    {
        let key = KeyPair::generate_for(ClusterCertAlgorithm::MlDsa65.rcgen_algorithm()).unwrap();
        let mut params = CertificateParams::default();
        params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];
        params.subject_alt_names = vec![SanType::URI(
            Ia5String::try_from("urn:nozdormu:node:edge-server-only").unwrap(),
        )];
        let cert = params.signed_by(&key, &issuer).unwrap();
        assert!(matches!(
            verify_edge_peer_san(cert.der().as_ref()),
            Err(PkiError::InvalidCertificate(_))
        ));
    }

    // Missing SAN extension
    {
        let key = KeyPair::generate_for(ClusterCertAlgorithm::MlDsa65.rcgen_algorithm()).unwrap();
        let mut params = CertificateParams::default();
        params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ClientAuth];
        let cert = params.signed_by(&key, &issuer).unwrap();
        assert!(matches!(
            verify_edge_peer_san(cert.der().as_ref()),
            Err(PkiError::InvalidCertificate(_))
        ));
    }

    // Multiple node URI SANs
    {
        let key = KeyPair::generate_for(ClusterCertAlgorithm::MlDsa65.rcgen_algorithm()).unwrap();
        let mut params = CertificateParams::default();
        params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ClientAuth];
        params.subject_alt_names = vec![
            SanType::URI(Ia5String::try_from("urn:nozdormu:node:edge-1").unwrap()),
            SanType::URI(Ia5String::try_from("urn:nozdormu:node:edge-2").unwrap()),
        ];
        let cert = params.signed_by(&key, &issuer).unwrap();
        assert!(matches!(
            verify_edge_peer_san(cert.der().as_ref()),
            Err(PkiError::InvalidCertificate(_))
        ));
    }

    // Invalid NodeId characters or empty NodeId inside URI SAN
    for bad_uri in ["urn:nozdormu:node:", "urn:nozdormu:node:bad/node"] {
        let key = KeyPair::generate_for(ClusterCertAlgorithm::MlDsa65.rcgen_algorithm()).unwrap();
        let mut params = CertificateParams::default();
        params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ClientAuth];
        params.subject_alt_names = vec![SanType::URI(Ia5String::try_from(bad_uri).unwrap())];
        let cert = params.signed_by(&key, &issuer).unwrap();
        assert!(
            verify_edge_peer_san(cert.der().as_ref()).is_err(),
            "expected error for `{bad_uri}`"
        );
    }

    // ClusterCa invalid NodeId boundary checks
    let dir = TempDir::new().unwrap();
    let store: Arc<dyn CtrlStore> = Arc::new(
        RedbCtrlStore::open(dir.path().join("pki-nid.redb"))
            .await
            .unwrap(),
    );
    let cipher = Arc::new(EnvelopeCipher::new(1, [0x44u8; 32]).unwrap());
    let ca = ClusterCa::load_or_init(store, cipher, ClusterCaConfig::default())
        .await
        .unwrap();
    for bad_nid in ["", "bad/node", "bad:node", &"x".repeat(254)] {
        assert!(matches!(
            ca.issue_join_token(
                Some(NodeId::new(bad_nid)),
                nozdormu_proto::NodeRole::Edge,
                60
            )
            .await,
            Err(PkiError::InvalidNodeId(_))
        ));
        assert!(matches!(
            ca.enroll_node({
                let (mut req, _) = support::prepare(
                    &ca,
                    &NodeId::new("valid"),
                    nozdormu_proto::NodeRole::Edge,
                    "tok",
                );
                req.request.node_id = NodeId::new(bad_nid);
                req
            })
            .await,
            Err(PkiError::InvalidNodeId(_))
        ));
    }
}
