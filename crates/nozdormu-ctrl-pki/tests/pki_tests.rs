#![allow(clippy::too_many_lines)]
//! Integration tests for `ClusterCa`, single-use join token enrollment, certificate renewal,
//! `verify_edge_peer_san`, and end-to-end `rustls` (`aws_lc_rs`) mTLS verification.

use std::str::FromStr as _;
use std::sync::Arc;

use nozdormu_ctrl_pki::{
    ClusterCa, ClusterCaConfig, ClusterCertAlgorithm, PkiError, detect_cert_algorithm,
    parse_cert_not_after_unix, verify_edge_peer_san,
};
use nozdormu_ctrl_store::{
    CreateJoinToken, CtrlStore, EnvelopeCipher, RedbCtrlStore, StoreError, sha256_bytes,
};
use nozdormu_proto::NodeId;
use nozdormu_proto::tls::{PQC_KX_GROUPS, cluster_mtls_provider};
use rcgen::{CertificateParams, ExtendedKeyUsagePurpose, KeyPair, PKCS_ECDSA_P256_SHA256};
use rustls::crypto::aws_lc_rs;
use rustls::pki_types::pem::PemObject as _;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, ServerName};
use rustls::{ClientConfig, ProtocolVersion, RootCertStore, ServerConfig};
use tempfile::TempDir;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio_rustls::{TlsAcceptor, TlsConnector};

async fn setup_store_and_cipher()
-> Result<(TempDir, Arc<dyn CtrlStore>, Arc<EnvelopeCipher>), nozdormu_ctrl_store::StoreError> {
    let dir = TempDir::new().map_err(|e| nozdormu_ctrl_store::StoreError::Redb(e.to_string()))?;
    let store: Arc<dyn CtrlStore> =
        Arc::new(RedbCtrlStore::open(dir.path().join("pki.redb")).await?);
    let cipher = Arc::new(EnvelopeCipher::new(1, [0x55u8; 32])?);
    Ok((dir, store, cipher))
}

#[tokio::test]
async fn cluster_ca_persists_encrypted_and_reloads_identically() {
    let (_dir, store, cipher) = setup_store_and_cipher().await.unwrap();
    let ca1 = ClusterCa::load_or_init(
        Arc::clone(&store),
        Arc::clone(&cipher),
        ClusterCaConfig::default(),
    )
    .await
    .unwrap();
    let ca_state = store.get_cluster_ca().await.unwrap().unwrap();
    assert_eq!(ca_state.ca_cert_pem, ca1.ca_cert_pem());

    // Reloading on the same store reuses the exact same encrypted CA.
    let ca2 = ClusterCa::load_or_init(store, cipher, ClusterCaConfig::default())
        .await
        .unwrap();
    assert_eq!(ca1.ca_cert_pem(), ca2.ca_cert_pem());
}

#[tokio::test]
async fn enrollment_single_use_expiry_mismatch_and_renewal() {
    let (_dir, store, cipher) = setup_store_and_cipher().await.unwrap();
    let ca = ClusterCa::load_or_init(
        Arc::clone(&store),
        Arc::clone(&cipher),
        ClusterCaConfig::default(),
    )
    .await
    .unwrap();

    let issued = ca
        .issue_join_token(None, nozdormu_proto::NodeRole::Edge, 300)
        .await
        .unwrap();
    let raw_tok = issued.raw_token.expose_secret();
    let id = NodeId::new("edge-hk-01");
    let prepare = |id: &NodeId, token: &str| {
        nozdormu_test_pki::enrollment(
            ca.node_algorithm(),
            id,
            nozdormu_proto::NodeRole::Edge,
            token,
        )
        .0
    };
    let req = prepare(&id, raw_tok);
    let mut wrong = req.clone();
    wrong.request.node_id = NodeId::new("edge-other");
    assert!(ca.enroll_node(wrong).await.is_err());
    let mut role_mismatch = req.clone();
    role_mismatch.request.role = nozdormu_proto::NodeRole::Dns;
    assert!(ca.enroll_node(role_mismatch).await.is_err());
    let identity = ca.enroll_node(req.clone()).await.unwrap();
    assert_eq!(identity.cluster_ca_pem, ca.ca_cert_pem());
    assert_eq!(ca.enroll_node(req.clone()).await.unwrap(), identity);
    let leaf_der = CertificateDer::from_pem_slice(identity.node_cert_pem.as_bytes()).unwrap();
    assert_eq!(verify_edge_peer_san(leaf_der.as_ref()).unwrap(), id);
    assert!(matches!(
        ca.enroll_node(prepare(&id, raw_tok)).await,
        Err(PkiError::Store(StoreError::JoinTokenAlreadyUsed))
    ));
    store
        .create_join_token(CreateJoinToken {
            role: nozdormu_proto::NodeRole::Edge,
            token_id: "jt-old".into(),
            token_sha256: sha256_bytes(b"expired-secret"),
            node_id: None,
            created_at_ms: 1000,
            expires_at_ms: 2000,
        })
        .await
        .unwrap();
    assert!(matches!(
        ca.enroll_node(prepare(&id, "expired-secret")).await,
        Err(PkiError::Store(StoreError::JoinTokenExpired))
    ));
    let long = NodeId::new("d".repeat(253));
    let bound = ca
        .issue_join_token(Some(long.clone()), nozdormu_proto::NodeRole::Edge, 300)
        .await
        .unwrap();
    assert!(matches!(
        ca.enroll_node(prepare(&id, bound.raw_token.expose_secret()))
            .await,
        Err(PkiError::Store(StoreError::JoinTokenNodeMismatch { .. }))
    ));
    let issued = ca
        .enroll_node(prepare(&long, bound.raw_token.expose_secret()))
        .await
        .unwrap();
    let long_der = CertificateDer::from_pem_slice(issued.node_cert_pem.as_bytes()).unwrap();
    assert_eq!(verify_edge_peer_san(&long_der).unwrap(), long);
    let next = prepare(&id, raw_tok).request;
    assert!(ca.rotate_node(&id, "stale", next.clone()).await.is_err());
    let current = zilliax::fingerprint(&leaf_der);
    let peer = nozdormu_node::CredentialKind::MeshPeer
        .identity(&id, ca.node_algorithm())
        .unwrap();
    let mut csr = next.clone();
    csr.csr_pem = zilliax::SigningRequest::new(&peer).unwrap().csr;
    assert!(ca.rotate_node(&id, &current, csr.clone()).await.is_err());
    assert!(
        ca.issue_mesh_peer(&id, &current, next.clone())
            .await
            .is_err()
    );
    assert!(
        ca.issue_mesh_peer(&long, &current, csr.clone())
            .await
            .is_err()
    );
    let signed = ca
        .issue_mesh_peer(&id, &current, csr.clone())
        .await
        .unwrap();
    assert_eq!(
        ca.issue_mesh_peer(&id, &current, csr).await.unwrap(),
        signed
    );
    let leaf = CertificateDer::from_pem_slice(signed.node_cert_pem.as_bytes()).unwrap();
    assert!(verify_edge_peer_san(&leaf).is_err());
    assert_eq!(
        zilliax::principal_uri(&leaf, zilliax::Profile::Peer).unwrap(),
        id.identity_uri()
    );
    let renewed = ca.rotate_node(&id, &current, next.clone()).await.unwrap();
    assert_eq!(ca.rotate_node(&id, &current, next).await.unwrap(), renewed);
    assert_ne!(renewed.node_cert_pem, identity.node_cert_pem);
    let renewed_der = CertificateDer::from_pem_slice(renewed.node_cert_pem.as_bytes()).unwrap();
    assert_eq!(verify_edge_peer_san(&renewed_der).unwrap(), id);
}

#[tokio::test]
async fn rustls_mtls_handshake_verifies_enrolled_node_and_rejects_rogue_cert() {
    let (_dir, store, cipher) = setup_store_and_cipher().await.unwrap();
    let ca = ClusterCa::load_or_init(store, cipher, ClusterCaConfig::default())
        .await
        .unwrap();

    let issued = ca
        .issue_join_token(
            Some(NodeId::new("edge-fra-01")),
            nozdormu_proto::NodeRole::Edge,
            300,
        )
        .await
        .unwrap();
    let (request, identity_key) = nozdormu_test_pki::enrollment(
        ca.node_algorithm(),
        &NodeId::new("edge-fra-01"),
        nozdormu_proto::NodeRole::Edge,
        issued.raw_token.expose_secret(),
    );
    let identity = ca.enroll_node(request).await.unwrap();

    // Generate a server certificate for "hub.internal" (test server cert)
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let srv_key = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256).unwrap();
    let mut srv_params = CertificateParams::new(vec!["hub.internal".to_owned()]).unwrap();
    srv_params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];
    let srv_cert = srv_params.self_signed(&srv_key).unwrap();

    let mut srv_roots = RootCertStore::empty();
    srv_roots.add(srv_cert.der().clone()).unwrap();

    let client_verifier = ca.client_cert_verifier().unwrap();
    let server_cfg = ServerConfig::builder_with_provider(Arc::clone(&provider))
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_client_cert_verifier(client_verifier)
        .with_single_cert(
            vec![srv_cert.der().clone()],
            PrivateKeyDer::from_pem_slice(srv_key.serialize_pem().as_bytes()).unwrap(),
        )
        .unwrap();

    let acceptor = TlsAcceptor::from(Arc::new(server_cfg));
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();

    let server_task = tokio::spawn(async move {
        // 1) Valid enrolled edge client connection
        let (stream, _) = listener.accept().await.unwrap();
        let mut tls = acceptor.accept(stream).await.unwrap();
        let peer_certs = tls.get_ref().1.peer_certificates().unwrap();
        let node_id = verify_edge_peer_san(peer_certs[0].as_ref()).unwrap();
        assert_eq!(node_id, NodeId::new("edge-fra-01"));
        let mut buf = [0u8; 4];
        tls.read_exact(&mut buf).await.unwrap();
        assert_eq!(&buf, b"ping");
        tls.write_all(b"pong").await.unwrap();
        tls.shutdown().await.unwrap();

        // 2) Rogue self-signed client must be rejected by ClusterCa client_cert_verifier
        let (rogue_stream, _) = listener.accept().await.unwrap();
        let rogue_res = acceptor.accept(rogue_stream).await;
        assert!(rogue_res.is_err());
    });

    // Valid client config with enrolled cert
    let client_chain = CertificateDer::pem_slice_iter(identity.node_cert_pem.as_bytes())
        .collect::<Result<Vec<_>, _>>()
        .unwrap();
    let client_key = PrivateKeyDer::from_pem_slice(identity_key.as_bytes()).unwrap();
    let client_cfg = ClientConfig::builder_with_provider(Arc::clone(&provider))
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_root_certificates(srv_roots.clone())
        .with_client_auth_cert(client_chain, client_key)
        .unwrap();
    let connector = TlsConnector::from(Arc::new(client_cfg));
    let tcp = TcpStream::connect(addr).await.unwrap();
    let mut tls = connector
        .connect(ServerName::try_from("hub.internal").unwrap(), tcp)
        .await
        .unwrap();
    tls.write_all(b"ping").await.unwrap();
    let mut reply = [0u8; 4];
    tls.read_exact(&mut reply).await.unwrap();
    assert_eq!(&reply, b"pong");

    // Rogue client signed by unrelated key
    let rogue_key = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256).unwrap();
    let mut rogue_params = CertificateParams::new(vec!["edge-rogue".to_owned()]).unwrap();
    rogue_params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ClientAuth];
    let rogue_cert = rogue_params.self_signed(&rogue_key).unwrap();
    let rogue_cfg = ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_root_certificates(srv_roots)
        .with_client_auth_cert(
            vec![rogue_cert.der().clone()],
            PrivateKeyDer::from_pem_slice(rogue_key.serialize_pem().as_bytes()).unwrap(),
        )
        .unwrap();
    let rogue_connector = TlsConnector::from(Arc::new(rogue_cfg));
    let rogue_tcp = TcpStream::connect(addr).await.unwrap();
    let rogue_handshake = rogue_connector
        .connect(ServerName::try_from("hub.internal").unwrap(), rogue_tcp)
        .await;
    if let Ok(mut stream) = rogue_handshake {
        // TLS 1.3 may defer client cert alert until first read/write
        let mut buf = [0u8; 1];
        assert!(stream.read(&mut buf).await.is_err());
    }

    server_task.await.unwrap();
}

#[test]
fn cluster_cert_algorithm_parsing_display_and_serde() {
    assert_eq!(
        ClusterCertAlgorithm::default(),
        ClusterCertAlgorithm::MlDsa87
    );
    assert_eq!(ClusterCertAlgorithm::MlDsa87.to_string(), "ml-dsa-87");
    assert_eq!(ClusterCertAlgorithm::MlDsa65.to_string(), "ml-dsa-65");
    assert_eq!(ClusterCertAlgorithm::EcdsaP256.to_string(), "ecdsa-p256");

    assert_eq!(
        ClusterCertAlgorithm::from_str("ml-dsa-87").unwrap(),
        ClusterCertAlgorithm::MlDsa87
    );
    assert_eq!(
        ClusterCertAlgorithm::from_str("ML-DSA-65").unwrap(),
        ClusterCertAlgorithm::MlDsa65
    );
    assert_eq!(
        ClusterCertAlgorithm::from_str("ecdsa-p256").unwrap(),
        ClusterCertAlgorithm::EcdsaP256
    );
    assert_eq!(
        ClusterCertAlgorithm::from_str("ec-p256").unwrap(),
        ClusterCertAlgorithm::EcdsaP256
    );
    assert!(matches!(
        ClusterCertAlgorithm::from_str("rsa-2048"),
        Err(PkiError::UnsupportedAlgorithm(_))
    ));
}

#[tokio::test]
async fn default_ca_is_ml_dsa_87_and_hub_node_certs_are_ml_dsa_65() {
    let (_dir, store, cipher) = setup_store_and_cipher().await.unwrap();
    let ca = ClusterCa::load_or_init(store, cipher, ClusterCaConfig::default())
        .await
        .unwrap();

    assert_eq!(
        detect_cert_algorithm(ca.ca_cert_der().as_ref()).unwrap(),
        ClusterCertAlgorithm::MlDsa87
    );
    assert!(parse_cert_not_after_unix(ca.ca_cert_der().as_ref()).unwrap() > 0);

    let server_cert = ca
        .service(
            nozdormu_ctrl_pki::Service::WatchHub,
            &["hub.internal".to_owned(), "127.0.0.1".to_owned()],
        )
        .await
        .unwrap();
    let server_chain: Vec<CertificateDer<'static>> =
        CertificateDer::pem_slice_iter(server_cert.cert_chain_pem.as_bytes())
            .collect::<Result<Vec<_>, _>>()
            .unwrap();
    assert_eq!(server_chain.len(), 2);
    assert_eq!(
        detect_cert_algorithm(server_chain[0].as_ref()).unwrap(),
        ClusterCertAlgorithm::MlDsa65
    );
    assert_eq!(
        detect_cert_algorithm(server_chain[1].as_ref()).unwrap(),
        ClusterCertAlgorithm::MlDsa87
    );
    assert_eq!(
        parse_cert_not_after_unix(server_chain[0].as_ref()).unwrap(),
        zilliax::Chain::from_pem(server_cert.cert_chain_pem.clone())
            .unwrap()
            .info()
            .unwrap()
            .not_after
    );

    let jt = ca
        .issue_join_token(
            Some(NodeId::new("edge-pqc-01")),
            nozdormu_proto::NodeRole::Edge,
            300,
        )
        .await
        .unwrap();
    let (request, enrolled_key) = nozdormu_test_pki::enrollment(
        ca.node_algorithm(),
        &NodeId::new("edge-pqc-01"),
        nozdormu_proto::NodeRole::Edge,
        jt.raw_token.expose_secret(),
    );
    let enrolled = ca.enroll_node(request).await.unwrap();
    let node_der = CertificateDer::from_pem_slice(enrolled.node_cert_pem.as_bytes()).unwrap();
    assert_eq!(
        detect_cert_algorithm(node_der.as_ref()).unwrap(),
        ClusterCertAlgorithm::MlDsa65
    );
    assert_eq!(
        verify_edge_peer_san(node_der.as_ref()).unwrap(),
        NodeId::new("edge-pqc-01")
    );
    assert_eq!(
        parse_cert_not_after_unix(node_der.as_ref()).unwrap(),
        enrolled.not_after_unix
    );

    // Pure PQC mTLS handshake using cluster_mtls_provider() + TLS 1.3 + ML-DSA-87 CA -> ML-DSA-65 certs
    let pqc_provider = cluster_mtls_provider();
    let verifier = ca.build_client_verifier().unwrap();
    let server_cfg = ServerConfig::builder_with_provider(Arc::clone(&pqc_provider))
        .with_protocol_versions(&[&rustls::version::TLS13])
        .unwrap()
        .with_client_cert_verifier(verifier)
        .with_single_cert(
            server_chain,
            PrivateKeyDer::from_pem_slice(server_cert.key_pem.as_bytes()).unwrap(),
        )
        .unwrap();

    let acceptor = TlsAcceptor::from(Arc::new(server_cfg));
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();

    let server_task = tokio::spawn(async move {
        let (stream, _) = listener.accept().await.unwrap();
        let mut tls = acceptor.accept(stream).await.unwrap();
        let (_, conn) = tls.get_ref();
        assert_eq!(conn.protocol_version(), Some(ProtocolVersion::TLSv1_3));
        assert_eq!(
            conn.negotiated_cipher_suite().unwrap().suite(),
            aws_lc_rs::cipher_suite::TLS13_AES_256_GCM_SHA384.suite()
        );
        let kx_name = conn.negotiated_key_exchange_group().unwrap().name();
        assert!(
            PQC_KX_GROUPS.iter().any(|g| g.name() == kx_name),
            "expected PQC KX group, got {kx_name:?}"
        );
        let peer_certs = conn.peer_certificates().unwrap();
        assert_eq!(
            verify_edge_peer_san(peer_certs[0].as_ref()).unwrap(),
            NodeId::new("edge-pqc-01")
        );
        tls.write_all(b"ok").await.unwrap();
    });

    let client_key = PrivateKeyDer::from_pem_slice(enrolled_key.as_bytes()).unwrap();
    let client_cfg = ClientConfig::builder_with_provider(pqc_provider)
        .with_protocol_versions(&[&rustls::version::TLS13])
        .unwrap()
        .with_root_certificates(ca.root_cert_store().unwrap())
        .with_client_auth_cert(
            CertificateDer::pem_slice_iter(enrolled.node_cert_pem.as_bytes())
                .collect::<Result<Vec<_>, _>>()
                .unwrap(),
            client_key,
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
    server_task.await.unwrap();
}

#[tokio::test]
async fn configurable_ml_dsa_87_leaf_and_hub_certs_with_online_renewal() {
    let (_dir, store, cipher) = setup_store_and_cipher().await.unwrap();
    let cfg = ClusterCaConfig {
        ca_algorithm: ClusterCertAlgorithm::MlDsa87,
        hub_cert_algorithm: ClusterCertAlgorithm::MlDsa87,
        node_cert_algorithm: ClusterCertAlgorithm::MlDsa87,
        ..ClusterCaConfig::default()
    };
    let ca = ClusterCa::load_or_init(Arc::clone(&store), Arc::clone(&cipher), cfg)
        .await
        .unwrap();

    let server_cert = ca
        .service(
            nozdormu_ctrl_pki::Service::WatchHub,
            &["hub.internal".to_owned()],
        )
        .await
        .unwrap();
    let server_der = CertificateDer::from_pem_slice(server_cert.cert_chain_pem.as_bytes()).unwrap();
    assert_eq!(
        detect_cert_algorithm(server_der.as_ref()).unwrap(),
        ClusterCertAlgorithm::MlDsa87
    );

    let jt = ca
        .issue_join_token(
            Some(NodeId::new("edge-87")),
            nozdormu_proto::NodeRole::Edge,
            300,
        )
        .await
        .unwrap();
    let (request, _enrolled_key) = nozdormu_test_pki::enrollment(
        ca.node_algorithm(),
        &NodeId::new("edge-87"),
        nozdormu_proto::NodeRole::Edge,
        jt.raw_token.expose_secret(),
    );
    let enrolled = ca.enroll_node(request).await.unwrap();
    let node_der = CertificateDer::from_pem_slice(enrolled.node_cert_pem.as_bytes()).unwrap();
    assert_eq!(
        detect_cert_algorithm(node_der.as_ref()).unwrap(),
        ClusterCertAlgorithm::MlDsa87
    );

    // Online renewal via with_config switches leaf cert algorithm cleanly
    let ca_65 = ca.with_config(ClusterCaConfig {
        node_cert_algorithm: ClusterCertAlgorithm::MlDsa65,
        ..ClusterCaConfig::default()
    });
    let id = NodeId::new("edge-87");
    let (request, _) = nozdormu_test_pki::enrollment(
        ca_65.node_algorithm(),
        &id,
        nozdormu_proto::NodeRole::Edge,
        "",
    );
    let renewed = ca_65
        .rotate_node(&id, &zilliax::fingerprint(&node_der), request.request)
        .await
        .unwrap();
    let renewed_der = CertificateDer::from_pem_slice(renewed.node_cert_pem.as_bytes()).unwrap();
    assert_eq!(
        detect_cert_algorithm(renewed_der.as_ref()).unwrap(),
        ClusterCertAlgorithm::MlDsa65
    );
    assert_eq!(
        verify_edge_peer_san(renewed_der.as_ref()).unwrap(),
        NodeId::new("edge-87")
    );
}

#[tokio::test]
async fn legacy_ecdsa_p256_cluster_ca_reloads_compatibly_under_default_config() {
    let (_dir, store, cipher) = setup_store_and_cipher().await.unwrap();
    let legacy_cfg = ClusterCaConfig {
        ca_algorithm: ClusterCertAlgorithm::EcdsaP256,
        hub_cert_algorithm: ClusterCertAlgorithm::EcdsaP256,
        node_cert_algorithm: ClusterCertAlgorithm::EcdsaP256,
        ..ClusterCaConfig::default()
    };
    let legacy_ca = ClusterCa::load_or_init(Arc::clone(&store), Arc::clone(&cipher), legacy_cfg)
        .await
        .unwrap();
    assert_eq!(
        detect_cert_algorithm(legacy_ca.ca_cert_der().as_ref()).unwrap(),
        ClusterCertAlgorithm::EcdsaP256
    );

    // Reloading with default ML-DSA ClusterCaConfig must NOT reject the persisted ECDSA CA.
    let reloaded = ClusterCa::load_or_init(store, cipher, ClusterCaConfig::default())
        .await
        .unwrap();
    assert_eq!(reloaded.ca_cert_pem(), legacy_ca.ca_cert_pem());
    assert_eq!(
        detect_cert_algorithm(reloaded.ca_cert_der().as_ref()).unwrap(),
        ClusterCertAlgorithm::EcdsaP256
    );

    // The reloaded legacy CA can still issue ML-DSA-65 leaf certs and verify them with cluster_mtls_provider().
    let jt = reloaded
        .issue_join_token(
            Some(NodeId::new("edge-legacy-ca")),
            nozdormu_proto::NodeRole::Edge,
            300,
        )
        .await
        .unwrap();
    let (request, enrolled_key) = nozdormu_test_pki::enrollment(
        reloaded.node_algorithm(),
        &NodeId::new("edge-legacy-ca"),
        nozdormu_proto::NodeRole::Edge,
        jt.raw_token.expose_secret(),
    );
    let enrolled = reloaded.enroll_node(request).await.unwrap();
    let node_der = CertificateDer::from_pem_slice(enrolled.node_cert_pem.as_bytes()).unwrap();
    assert_eq!(
        detect_cert_algorithm(node_der.as_ref()).unwrap(),
        ClusterCertAlgorithm::MlDsa65
    );

    let pqc_provider = cluster_mtls_provider();
    let server_cert = reloaded
        .service(
            nozdormu_ctrl_pki::Service::WatchHub,
            &["hub.internal".to_owned()],
        )
        .await
        .unwrap();
    let server_chain: Vec<CertificateDer<'static>> =
        CertificateDer::pem_slice_iter(server_cert.cert_chain_pem.as_bytes())
            .collect::<Result<Vec<_>, _>>()
            .unwrap();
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
        let (stream, _) = listener.accept().await.unwrap();
        let tls = acceptor.accept(stream).await.unwrap();
        let peer_certs = tls.get_ref().1.peer_certificates().unwrap();
        assert_eq!(
            verify_edge_peer_san(peer_certs[0].as_ref()).unwrap(),
            NodeId::new("edge-legacy-ca")
        );
    });

    let client_cfg = ClientConfig::builder_with_provider(pqc_provider)
        .with_protocol_versions(&[&rustls::version::TLS13])
        .unwrap()
        .with_root_certificates(reloaded.root_cert_store().unwrap())
        .with_client_auth_cert(
            CertificateDer::pem_slice_iter(enrolled.node_cert_pem.as_bytes())
                .collect::<Result<Vec<_>, _>>()
                .unwrap(),
            PrivateKeyDer::from_pem_slice(enrolled_key.as_bytes()).unwrap(),
        )
        .unwrap();
    let connector = TlsConnector::from(Arc::new(client_cfg));
    let tcp = TcpStream::connect(addr).await.unwrap();
    let mut tls = connector
        .connect(ServerName::try_from("hub.internal").unwrap(), tcp)
        .await
        .unwrap();
    tls.shutdown().await.unwrap();
    server_task.await.unwrap();
}

#[tokio::test]
async fn rogue_ml_dsa_65_client_cert_with_valid_san_is_rejected() {
    let (_dir, store, cipher) = setup_store_and_cipher().await.unwrap();
    let ca = ClusterCa::load_or_init(store, cipher, ClusterCaConfig::default())
        .await
        .unwrap();

    let server_cert = ca
        .service(
            nozdormu_ctrl_pki::Service::WatchHub,
            &["hub.internal".to_owned()],
        )
        .await
        .unwrap();
    let server_chain: Vec<CertificateDer<'static>> =
        CertificateDer::pem_slice_iter(server_cert.cert_chain_pem.as_bytes())
            .collect::<Result<Vec<_>, _>>()
            .unwrap();
    let pqc_provider = cluster_mtls_provider();
    let server_cfg = ServerConfig::builder_with_provider(Arc::clone(&pqc_provider))
        .with_protocol_versions(&[&rustls::version::TLS13])
        .unwrap()
        .with_client_cert_verifier(ca.build_client_verifier().unwrap())
        .with_single_cert(
            server_chain,
            PrivateKeyDer::from_pem_slice(server_cert.key_pem.as_bytes()).unwrap(),
        )
        .unwrap();
    let acceptor = TlsAcceptor::from(Arc::new(server_cfg));
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();

    let server_task = tokio::spawn(async move {
        let (stream, _) = listener.accept().await.unwrap();
        assert!(acceptor.accept(stream).await.is_err());
    });

    // Self-signed ML-DSA-65 cert with valid URI SAN, not signed by ClusterCa
    let rogue_key = KeyPair::generate_for(&rcgen::PKCS_ML_DSA_65).unwrap();
    let mut rogue_params = CertificateParams::default();
    rogue_params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ClientAuth];
    rogue_params.subject_alt_names = vec![rcgen::SanType::URI(
        rcgen::string::Ia5String::try_from("urn:nozdormu:node:edge-spoof").unwrap(),
    )];
    let rogue_cert = rogue_params.self_signed(&rogue_key).unwrap();

    let client_cfg = ClientConfig::builder_with_provider(pqc_provider)
        .with_protocol_versions(&[&rustls::version::TLS13])
        .unwrap()
        .with_root_certificates(ca.root_cert_store().unwrap())
        .with_client_auth_cert(
            vec![rogue_cert.der().clone()],
            PrivateKeyDer::from_pem_slice(rogue_key.serialize_pem().as_bytes()).unwrap(),
        )
        .unwrap();
    let connector = TlsConnector::from(Arc::new(client_cfg));
    let tcp = TcpStream::connect(addr).await.unwrap();
    if let Ok(mut stream) = connector
        .connect(ServerName::try_from("hub.internal").unwrap(), tcp)
        .await
    {
        let mut buf = [0u8; 1];
        assert!(stream.read(&mut buf).await.is_err());
    }
    server_task.await.unwrap();
}

#[tokio::test]
async fn delegated_authority_overlap_and_tenant_separation() {
    use nozdormu_ctrl_pki::{TrustAction, change_cluster_trust};
    let (_dir, store, cipher) = setup_store_and_cipher().await.unwrap();
    let cfg = ClusterCaConfig::default();
    let old = ClusterCa::load_or_init(store.clone(), cipher.clone(), cfg.clone())
        .await
        .unwrap();
    let site = old.site_issuer(&"shop".into()).await.unwrap();
    assert_ne!(site.root_pem(), old.ca_cert_pem());
    let origin = old.origin_issuer(&"shop".into()).await.unwrap();
    assert_ne!(origin.root_pem(), site.root_pem());
    assert_ne!(origin.root_pem(), old.ca_cert_pem());
    assert_ne!(
        origin.root_pem(),
        old.origin_issuer(&"other".into()).await.unwrap().root_pem()
    );
    assert_eq!(
        origin.root_pem(),
        old.origin_issuer(&"shop".into()).await.unwrap().root_pem()
    );
    assert_ne!(
        site.root_pem(),
        old.site_issuer(&"other".into()).await.unwrap().root_pem()
    );
    assert_eq!(
        site.root_pem(),
        old.site_issuer(&"shop".into()).await.unwrap().root_pem()
    );
    let bundle = change_cluster_trust(store.as_ref(), &cipher, &cfg, TrustAction::Prepare)
        .await
        .unwrap();
    assert_eq!(
        bundle,
        change_cluster_trust(store.as_ref(), &cipher, &cfg, TrustAction::Prepare)
            .await
            .unwrap()
    );
    assert_eq!(CertificateDer::pem_slice_iter(bundle.as_bytes()).count(), 2);
    assert!(
        change_cluster_trust(
            store.as_ref(),
            &cipher,
            &cfg,
            TrustAction::Activate("stale")
        )
        .await
        .is_err()
    );
    let digest = zilliax::fingerprint(bundle.as_bytes());
    change_cluster_trust(
        store.as_ref(),
        &cipher,
        &cfg,
        TrustAction::Activate(&digest),
    )
    .await
    .unwrap();
    let new = ClusterCa::load_or_init(store.clone(), cipher.clone(), cfg.clone())
        .await
        .unwrap();
    assert_ne!(old.ca_cert_der(), new.ca_cert_der());
    assert_eq!(new.root_cert_store().unwrap().len(), 2);
    change_cluster_trust(
        store.as_ref(),
        &cipher,
        &cfg,
        TrustAction::Rollback(&digest),
    )
    .await
    .unwrap();
    let restored = ClusterCa::load_or_init(store.clone(), cipher.clone(), cfg.clone())
        .await
        .unwrap();
    assert_eq!(old.ca_cert_der(), restored.ca_cert_der());
    change_cluster_trust(
        store.as_ref(),
        &cipher,
        &cfg,
        TrustAction::Activate(&digest),
    )
    .await
    .unwrap();
    change_cluster_trust(store.as_ref(), &cipher, &cfg, TrustAction::Retire(&digest))
        .await
        .unwrap();
    let final_ca = ClusterCa::load_or_init(store, cipher, cfg).await.unwrap();
    assert_eq!(new.ca_cert_der(), final_ca.ca_cert_der());
    assert_eq!(final_ca.root_cert_store().unwrap().len(), 1);
}

#[tokio::test]
async fn service_keys_are_isolated_durable_and_bound_to_the_current_signer() {
    use nozdormu_ctrl_pki::{Service, TrustAction, change_cluster_trust};
    use nozdormu_ctrl_store::AuthorityScope;
    let (_dir, store, cipher) = setup_store_and_cipher().await.unwrap();
    let cfg = ClusterCaConfig::default();
    let load = || ClusterCa::load_or_init(store.clone(), cipher.clone(), cfg.clone());
    let first = load().await.unwrap();
    let second = load().await.unwrap();
    let names = ["127.0.0.1", "localhost"];
    let (one, two) = tokio::join!(
        first.service(Service::WatchHub, names),
        second.service(Service::WatchHub, ["LOCALHOST.", "127.0.0.1"])
    );
    let hub = one.unwrap();
    assert_eq!(hub, two.unwrap());
    for service in [Service::Enrollment, Service::Api, Service::Resolver] {
        let identity = first.service(service, names).await.unwrap();
        assert_ne!(identity.key_pem, hub.key_pem);
        assert_eq!(
            load().await.unwrap().service(service, names).await.unwrap(),
            identity
        );
    }
    let state = store
        .get_authority(AuthorityScope::Cluster)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(state.current.services.len(), 4);
    assert!(
        !serde_json::to_string(&state)
            .unwrap()
            .contains("PRIVATE KEY")
    );
    let mut due = state.clone();
    for entry in due.current.services.values_mut() {
        entry.renew_at = 0;
    }
    store
        .exchange_authority(AuthorityScope::Cluster, Some(state), due)
        .await
        .unwrap();
    let replacement = second.service(Service::WatchHub, names).await.unwrap();
    assert_ne!(hub, replacement);
    let roots = change_cluster_trust(store.as_ref(), &cipher, &cfg, TrustAction::Prepare)
        .await
        .unwrap();
    let digest = zilliax::fingerprint(roots.as_bytes());
    change_cluster_trust(
        store.as_ref(),
        &cipher,
        &cfg,
        TrustAction::Activate(&digest),
    )
    .await
    .unwrap();
    assert!(matches!(
        first.service(Service::WatchHub, names).await,
        Err(PkiError::Store(StoreError::Conflict))
    ));
    let id = NodeId::new("edge-trust");
    let role = nozdormu_proto::NodeRole::Edge;
    let token = first
        .issue_join_token(Some(id.clone()), role, 60)
        .await
        .unwrap();
    let (enrollment, _) = nozdormu_test_pki::enrollment(
        first.node_algorithm(),
        &id,
        role,
        token.raw_token.expose_secret(),
    );
    assert!(matches!(
        first.enroll_node(enrollment.clone()).await,
        Err(PkiError::Store(StoreError::Conflict))
    ));
    let current = load().await.unwrap();
    let enrolled = current.enroll_node(enrollment).await.unwrap();
    assert_eq!(enrolled.cluster_ca_pem, roots);
    let active = current.service(Service::WatchHub, names).await.unwrap();
    assert_ne!(active, replacement);
    change_cluster_trust(
        store.as_ref(),
        &cipher,
        &cfg,
        TrustAction::Rollback(&digest),
    )
    .await
    .unwrap();
    assert_eq!(
        load()
            .await
            .unwrap()
            .service(Service::WatchHub, names)
            .await
            .unwrap(),
        replacement
    );
}
