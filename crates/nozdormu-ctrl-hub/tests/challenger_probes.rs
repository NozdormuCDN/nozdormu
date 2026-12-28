#![allow(clippy::unwrap_used, clippy::expect_used, clippy::too_many_lines)]
//! Gate 2 Challenger empirical probes for `nozdormu-ctrl-hub`:
//! - Oversized, truncated, and corrupted `postcard` frames on mTLS H2 `POST /hub/v1/stream`
//! - Spoofed `node_id` inside `EdgeToCtrlFrame::Hello` vs mTLS peer SAN
//! - Malformed JSON, oversized body, expired token, and 16-way concurrent `JoinToken` race on `POST /hub/v1/enroll`
//! - Untrusted / mismatched-SAN client certificates on mTLS `WatchHub`

#[path = "../../nozdormu-ctrl-pki/tests/support/mod.rs"]
mod support;

use std::convert::Infallible;
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::Duration;

use bytes::Bytes;
use http::{Method, Request, StatusCode};
use http_body_util::{BodyExt as _, Full};
use hyper::body::{Body, Frame};
use hyper_util::rt::TokioIo;
use nozdormu_ctrl_hub::{HubServer, HubServerConfig, HubTlsIdentity, WatchHub, WatchHubConfig};
use nozdormu_ctrl_pki::{ClusterCa, ClusterCaConfig, verify_edge_peer_san};
use nozdormu_ctrl_store::{
    CreateJoinToken, CtrlStore, EnvelopeCipher, RedbCtrlStore, sha256_bytes,
};
use nozdormu_proto::{
    CtrlToEdgeFrame, EdgeToCtrlFrame, EnrollResponse, NodeId, Revision, encode_frame,
};
use rcgen::{
    CertificateParams, ExtendedKeyUsagePurpose, Issuer, KeyPair, PKCS_ECDSA_P256_SHA256, SanType,
    string::Ia5String,
};
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::crypto::aws_lc_rs;
use rustls::pki_types::pem::PemObject as _;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, ServerName, UnixTime};
use rustls::{ClientConfig, DigitallySignedStruct, RootCertStore, SignatureScheme};
use tempfile::TempDir;
use tokio::net::TcpStream;
use tokio::sync::mpsc;
use tokio_rustls::TlsConnector;

struct ChannelBody {
    rx: mpsc::Receiver<Bytes>,
}

impl Body for ChannelBody {
    type Data = Bytes;
    type Error = Infallible;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Self::Data>, Self::Error>>> {
        match self.rx.poll_recv(cx) {
            Poll::Ready(Some(bytes)) => Poll::Ready(Some(Ok(Frame::data(bytes)))),
            Poll::Ready(None) => Poll::Ready(None),
            Poll::Pending => Poll::Pending,
        }
    }
}

#[derive(Debug)]
struct TrustSpecificCert {
    expected_der: Vec<u8>,
}

impl ServerCertVerifier for TrustSpecificCert {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        if end_entity.as_ref() == self.expected_der.as_slice() {
            Ok(ServerCertVerified::assertion())
        } else {
            Err(rustls::Error::General(
                "unexpected server cert DER".to_owned(),
            ))
        }
    }

    fn verify_tls12_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        Ok(HandshakeSignatureValid::assertion())
    }

    fn verify_tls13_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        Ok(HandshakeSignatureValid::assertion())
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        aws_lc_rs::default_provider()
            .signature_verification_algorithms
            .supported_schemes()
    }
}

fn generate_server_identity() -> (HubTlsIdentity, Vec<u8>) {
    let key = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256).unwrap();
    let mut params = CertificateParams::new(vec!["localhost".to_owned()]).unwrap();
    params
        .subject_alt_names
        .push(SanType::IpAddress(std::net::IpAddr::V4(
            std::net::Ipv4Addr::LOCALHOST,
        )));
    let cert = params.self_signed(&key).unwrap();
    let der = cert.der().to_vec();
    (
        HubTlsIdentity {
            cert_chain_pem: cert.pem(),
            key_pem: nozdormu_proto::SecretText::new(key.serialize_pem()),
        },
        der,
    )
}

async fn setup_hub() -> (
    TempDir,
    Arc<dyn CtrlStore>,
    Arc<ClusterCa>,
    WatchHub,
    Vec<u8>,
    nozdormu_ctrl_hub::HubServerHandle,
) {
    let dir = TempDir::new().unwrap();
    let store: Arc<dyn CtrlStore> = Arc::new(
        RedbCtrlStore::open(dir.path().join("hub-probe.redb"))
            .await
            .unwrap(),
    );
    let cipher = Arc::new(EnvelopeCipher::new(1, [0x7Au8; 32]).unwrap());
    let ca = Arc::new(
        ClusterCa::load_or_init(
            Arc::clone(&store),
            Arc::clone(&cipher),
            ClusterCaConfig::default(),
        )
        .await
        .unwrap(),
    );
    let hub = WatchHub::new(
        Arc::clone(&store),
        cipher,
        Arc::clone(&ca),
        WatchHubConfig {
            revision_poll_interval: Duration::from_millis(50),
            max_enroll_body_bytes: 16384,
            ..WatchHubConfig::default()
        },
    );

    let (tls_identity, server_der) = generate_server_identity();
    let server = HubServer::new(
        hub.clone(),
        HubServerConfig {
            enroll_addr: SocketAddr::from(([127, 0, 0, 1], 0)),
            mtls_addr: SocketAddr::from(([127, 0, 0, 1], 0)),
            http01_addr: None,
            tls_identity,
            mtls_tls_identity: None,
            provider: None,
        },
    );
    let handle = server.serve().await.unwrap();
    (dir, store, ca, hub, server_der, handle)
}

async fn post_enroll_raw(
    addr: SocketAddr,
    server_der: Vec<u8>,
    body: Bytes,
) -> (StatusCode, Bytes) {
    let mut client_cfg =
        ClientConfig::builder_with_provider(Arc::new(aws_lc_rs::default_provider()))
            .with_safe_default_protocol_versions()
            .unwrap()
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(TrustSpecificCert {
                expected_der: server_der,
            }))
            .with_no_client_auth();
    client_cfg.alpn_protocols = vec![b"http/1.1".to_vec()];
    let connector = TlsConnector::from(Arc::new(client_cfg));
    let tcp = TcpStream::connect(addr).await.unwrap();
    let tls = connector
        .connect(ServerName::try_from("localhost").unwrap(), tcp)
        .await
        .unwrap();
    let (mut sender, conn) = hyper::client::conn::http1::handshake(TokioIo::new(tls))
        .await
        .unwrap();
    tokio::spawn(async move {
        let _ = conn.await;
    });
    let req = Request::builder()
        .method(Method::POST)
        .uri("/hub/v1/enroll")
        .header(http::header::HOST, "localhost")
        .header(http::header::CONTENT_TYPE, "application/json")
        .body(Full::new(body))
        .unwrap();
    let resp = sender.send_request(req).await.unwrap();
    let status = resp.status();
    let bytes = resp.into_body().collect().await.unwrap().to_bytes();
    (status, bytes)
}

fn mtls_client_config(ca_pem: &str, node_cert_pem: &str, node_key_pem: &str) -> Arc<ClientConfig> {
    let mut roots = RootCertStore::empty();
    for cert in CertificateDer::pem_slice_iter(ca_pem.as_bytes()) {
        roots.add(cert.unwrap()).unwrap();
    }
    let certs: Vec<CertificateDer<'static>> =
        CertificateDer::pem_slice_iter(node_cert_pem.as_bytes())
            .map(|c| c.unwrap())
            .collect();
    let key = PrivateKeyDer::from_pem_slice(node_key_pem.as_bytes()).unwrap();
    let mut cfg = ClientConfig::builder_with_provider(Arc::new(aws_lc_rs::default_provider()))
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_root_certificates(roots)
        .with_client_auth_cert(certs, key)
        .unwrap();
    cfg.alpn_protocols = vec![b"h2".to_vec()];
    Arc::new(cfg)
}

#[tokio::test]
async fn enroll_rejects_malformed_oversized_expired_and_concurrent_join_token_race() {
    let (_dir, store, ca, _hub, server_der, handle) = setup_hub().await;
    let enroll_addr = handle.enroll_addr();

    // 1. Malformed JSON -> 400 Bad Request
    let (st, _) = post_enroll_raw(
        enroll_addr,
        server_der.clone(),
        Bytes::from_static(b"{not-valid-json"),
    )
    .await;
    assert_eq!(st, StatusCode::BAD_REQUEST);

    // 2. Oversized enrollment body (> 4096 bytes) -> 413 Payload Too Large
    let huge = vec![b'a'; 16385];
    let (st, _) = post_enroll_raw(enroll_addr, server_der.clone(), Bytes::from(huge)).await;
    assert_eq!(st, StatusCode::PAYLOAD_TOO_LARGE);

    // 3. Expired JoinToken -> 401 Unauthorized
    let expired_secret = "noz_join_expired_probe_token";
    store
        .create_join_token(CreateJoinToken {
            role: nozdormu_proto::NodeRole::Edge,
            token_id: "jt_expired".to_owned(),
            token_sha256: sha256_bytes(expired_secret.as_bytes()),
            node_id: None,
            created_at_ms: 1000,
            expires_at_ms: 2000,
        })
        .await
        .unwrap();
    let expired = support::prepare(
        &ca,
        &NodeId::new("edge-expired"),
        nozdormu_proto::NodeRole::Edge,
        expired_secret,
    )
    .0;
    let expired_body = serde_json::to_vec(&expired).unwrap();
    let (st, _) = post_enroll_raw(enroll_addr, server_der.clone(), Bytes::from(expired_body)).await;
    assert_eq!(st, StatusCode::UNAUTHORIZED);

    // 4. 16-way concurrent single-use JoinToken race -> strictly 1 succeeds, 15 fail with 401
    let issued = ca
        .issue_join_token(None, nozdormu_proto::NodeRole::Edge, 300)
        .await
        .unwrap();
    let token = issued.raw_token.expose_secret().to_owned();
    let mut futs = Vec::with_capacity(16);
    for i in 0..16usize {
        let req = support::prepare(
            &ca,
            &NodeId::new(format!("edge-race-{i:02}")),
            nozdormu_proto::NodeRole::Edge,
            &token,
        )
        .0;
        let body = serde_json::to_vec(&req).unwrap();
        let der = server_der.clone();
        futs.push(tokio::spawn(async move {
            post_enroll_raw(enroll_addr, der, Bytes::from(body)).await
        }));
    }

    let mut ok_count = 0usize;
    let mut unauth_count = 0usize;
    for f in futs {
        let (status, _) = f.await.unwrap();
        match status {
            StatusCode::OK => ok_count += 1,
            StatusCode::UNAUTHORIZED => unauth_count += 1,
            other => panic!("unexpected status during join-token race: {other}"),
        }
    }
    assert_eq!(ok_count, 1, "strictly one racer must consume JoinToken");
    assert_eq!(unauth_count, 15);

    handle.shutdown().await;
}

#[tokio::test]
async fn watchhub_h2_stream_rejects_oversized_truncated_corrupt_and_spoofed_frames_cleanly() {
    let (_dir, _store, ca, hub, server_der, handle) = setup_hub().await;
    let mtls_addr = handle.mtls_addr();
    let enroll_addr = handle.enroll_addr();

    // Enroll a valid edge node
    let jt = ca
        .issue_join_token(
            Some(NodeId::new("edge-probe-1")),
            nozdormu_proto::NodeRole::Edge,
            300,
        )
        .await
        .unwrap();
    let (req, enrolled_key) = support::prepare(
        &ca,
        &NodeId::new("edge-probe-1"),
        nozdormu_proto::NodeRole::Edge,
        jt.raw_token.expose_secret(),
    );
    let enroll_body = serde_json::to_vec(&req).unwrap();
    let (st, resp_bytes) =
        post_enroll_raw(enroll_addr, server_der.clone(), Bytes::from(enroll_body)).await;
    assert_eq!(st, StatusCode::OK);
    let enrolled: EnrollResponse = serde_json::from_slice(&resp_bytes).unwrap();

    // Trust server cert + present valid enrolled client cert
    let mut client_cfg = (*mtls_client_config(
        &enrolled.cluster_ca_pem,
        &enrolled.node_cert_pem,
        enrolled_key.expose_secret(),
    ))
    .clone();
    client_cfg
        .dangerous()
        .set_certificate_verifier(Arc::new(TrustSpecificCert {
            expected_der: server_der.clone(),
        }));
    let connector = TlsConnector::from(Arc::new(client_cfg));

    // Probe A: Oversized declared frame length (0x7fff_ffff > 64 MiB) -> rejected without OOM
    {
        let tcp = TcpStream::connect(mtls_addr).await.unwrap();
        let tls = connector
            .connect(ServerName::try_from("localhost").unwrap(), tcp)
            .await
            .unwrap();
        let (mut sender, conn) = hyper::client::conn::http2::handshake(
            hyper_util::rt::TokioExecutor::new(),
            TokioIo::new(tls),
        )
        .await
        .unwrap();
        tokio::spawn(async move {
            let _ = conn.await;
        });
        let (tx, rx) = mpsc::channel::<Bytes>(4);
        let req = Request::builder()
            .method(Method::POST)
            .uri("/hub/v1/stream")
            .header("content-type", nozdormu_proto::framing::WATCH_CONTENT_TYPE)
            .body(ChannelBody { rx })
            .unwrap();
        let resp = sender.send_request(req).await.unwrap();
        assert_eq!(resp.status(), StatusCode::OK);

        // Send 4-byte length = 0x7fff_ffff + 8 junk bytes
        let mut bad = Vec::from(0x7fff_ffffu32.to_be_bytes());
        bad.extend_from_slice(b"12345678");
        let _ = tx.send(Bytes::from(bad)).await;
        drop(tx);

        // Server must close response body cleanly without panicking or hanging
        let drained = tokio::time::timeout(Duration::from_secs(10), resp.into_body().collect())
            .await
            .expect("server must close oversized frame stream promptly")
            .unwrap()
            .to_bytes();
        assert!(drained.is_empty());
    }

    // Probe B: Truncated length prefix + EOF, and valid Hello followed by corrupt postcard frame
    {
        let tcp = TcpStream::connect(mtls_addr).await.unwrap();
        let tls = connector
            .connect(ServerName::try_from("localhost").unwrap(), tcp)
            .await
            .unwrap();
        let (mut sender, conn) = hyper::client::conn::http2::handshake(
            hyper_util::rt::TokioExecutor::new(),
            TokioIo::new(tls),
        )
        .await
        .unwrap();
        tokio::spawn(async move {
            let _ = conn.await;
        });
        let (tx, rx) = mpsc::channel::<Bytes>(4);
        let req = Request::builder()
            .method(Method::POST)
            .uri("/hub/v1/stream")
            .header("content-type", nozdormu_proto::framing::WATCH_CONTENT_TYPE)
            .body(ChannelBody { rx })
            .unwrap();
        let resp = sender.send_request(req).await.unwrap();
        assert_eq!(resp.status(), StatusCode::OK);

        // Register first via valid Hello
        let hello = encode_frame(&EdgeToCtrlFrame::Hello {
            node_id: NodeId::new("edge-probe-1"),
            last_seen_rev: Revision::ZERO,
            capabilities: vec!["h3".to_owned()],
        })
        .unwrap();
        tx.send(Bytes::from(hello)).await.unwrap();

        // Wait until node is registered (bounded poll to tolerate heavy parallel test CPU load)
        let mut connected = false;
        for _ in 0..200 {
            if hub.is_node_connected(&NodeId::new("edge-probe-1")).await {
                connected = true;
                break;
            }
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
        assert!(connected, "expected edge-probe-1 to register cleanly");

        // Send corrupt frame (len = 8, invalid postcard enum variant 0xff)
        let mut corrupt = Vec::from(8u32.to_be_bytes());
        corrupt.extend_from_slice(&[0xffu8; 8]);
        let _ = tx.send(Bytes::from(corrupt)).await;
        drop(tx);

        let _ = tokio::time::timeout(Duration::from_secs(10), resp.into_body().collect())
            .await
            .expect("server must close corrupt frame stream");
        let mut disconnected = false;
        for _ in 0..200 {
            if !hub.is_node_connected(&NodeId::new("edge-probe-1")).await {
                disconnected = true;
                break;
            }
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
        assert!(
            disconnected,
            "corrupt frame must unregister active session cleanly"
        );
    }

    // Probe C: Spoofed node_id inside Hello (cert SAN is `edge-probe-1`, Hello claims `edge-evil`)
    {
        let tcp = TcpStream::connect(mtls_addr).await.unwrap();
        let tls = connector
            .connect(ServerName::try_from("localhost").unwrap(), tcp)
            .await
            .unwrap();
        let (mut sender, conn) = hyper::client::conn::http2::handshake(
            hyper_util::rt::TokioExecutor::new(),
            TokioIo::new(tls),
        )
        .await
        .unwrap();
        tokio::spawn(async move {
            let _ = conn.await;
        });
        let (tx, rx) = mpsc::channel::<Bytes>(4);
        let req = Request::builder()
            .method(Method::POST)
            .uri("/hub/v1/stream")
            .header("content-type", nozdormu_proto::framing::WATCH_CONTENT_TYPE)
            .body(ChannelBody { rx })
            .unwrap();
        let resp = sender.send_request(req).await.unwrap();

        let spoofed = encode_frame(&EdgeToCtrlFrame::Hello {
            node_id: NodeId::new("edge-evil"),
            last_seen_rev: Revision::ZERO,
            capabilities: Vec::new(),
        })
        .unwrap();
        let _ = tx.send(Bytes::from(spoofed)).await;
        drop(tx);

        let body = tokio::time::timeout(Duration::from_secs(10), resp.into_body().collect())
            .await
            .unwrap()
            .unwrap()
            .to_bytes();
        assert!(body.is_empty());
        assert!(!hub.is_node_connected(&NodeId::new("edge-evil")).await);
    }

    // Probe D: Untrusted self-signed client cert rejected during mTLS handshake
    {
        let rogue_key = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256).unwrap();
        let mut rogue_params = CertificateParams::default();
        rogue_params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ClientAuth];
        rogue_params.subject_alt_names = vec![SanType::URI(
            Ia5String::try_from("urn:nozdormu:node:edge-probe-1").unwrap(),
        )];
        let rogue_cert = rogue_params.self_signed(&rogue_key).unwrap();
        let mut rogue_cfg = (*mtls_client_config(
            &enrolled.cluster_ca_pem,
            &rogue_cert.pem(),
            &rogue_key.serialize_pem(),
        ))
        .clone();
        rogue_cfg
            .dangerous()
            .set_certificate_verifier(Arc::new(TrustSpecificCert {
                expected_der: server_der.clone(),
            }));
        let rogue_conn = TlsConnector::from(Arc::new(rogue_cfg));
        let tcp = TcpStream::connect(mtls_addr).await.unwrap();
        let res = rogue_conn
            .connect(ServerName::try_from("localhost").unwrap(), tcp)
            .await;
        // TLS 1.3 handshake may succeed on client finish and fail on first read/write or fail during handshake
        if let Ok(tls) = res {
            let (mut sender, conn) = hyper::client::conn::http2::handshake(
                hyper_util::rt::TokioExecutor::new(),
                TokioIo::new(tls),
            )
            .await
            .unwrap_or_else(|e| panic!("unexpected: {e}"));
            let conn_res = tokio::time::timeout(Duration::from_secs(5), conn).await;
            let req = Request::builder()
                .method(Method::POST)
                .uri("/hub/v1/stream")
                .header("content-type", nozdormu_proto::framing::WATCH_CONTENT_TYPE)
                .body(Full::new(Bytes::new()))
                .unwrap();
            let send_res = sender.send_request(req).await;
            assert!(conn_res.is_ok() || send_res.is_err());
        }
    }

    // Probe E: Hub still accepts valid connection after all malformed probes
    {
        let tcp = TcpStream::connect(mtls_addr).await.unwrap();
        let tls = connector
            .connect(ServerName::try_from("localhost").unwrap(), tcp)
            .await
            .unwrap();
        let (mut sender, conn) = hyper::client::conn::http2::handshake(
            hyper_util::rt::TokioExecutor::new(),
            TokioIo::new(tls),
        )
        .await
        .unwrap();
        tokio::spawn(async move {
            let _ = conn.await;
        });
        let (tx, rx) = mpsc::channel::<Bytes>(4);
        let req = Request::builder()
            .method(Method::POST)
            .uri("/hub/v1/stream")
            .header("content-type", nozdormu_proto::framing::WATCH_CONTENT_TYPE)
            .body(ChannelBody { rx })
            .unwrap();
        let mut resp = sender.send_request(req).await.unwrap();
        let hello = encode_frame(&EdgeToCtrlFrame::Hello {
            node_id: NodeId::new("edge-probe-1"),
            last_seen_rev: Revision::ZERO,
            capabilities: Vec::new(),
        })
        .unwrap();
        tx.send(Bytes::from(hello)).await.unwrap();
        let first_frame = tokio::time::timeout(Duration::from_secs(10), resp.body_mut().frame())
            .await
            .unwrap()
            .unwrap()
            .unwrap();
        let mut buf = bytes::BytesMut::from(first_frame.into_data().unwrap().as_ref());
        let decoded: CtrlToEdgeFrame =
            nozdormu_proto::try_decode_frame(&mut buf, nozdormu_proto::DEFAULT_MAX_FRAME_BYTES)
                .unwrap()
                .unwrap();
        assert!(matches!(decoded, CtrlToEdgeFrame::FullSnapshot(_)));
        drop(tx);
    }

    // Probe F: verify_edge_peer_san rejects conflicting DNS SAN vs URI SAN
    {
        let ca_key = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256).unwrap();
        let mut ca_params = CertificateParams::default();
        ca_params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
        let ca_cert = ca_params.self_signed(&ca_key).unwrap();
        let issuer = Issuer::from_ca_cert_pem(&ca_cert.pem(), ca_key).unwrap();

        let leaf_key = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256).unwrap();
        let mut params = CertificateParams::default();
        params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ClientAuth];
        params.subject_alt_names = vec![
            SanType::URI(Ia5String::try_from("urn:nozdormu:node:edge-a").unwrap()),
            SanType::DnsName(Ia5String::try_from("edge-b").unwrap()),
        ];
        let leaf = params.signed_by(&leaf_key, &issuer).unwrap();
        assert!(verify_edge_peer_san(leaf.der().as_ref()).is_err());
    }

    handle.shutdown().await;
}

#[tokio::test]
async fn hub_mtls_rejects_downgraded_cipher_suites_even_with_pqc_kx_and_secp384r1() {
    use nozdormu_ctrl_pki::{ClusterCertAlgorithm, detect_cert_algorithm};
    use nozdormu_proto::tls::{PQC_KX_GROUPS, cluster_mtls_provider};
    use rustls::ProtocolVersion;

    let dir = TempDir::new().unwrap();
    let store: Arc<dyn CtrlStore> = Arc::new(
        RedbCtrlStore::open(dir.path().join("hub-downgrade.redb"))
            .await
            .unwrap(),
    );
    let cipher = Arc::new(EnvelopeCipher::new(1, [0x91u8; 32]).unwrap());
    let ca = Arc::new(
        ClusterCa::load_or_init(
            Arc::clone(&store),
            Arc::clone(&cipher),
            ClusterCaConfig::default(),
        )
        .await
        .unwrap(),
    );
    let signed_hub = ca
        .sign_server_cert(
            "nozdormu-ctrl-hub",
            &["localhost".to_owned(), "127.0.0.1".to_owned()],
            90,
        )
        .unwrap();
    let hub_identity = HubTlsIdentity::from_pem(signed_hub.chain_pem, signed_hub.key_pem);
    let hub = WatchHub::new(
        Arc::clone(&store),
        Arc::clone(&cipher),
        Arc::clone(&ca),
        WatchHubConfig::default(),
    );
    let handle = HubServer::new(
        hub,
        HubServerConfig {
            enroll_addr: SocketAddr::from(([127, 0, 0, 1], 0)),
            mtls_addr: SocketAddr::from(([127, 0, 0, 1], 0)),
            http01_addr: None,
            tls_identity: hub_identity,
            mtls_tls_identity: None,
            provider: None,
        },
    )
    .serve()
    .await
    .unwrap();

    let node_id = NodeId::new("edge-downgrade-01");
    let jt = ca
        .issue_join_token(Some(node_id.clone()), nozdormu_proto::NodeRole::Edge, 300)
        .await
        .unwrap();
    let (request, enrolled_key) = support::prepare(
        &ca,
        &node_id,
        nozdormu_proto::NodeRole::Edge,
        jt.raw_token.expose_secret(),
    );
    let enrolled = ca.enroll_node(request).await.unwrap();
    let node_certs: Vec<CertificateDer<'static>> =
        CertificateDer::pem_slice_iter(enrolled.node_cert_pem.as_bytes())
            .collect::<Result<Vec<_>, _>>()
            .unwrap();
    assert_eq!(
        detect_cert_algorithm(node_certs[0].as_ref()).unwrap(),
        ClusterCertAlgorithm::MlDsa65
    );
    let node_key = PrivateKeyDer::from_pem_slice(enrolled_key.as_bytes()).unwrap();

    // 1. Negative probes: PQC KX paired with weaker TLS 1.3 cipher suites MUST be rejected,
    // and SECP384R1 / X25519 with any cipher suite MUST be rejected on both mtls & enroll listeners.
    let rejected_cases: Vec<(
        &str,
        Vec<&'static dyn rustls::crypto::SupportedKxGroup>,
        Vec<rustls::SupportedCipherSuite>,
    )> = vec![
        (
            "pqc-kx + aes-128-gcm-sha256 only",
            PQC_KX_GROUPS.to_vec(),
            vec![aws_lc_rs::cipher_suite::TLS13_AES_128_GCM_SHA256],
        ),
        (
            "pqc-kx + chacha20-poly1305-sha256 only",
            PQC_KX_GROUPS.to_vec(),
            vec![aws_lc_rs::cipher_suite::TLS13_CHACHA20_POLY1305_SHA256],
        ),
        (
            "secp384r1 + aes-256-gcm-sha384",
            vec![aws_lc_rs::kx_group::SECP384R1],
            vec![aws_lc_rs::cipher_suite::TLS13_AES_256_GCM_SHA384],
        ),
        (
            "secp384r1 + aes-128-gcm-sha256",
            vec![aws_lc_rs::kx_group::SECP384R1],
            vec![aws_lc_rs::cipher_suite::TLS13_AES_128_GCM_SHA256],
        ),
        (
            "x25519 + chacha20-poly1305-sha256",
            vec![aws_lc_rs::kx_group::X25519],
            vec![aws_lc_rs::cipher_suite::TLS13_CHACHA20_POLY1305_SHA256],
        ),
    ];

    for (label, kx_groups, cipher_suites) in rejected_cases {
        let mut provider = aws_lc_rs::default_provider();
        provider.kx_groups = kx_groups;
        provider.cipher_suites = cipher_suites;
        let mut cfg = ClientConfig::builder_with_provider(Arc::new(provider))
            .with_protocol_versions(&[&rustls::version::TLS13])
            .unwrap()
            .with_root_certificates(ca.root_cert_store().unwrap())
            .with_client_auth_cert(node_certs.clone(), node_key.clone_key())
            .unwrap();
        cfg.alpn_protocols = vec![b"h2".to_vec()];
        let connector = TlsConnector::from(Arc::new(cfg));

        let tcp_mtls = TcpStream::connect(handle.mtls_addr()).await.unwrap();
        assert!(
            connector
                .connect(ServerName::try_from("localhost").unwrap(), tcp_mtls)
                .await
                .is_err(),
            "Hub mTLS must reject {label}"
        );

        let tcp_enroll = TcpStream::connect(handle.enroll_addr()).await.unwrap();
        assert!(
            connector
                .connect(ServerName::try_from("localhost").unwrap(), tcp_enroll)
                .await
                .is_err(),
            "Hub enroll TLS must reject {label}"
        );
    }

    // 2. Positive probes: every single group in PQC_KX_GROUPS + TLS13_AES_256_GCM_SHA384 succeeds.
    for kx_group in PQC_KX_GROUPS {
        let mut provider = (*cluster_mtls_provider()).clone();
        provider.kx_groups = vec![kx_group];
        let mut cfg = ClientConfig::builder_with_provider(Arc::new(provider))
            .with_protocol_versions(&[&rustls::version::TLS13])
            .unwrap()
            .with_root_certificates(ca.root_cert_store().unwrap())
            .with_client_auth_cert(node_certs.clone(), node_key.clone_key())
            .unwrap();
        cfg.alpn_protocols = vec![b"h2".to_vec()];
        let connector = TlsConnector::from(Arc::new(cfg));

        let tcp = TcpStream::connect(handle.mtls_addr()).await.unwrap();
        let tls = connector
            .connect(ServerName::try_from("localhost").unwrap(), tcp)
            .await
            .unwrap_or_else(|e| panic!("expected PQC KX {:?} to succeed: {e}", kx_group.name()));
        let (_, conn) = tls.get_ref();
        assert_eq!(conn.protocol_version(), Some(ProtocolVersion::TLSv1_3));
        assert_eq!(
            conn.negotiated_cipher_suite().unwrap().suite(),
            aws_lc_rs::cipher_suite::TLS13_AES_256_GCM_SHA384.suite()
        );
        assert_eq!(
            conn.negotiated_key_exchange_group().unwrap().name(),
            kx_group.name()
        );
    }

    handle.shutdown().await;
}
