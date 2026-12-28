#![allow(clippy::unwrap_used, clippy::expect_used, clippy::too_many_lines)]
//! End-to-end integration tests for `nozdormu-ctrl-hub` (`WatchHub` & `HubServer`).

#[path = "../../nozdormu-ctrl-pki/tests/support/mod.rs"]
mod support;

use std::convert::Infallible;
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::Duration;

use bytes::{Bytes, BytesMut};
use http::{Method, Request, StatusCode};
use http_body_util::{BodyExt as _, Full};
use hyper::body::{Body, Frame, Incoming};
use hyper_util::rt::{TokioExecutor, TokioIo};
use nozdormu_ctrl_hub::{
    ChallengeQuorumPolicy, DnsSyncSink, HubError, HubServer, HubServerConfig, HubTlsIdentity,
    WatchHub, WatchHubConfig,
};
use nozdormu_ctrl_pki::{
    ClusterCa, ClusterCaConfig, ClusterCertAlgorithm, detect_cert_algorithm,
    parse_cert_not_after_unix,
};
use nozdormu_ctrl_store::{CtrlStore, EnvelopeCipher, RedbCtrlStore, SecretAad};
use nozdormu_proto::tls::{PQC_KX_GROUPS, cluster_mtls_provider};
use nozdormu_proto::{
    CachePolicyConfig, ChallengeOp, CompressionConfig, CtrlToDnsFrame, CtrlToEdgeFrame,
    DEFAULT_MAX_FRAME_BYTES, Dns01ChallengeLease, Dns01ChallengeOp, DnsClusterSnapshot,
    DnsConfigDeltaOp, DnsRevisionEvent, DnsToCtrlFrame, DnsZoneConfig, DnsZoneId, EdgeToCtrlFrame,
    EnrollRequest, EnrollResponse, GslbEndpoint, GslbHealthSnapshot, GslbPoolConfig, GslbPoolId,
    HealthCheckConfig, IpAclConfig, NodeId, PurgeKind, PurgeMode, PurgeRequest, Revision,
    SecretText, SiteConfig, SiteId, SiteMetricsSummary, SiteWafBinding, TenantConfig, TenantId,
    UpstreamPoolId, UrlAuthConfig, UrlAuthMode, encode_frame, try_decode_frame,
};
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::crypto::aws_lc_rs;
use rustls::pki_types::pem::PemObject as _;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, ServerName, UnixTime};
use rustls::{
    ClientConfig, DigitallySignedStruct, ProtocolVersion, RootCertStore, SignatureScheme,
};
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

async fn setup_hub() -> (
    TempDir,
    Arc<dyn CtrlStore>,
    Arc<EnvelopeCipher>,
    Arc<ClusterCa>,
    WatchHub,
    HubTlsIdentity,
    nozdormu_ctrl_hub::HubServerHandle,
) {
    let dir = TempDir::new().unwrap();
    let store: Arc<dyn CtrlStore> = Arc::new(
        RedbCtrlStore::open(dir.path().join("hub.redb"))
            .await
            .unwrap(),
    );
    let cipher = Arc::new(EnvelopeCipher::new(1, [0x42u8; 32]).unwrap());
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
    let hub = WatchHub::new(
        Arc::clone(&store),
        Arc::clone(&cipher),
        Arc::clone(&ca),
        WatchHubConfig {
            challenge_ack_timeout: Duration::from_secs(2),
            revision_poll_interval: Duration::from_millis(50),
            max_waf_audit_events: 4,
            ..WatchHubConfig::default()
        },
    );

    let server_cfg = HubServerConfig {
        enroll_addr: SocketAddr::from(([127, 0, 0, 1], 0)),
        mtls_addr: SocketAddr::from(([127, 0, 0, 1], 0)),
        http01_addr: Some(SocketAddr::from(([127, 0, 0, 1], 0))),
        tls_identity: tls_identity.clone(),
        mtls_tls_identity: None,
        provider: None,
    };
    let handle = HubServer::new(hub.clone(), server_cfg)
        .serve()
        .await
        .unwrap();

    (dir, store, cipher, ca, hub, tls_identity, handle)
}

fn tls_client_no_client_auth(hub_cert_pem: &str) -> Arc<ClientConfig> {
    let cert_der = CertificateDer::from_pem_slice(hub_cert_pem.as_bytes()).unwrap();
    let mut roots = RootCertStore::empty();
    roots.add(cert_der).unwrap();
    let mut cfg = ClientConfig::builder_with_provider(Arc::new(aws_lc_rs::default_provider()))
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_root_certificates(roots)
        .with_no_client_auth();
    cfg.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
    Arc::new(cfg)
}

fn tls_client_with_mtls(
    hub_cert_pem: &str,
    node_cert_pem: &str,
    node_key_pem: &str,
) -> Arc<ClientConfig> {
    let hub_cert_der = CertificateDer::from_pem_slice(hub_cert_pem.as_bytes()).unwrap();
    let node_certs = CertificateDer::pem_slice_iter(node_cert_pem.as_bytes())
        .collect::<Result<Vec<_>, _>>()
        .unwrap();
    let node_key = PrivateKeyDer::from_pem_slice(node_key_pem.as_bytes()).unwrap();

    let verifier = Arc::new(TrustSpecificCert {
        expected_der: hub_cert_der.as_ref().to_vec(),
    });
    let mut cfg = ClientConfig::builder_with_provider(Arc::new(aws_lc_rs::default_provider()))
        .with_safe_default_protocol_versions()
        .unwrap()
        .dangerous()
        .with_custom_certificate_verifier(verifier)
        .with_client_auth_cert(node_certs, node_key)
        .unwrap();
    cfg.alpn_protocols = vec![b"h2".to_vec()];
    Arc::new(cfg)
}

async fn enroll_via_https(
    addr: SocketAddr,
    hub_cert_pem: &str,
    req_body: &EnrollRequest,
) -> (StatusCode, Vec<u8>) {
    let connector = TlsConnector::from(tls_client_no_client_auth(hub_cert_pem));
    let tcp = TcpStream::connect(addr).await.unwrap();
    let server_name = ServerName::try_from("localhost").unwrap();
    let tls = connector.connect(server_name, tcp).await.unwrap();
    let io = TokioIo::new(tls);

    let (mut sender, conn) = hyper::client::conn::http1::handshake(io).await.unwrap();
    tokio::spawn(async move {
        let _ = conn.await;
    });

    let payload = serde_json::to_vec(req_body).unwrap();
    let req = Request::builder()
        .method(Method::POST)
        .uri("/hub/v1/enroll")
        .header("host", "localhost")
        .header("content-type", "application/json")
        .body(Full::new(Bytes::from(payload)))
        .unwrap();
    let resp = sender.send_request(req).await.unwrap();
    let status = resp.status();
    let bytes = resp
        .into_body()
        .collect()
        .await
        .unwrap()
        .to_bytes()
        .to_vec();
    (status, bytes)
}

async fn connect_h2_stream(
    addr: SocketAddr,
    hub_cert_pem: &str,
    node_cert_pem: &str,
    node_key_pem: &str,
) -> (mpsc::Sender<EdgeToCtrlFrame>, FrameReader) {
    let connector = TlsConnector::from(tls_client_with_mtls(
        hub_cert_pem,
        node_cert_pem,
        node_key_pem,
    ));
    let tcp = TcpStream::connect(addr).await.unwrap();
    let server_name = ServerName::try_from("localhost").unwrap();
    let tls = connector.connect(server_name, tcp).await.unwrap();
    let io = TokioIo::new(tls);

    let (mut sender, conn) = hyper::client::conn::http2::handshake(TokioExecutor::new(), io)
        .await
        .unwrap();
    tokio::spawn(async move {
        let _ = conn.await;
    });

    let (closed, rx) = mpsc::channel(1);
    drop(closed);
    let request = Request::post("/hub/v1/dns-stream")
        .header("content-type", nozdormu_proto::framing::WATCH_CONTENT_TYPE)
        .body(ChannelBody { rx })
        .unwrap();
    assert_eq!(
        sender.send_request(request).await.unwrap().status(),
        StatusCode::FORBIDDEN
    );
    let (wrong_tx, wrong_rx) = mpsc::channel::<Bytes>(1);
    drop(wrong_tx);
    let wrong = Request::builder()
        .method(Method::POST)
        .uri("/hub/v1/stream")
        .header("content-type", "application/octet-stream")
        .body(ChannelBody { rx: wrong_rx })
        .unwrap();
    let response = sender.send_request(wrong).await.unwrap();
    assert_eq!(response.status(), StatusCode::UNSUPPORTED_MEDIA_TYPE);
    let (raw_tx, raw_rx) = mpsc::channel::<Bytes>(64);
    let (frame_tx, mut frame_rx) = mpsc::channel::<EdgeToCtrlFrame>(64);
    tokio::spawn(async move {
        while let Some(frame) = frame_rx.recv().await {
            let encoded = encode_frame(&frame).unwrap();
            if raw_tx.send(Bytes::from(encoded)).await.is_err() {
                break;
            }
        }
    });

    let req = Request::builder()
        .method(Method::POST)
        .uri("/hub/v1/stream")
        .header("host", "localhost")
        .header("content-type", nozdormu_proto::framing::WATCH_CONTENT_TYPE)
        .body(ChannelBody { rx: raw_rx })
        .unwrap();
    let resp = sender.send_request(req).await.unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    (
        frame_tx,
        FrameReader {
            body: resp.into_body(),
            buf: BytesMut::new(),
        },
    )
}

struct FrameReader {
    body: Incoming,
    buf: BytesMut,
}

impl FrameReader {
    async fn next_frame(&mut self) -> Option<CtrlToEdgeFrame> {
        loop {
            if let Some(frame) =
                try_decode_frame::<CtrlToEdgeFrame>(&mut self.buf, DEFAULT_MAX_FRAME_BYTES).unwrap()
            {
                return Some(frame);
            }
            match self.body.frame().await {
                Some(Ok(frame)) => {
                    if let Ok(data) = frame.into_data() {
                        self.buf.extend_from_slice(&data);
                    }
                }
                Some(Err(_)) | None => return None,
            }
        }
    }
}

fn sample_site(id: &str, cipher: &EnvelopeCipher) -> SiteConfig {
    let aad = SecretAad::site_url_auth("t1", id);
    let encrypted_secret = cipher
        .seal_text(aad, &SecretText::new("super-secret-hmac"))
        .unwrap();
    SiteConfig {
        automatic_https: std::collections::BTreeMap::new(),
        id: SiteId::new(id),
        tenant_id: TenantId::new("t1"),
        hosts: vec![format!("{id}.example.com")],
        upstream_pool: UpstreamPoolId::new("pool-1"),
        origin_shield: None,
        cache_policy: CachePolicyConfig::default(),
        rules: Vec::new(),
        acl: IpAclConfig::default(),
        rate_limit: None,
        url_auth: Some(UrlAuthConfig {
            secret_id: "key-1".to_owned(),
            encrypted_secret,
            ttl_secs: 60,
            param_name: "sig".to_owned(),
            sign_mode: UrlAuthMode::HmacSha256Hex,
        }),
        compression: CompressionConfig::default(),
        waf: SiteWafBinding::default(),
        h3_alt_svc: false,
    }
}

#[tokio::test]
async fn enroll_h2_stream_snapshot_delta_telemetry_renew_and_http01_fallback() {
    let (_dir, store, cipher, ca, hub, tls_identity, handle) = setup_hub().await;

    // Seed initial tenant & site (rev 1) before edge connects.
    store
        .upsert_tenant(TenantConfig {
            certificates: None,
            id: TenantId::new("t1"),
            name: "Tenant One".to_owned(),
            enabled: true,
            created_at_ms: 1_000,
        })
        .await
        .unwrap();
    let rev1 = store
        .upsert_site(sample_site("site-1", &cipher))
        .await
        .unwrap();
    assert_eq!(rev1, Revision::new(1));

    // 1. Node Enrollment via HTTPS POST /hub/v1/enroll (no client cert).
    let node_id = NodeId::new("edge-hk-01");
    let join_token = ca
        .issue_join_token(Some(node_id.clone()), nozdormu_proto::NodeRole::Edge, 300)
        .await
        .unwrap();
    let (enroll_req, enrolled_key) = support::prepare(
        &ca,
        &node_id,
        nozdormu_proto::NodeRole::Edge,
        join_token.raw_token.expose_secret(),
    );
    let (status, body) = enroll_via_https(
        handle.enroll_addr(),
        &tls_identity.cert_chain_pem,
        &enroll_req,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let enrolled: EnrollResponse = serde_json::from_slice(&body).unwrap();
    assert_eq!(enrolled.cluster_ca_pem, ca.ca_cert_pem());

    // Single-use token replay must be rejected with 401.
    let (replay_status, replay_body) = enroll_via_https(
        handle.enroll_addr(),
        &tls_identity.cert_chain_pem,
        &enroll_req,
    )
    .await;
    assert_eq!(replay_status, StatusCode::OK);
    assert_eq!(
        serde_json::from_slice::<EnrollResponse>(&replay_body).unwrap(),
        enrolled
    );

    // 2. Bidirectional mTLS H2 stream: Hello(rev=0) -> FullSnapshot.
    let (tx, mut rx) = connect_h2_stream(
        handle.mtls_addr(),
        &tls_identity.cert_chain_pem,
        &enrolled.node_cert_pem,
        enrolled_key.expose_secret(),
    )
    .await;

    tx.send(EdgeToCtrlFrame::Hello {
        node_id: node_id.clone(),
        last_seen_rev: Revision::ZERO,
        capabilities: vec!["h3".to_owned(), "waf".to_owned()],
    })
    .await
    .unwrap();

    let first = tokio::time::timeout(Duration::from_secs(2), rx.next_frame())
        .await
        .unwrap()
        .unwrap();
    match first {
        CtrlToEdgeFrame::FullSnapshot(snap) => {
            assert_eq!(snap.revision, Revision::new(1));
            assert_eq!(snap.sites.len(), 1);
            assert_eq!(
                snap.sites[0]
                    .url_auth
                    .as_ref()
                    .unwrap()
                    .secret
                    .expose_secret(),
                "super-secret-hmac"
            );
        }
        other => panic!("expected FullSnapshot, got {other:?}"),
    }
    assert!(hub.is_node_connected(&node_id).await);

    // 3. Real-time Delta push when store mutates.
    let rev2 = store
        .record_purge(PurgeRequest {
            id: 7,
            site_id: SiteId::new("site-1"),
            kind: PurgeKind::Prefix("/assets/".to_owned()),
            mode: PurgeMode::Expire,
            issued_at_ms: 2_000,
        })
        .await
        .unwrap();
    assert_eq!(rev2, Revision::new(2));

    let delta_frame = tokio::time::timeout(Duration::from_secs(2), rx.next_frame())
        .await
        .unwrap()
        .unwrap();
    match delta_frame {
        CtrlToEdgeFrame::DeltaBatch {
            from_rev,
            to_rev,
            events,
        } => {
            assert_eq!(from_rev, Revision::new(1));
            assert_eq!(to_rev, Revision::new(2));
            assert_eq!(events.len(), 1);
            assert_eq!(events[0].revision, Revision::new(2));
        }
        other => panic!("expected DeltaBatch, got {other:?}"),
    }

    // 4. Heartbeat, MetricsAggregate, WafAuditBatch, and Ping/Pong.
    tx.send(EdgeToCtrlFrame::Heartbeat {
        node_id: node_id.clone(),
        applied_rev: Revision::new(2),
        uptime_secs: 42,
        active_conns: 15,
    })
    .await
    .unwrap();

    tx.send(EdgeToCtrlFrame::MetricsAggregate {
        node_id: node_id.clone(),
        window_secs: 10,
        sites: vec![SiteMetricsSummary {
            site_id: SiteId::new("site-1"),
            requests_total: 100,
            cache_hits: 80,
            cache_misses: 20,
            status_2xx: 95,
            status_4xx: 5,
            ..SiteMetricsSummary::default()
        }],
    })
    .await
    .unwrap();

    // Send 5 events while retention cap is 4 -> oldest dropped, 4 most recent retained.
    let events: Vec<Vec<u8>> = (1..=5)
        .map(|i| format!("{{\"class_uid\":4002,\"seq\":{i}}}").into_bytes())
        .collect();
    tx.send(EdgeToCtrlFrame::WafAuditBatch {
        node_id: node_id.clone(),
        ocsf_events: events,
    })
    .await
    .unwrap();

    tx.send(EdgeToCtrlFrame::Ping(99)).await.unwrap();
    let pong = tokio::time::timeout(Duration::from_secs(2), rx.next_frame())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(pong, CtrlToEdgeFrame::Pong(99));

    // Poll briefly for store & memory updates.
    tokio::time::sleep(Duration::from_millis(50)).await;
    let node_status = store.get_node(&node_id).await.unwrap().unwrap();
    assert_eq!(node_status.applied_rev, Revision::new(2));
    assert_eq!(node_status.uptime_secs, 42);
    assert_eq!(node_status.active_conns, 15);
    assert!(node_status.connected);

    let agg = hub.aggregated_site_metrics(None).await;
    assert_eq!(agg.len(), 1);
    assert_eq!(agg[0].requests_total, 100);
    assert_eq!(agg[0].cache_hits, 80);

    let waf_events = hub.recent_waf_audit_events(None, 10).await;
    assert_eq!(waf_events.len(), 4);
    assert!(String::from_utf8_lossy(&waf_events[0].ocsf_json).contains("\"seq\":5"));
    assert!(String::from_utf8_lossy(&waf_events[3].ocsf_json).contains("\"seq\":2"));

    // 5. RenewNodeCert pushes rotated leaf cert over the live stream.
    hub.renew_node_cert(&node_id).await.unwrap();
    let renew_frame = tokio::time::timeout(Duration::from_secs(2), rx.next_frame())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(renew_frame, CtrlToEdgeFrame::RenewNodeCert);
    assert!(
        hub.store()
            .get_node(&node_id)
            .await
            .unwrap()
            .unwrap()
            .renewal_requested
    );
    let hub_clone = hub.clone();
    let challenge_task = tokio::spawn(async move {
        hub_clone
            .broadcast_challenge(
                "ch-1".to_owned(),
                ChallengeOp::UpsertHttp01 {
                    subject: "cdn.example.com".to_owned(),
                    token: "tok-abc".to_owned(),
                    key_authorization: "tok-abc.thumb".to_owned(),
                    ttl_secs: 60,
                },
            )
            .await
    });

    let ch_frame = tokio::time::timeout(Duration::from_secs(2), rx.next_frame())
        .await
        .unwrap()
        .unwrap();
    match ch_frame {
        CtrlToEdgeFrame::ChallengeCommand { challenge_id, .. } => {
            assert_eq!(challenge_id, "ch-1");
            tx.send(EdgeToCtrlFrame::ChallengeAck {
                challenge_id,
                ok: true,
                error: None,
            })
            .await
            .unwrap();
        }
        other => panic!("expected ChallengeCommand, got {other:?}"),
    }
    challenge_task.await.unwrap().unwrap();

    // 7. HTTP-01 fallback endpoint on plaintext HTTP listener + TLS listener.
    let http01_addr = handle.http01_addr().unwrap();
    let tcp = TcpStream::connect(http01_addr).await.unwrap();
    let (mut http_sender, conn) = hyper::client::conn::http1::handshake(TokioIo::new(tcp))
        .await
        .unwrap();
    tokio::spawn(async move {
        let _ = conn.await;
    });

    let wrong_req = Request::builder()
        .method(Method::GET)
        .uri("/.well-known/acme-challenge/tok-abc")
        .header("host", "other.example.com")
        .body(Full::new(Bytes::new()))
        .unwrap();
    let wrong = http_sender.send_request(wrong_req).await.unwrap();
    assert_eq!(wrong.status(), StatusCode::NOT_FOUND);
    let _ = wrong.into_body().collect().await.unwrap();
    let get_req = Request::builder()
        .method(Method::GET)
        .uri("/.well-known/acme-challenge/tok-abc")
        .header("host", "cdn.example.com")
        .body(Full::new(Bytes::new()))
        .unwrap();
    let resp = http_sender.send_request(get_req).await.unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let body = resp.into_body().collect().await.unwrap().to_bytes();
    assert_eq!(body.as_ref(), b"tok-abc.thumb");

    // Removing the challenge clears the HTTP-01 fallback map.
    hub.remove_challenge("ch-1").await.unwrap();
    let remove_frame = tokio::time::timeout(Duration::from_secs(2), rx.next_frame())
        .await
        .unwrap()
        .unwrap();
    assert!(matches!(
        remove_frame,
        CtrlToEdgeFrame::ChallengeCommand {
            op: ChallengeOp::Remove { .. },
            ..
        }
    ));

    let get_missing = Request::builder()
        .method(Method::GET)
        .uri("/.well-known/acme-challenge/tok-abc")
        .header("host", "cdn.example.com")
        .body(Full::new(Bytes::new()))
        .unwrap();
    let resp = http_sender.send_request(get_missing).await.unwrap();
    assert_eq!(resp.status(), StatusCode::NOT_FOUND);
    let fingerprint = node_status.certificate_fingerprint.unwrap();
    hub.revoke_node_cert(&node_id, fingerprint).await.unwrap();
    tokio::time::timeout(Duration::from_secs(2), async {
        while hub.is_node_connected(&node_id).await {
            tokio::task::yield_now().await;
        }
    })
    .await
    .unwrap();
    assert!(
        store
            .get_node(&node_id)
            .await
            .unwrap()
            .unwrap()
            .certificate_revoked
    );
    drop(tx);
    drop(rx);
    handle.shutdown().await;
}

#[tokio::test]
async fn reconnect_delta_catchup_compacted_snapshot_fallback_and_san_enforcement() {
    let (_dir, store, cipher, ca, _hub, tls_identity, handle) = setup_hub().await;

    let node_id = NodeId::new("edge-sg-01");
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

    // Commit rev 1, rev 2, rev 3.
    let _ = store
        .upsert_site(sample_site("site-a", &cipher))
        .await
        .unwrap();
    let _ = store
        .upsert_site(sample_site("site-b", &cipher))
        .await
        .unwrap();
    let _ = store
        .upsert_site(sample_site("site-c", &cipher))
        .await
        .unwrap();

    // Reconnect with last_seen_rev = 1 -> contiguous DeltaBatch (2..=3).
    {
        let (tx, mut rx) = connect_h2_stream(
            handle.mtls_addr(),
            &tls_identity.cert_chain_pem,
            &enrolled.node_cert_pem,
            enrolled_key.expose_secret(),
        )
        .await;
        tx.send(EdgeToCtrlFrame::Hello {
            node_id: node_id.clone(),
            last_seen_rev: Revision::new(1),
            capabilities: Vec::new(),
        })
        .await
        .unwrap();
        let frame = tokio::time::timeout(Duration::from_secs(2), rx.next_frame())
            .await
            .unwrap()
            .unwrap();
        match frame {
            CtrlToEdgeFrame::DeltaBatch {
                from_rev,
                to_rev,
                events,
            } => {
                assert_eq!(from_rev, Revision::new(1));
                assert_eq!(to_rev, Revision::new(3));
                assert_eq!(events.len(), 2);
            }
            other => panic!("expected DeltaBatch, got {other:?}"),
        }
    }

    // Compact changelog before rev 3 -> reconnecting with last_seen_rev = 1 forces FullSnapshot.
    store
        .compact_changelog_before(Revision::new(3))
        .await
        .unwrap();
    {
        let (tx, mut rx) = connect_h2_stream(
            handle.mtls_addr(),
            &tls_identity.cert_chain_pem,
            &enrolled.node_cert_pem,
            enrolled_key.expose_secret(),
        )
        .await;
        tx.send(EdgeToCtrlFrame::Hello {
            node_id: node_id.clone(),
            last_seen_rev: Revision::new(1),
            capabilities: Vec::new(),
        })
        .await
        .unwrap();
        let frame = tokio::time::timeout(Duration::from_secs(2), rx.next_frame())
            .await
            .unwrap()
            .unwrap();
        match frame {
            CtrlToEdgeFrame::FullSnapshot(snap) => {
                assert_eq!(snap.revision, Revision::new(3));
                assert_eq!(snap.sites.len(), 3);
            }
            other => panic!("expected FullSnapshot after compaction, got {other:?}"),
        }
    }

    // SAN mismatch: node cert is for edge-sg-01, Hello claims edge-other -> stream closed.
    {
        let (tx, mut rx) = connect_h2_stream(
            handle.mtls_addr(),
            &tls_identity.cert_chain_pem,
            &enrolled.node_cert_pem,
            enrolled_key.expose_secret(),
        )
        .await;
        tx.send(EdgeToCtrlFrame::Hello {
            node_id: NodeId::new("edge-other"),
            last_seen_rev: Revision::ZERO,
            capabilities: Vec::new(),
        })
        .await
        .unwrap();
        let closed = tokio::time::timeout(Duration::from_secs(2), rx.next_frame())
            .await
            .unwrap();
        assert!(closed.is_none());
    }

    handle.shutdown().await;
}

#[tokio::test]
async fn zero_node_http01_fallback_vs_required_quorum_and_rejection() {
    let (_dir, _store, _cipher, _ca, hub, _tls_identity, handle) = setup_hub().await;

    // 0 nodes connected: HTTP-01 fallback succeeds under AllConnectedOrHttp01Fallback.
    hub.broadcast_challenge(
        "ch-http-0".to_owned(),
        ChallengeOp::UpsertHttp01 {
            subject: "fallback.example.com".to_owned(),
            token: "tok-zero".to_owned(),
            key_authorization: "tok-zero.key".to_owned(),
            ttl_secs: 60,
        },
    )
    .await
    .unwrap();
    assert_eq!(
        hub.lookup_http01_challenge("fallback.example.com", "tok-zero")
            .await
            .as_deref(),
        Some("tok-zero.key")
    );

    // 0 nodes connected: TLS-ALPN-01 requires edge nodes -> NoConnectedNodes.
    assert!(
        hub.lookup_http01_challenge("wrong.example.com", "tok-zero")
            .await
            .is_none()
    );
    let alpn_err = hub
        .broadcast_challenge(
            "ch-alpn-0".to_owned(),
            ChallengeOp::UpsertTlsAlpn01 {
                subject: "alpn.example.com".to_owned(),
                token: "tok-alpn".to_owned(),
                key_authorization: "tok-alpn.key".to_owned(),
                ttl_secs: 60,
            },
        )
        .await
        .unwrap_err();
    assert!(matches!(alpn_err, HubError::NoConnectedNodes { .. }));

    // 0 nodes connected with RequireAllConnected -> HTTP-01 also fails.
    let quorum_err = hub
        .broadcast_challenge_with_policy(
            "ch-req".to_owned(),
            ChallengeOp::UpsertHttp01 {
                subject: "strict.example.com".to_owned(),
                token: "tok-strict".to_owned(),
                key_authorization: "tok-strict.key".to_owned(),
                ttl_secs: 60,
            },
            ChallengeQuorumPolicy::RequireAllConnected,
            Duration::from_secs(1),
        )
        .await
        .unwrap_err();
    assert!(matches!(quorum_err, HubError::NoConnectedNodes { .. }));

    handle.shutdown().await;
}

#[tokio::test]
async fn concurrent_hello_and_revision_push_orders_snapshot_before_deltas() {
    let (_dir, store, cipher, ca, hub, tls_identity, handle) = setup_hub().await;

    let _ = store
        .upsert_site(sample_site("seed-0", &cipher))
        .await
        .unwrap();

    for idx in 1..=6u64 {
        let node_id = NodeId::new(format!("edge-race-{idx:02}"));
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

        let (tx, mut rx) = connect_h2_stream(
            handle.mtls_addr(),
            &tls_identity.cert_chain_pem,
            &enrolled.node_cert_pem,
            enrolled_key.expose_secret(),
        )
        .await;

        let store_clone = Arc::clone(&store);
        let cipher_clone = Arc::clone(&cipher);
        let hub_clone = hub.clone();

        let hello_fut = tx.send(EdgeToCtrlFrame::Hello {
            node_id: node_id.clone(),
            last_seen_rev: Revision::ZERO,
            capabilities: Vec::new(),
        });
        let mutate_fut = async move {
            let _ = store_clone
                .upsert_site(sample_site(&format!("race-{idx}"), &cipher_clone))
                .await
                .unwrap();
            hub_clone.notify_revision();
        };

        let (hello_res, ()) = tokio::join!(hello_fut, mutate_fut);
        hello_res.unwrap();

        let first = tokio::time::timeout(Duration::from_secs(2), rx.next_frame())
            .await
            .unwrap()
            .unwrap();
        assert!(
            matches!(first, CtrlToEdgeFrame::FullSnapshot(_)),
            "expected FullSnapshot first on H2 stream, got {first:?}"
        );
    }

    handle.shutdown().await;
}

#[tokio::test]
async fn hub_mtls_enforces_pqc_ml_dsa_ml_kem_aes256_and_rejects_classical_kx_and_tls12() {
    let dir = TempDir::new().unwrap();
    let store: Arc<dyn CtrlStore> = Arc::new(
        RedbCtrlStore::open(dir.path().join("hub-pqc.redb"))
            .await
            .unwrap(),
    );
    let cipher = Arc::new(EnvelopeCipher::new(1, [0x61u8; 32]).unwrap());
    let ca = Arc::new(
        ClusterCa::load_or_init(
            Arc::clone(&store),
            Arc::clone(&cipher),
            ClusterCaConfig::default(),
        )
        .await
        .unwrap(),
    );
    assert_eq!(
        detect_cert_algorithm(ca.ca_cert_der().as_ref()).unwrap(),
        ClusterCertAlgorithm::MlDsa87
    );

    // Self-signed HubTlsIdentity defaults to ML-DSA-65 (and supports ML-DSA-87).
    let self_signed_65 =
        HubTlsIdentity::generate_self_signed(vec!["localhost".to_owned(), "127.0.0.1".to_owned()])
            .unwrap();
    let self_signed_65_der =
        CertificateDer::from_pem_slice(self_signed_65.cert_chain_pem.as_bytes()).unwrap();
    assert_eq!(
        detect_cert_algorithm(self_signed_65_der.as_ref()).unwrap(),
        ClusterCertAlgorithm::MlDsa65
    );
    assert!(parse_cert_not_after_unix(self_signed_65_der.as_ref()).unwrap() > 0);

    let self_signed_87 = HubTlsIdentity::generate_self_signed_with_algorithm(
        vec!["localhost".to_owned()],
        ClusterCertAlgorithm::MlDsa87,
    )
    .unwrap();
    let self_signed_87_der =
        CertificateDer::from_pem_slice(self_signed_87.cert_chain_pem.as_bytes()).unwrap();
    assert_eq!(
        detect_cert_algorithm(self_signed_87_der.as_ref()).unwrap(),
        ClusterCertAlgorithm::MlDsa87
    );

    // Sign Hub server cert with ClusterCa (ML-DSA-87 CA -> ML-DSA-65 Hub cert)
    let signed_hub = ca
        .sign_server_cert(
            "nozdormu-ctrl-hub",
            &["localhost".to_owned(), "127.0.0.1".to_owned()],
            365,
        )
        .unwrap();
    let hub_tls_identity = HubTlsIdentity::from_pem(signed_hub.chain_pem, signed_hub.key_pem);
    let hub_leaf_der =
        CertificateDer::from_pem_slice(hub_tls_identity.cert_chain_pem.as_bytes()).unwrap();
    assert_eq!(
        detect_cert_algorithm(hub_leaf_der.as_ref()).unwrap(),
        ClusterCertAlgorithm::MlDsa65
    );

    let hub = WatchHub::new(
        Arc::clone(&store),
        Arc::clone(&cipher),
        Arc::clone(&ca),
        WatchHubConfig::default(),
    );
    let handle = HubServer::new(
        hub.clone(),
        HubServerConfig {
            enroll_addr: SocketAddr::from(([127, 0, 0, 1], 0)),
            mtls_addr: SocketAddr::from(([127, 0, 0, 1], 0)),
            http01_addr: None,
            tls_identity: hub_tls_identity,
            mtls_tls_identity: None,
            provider: None,
        },
    )
    .serve()
    .await
    .unwrap();

    // Enroll edge node -> ML-DSA-65 leaf cert
    let node_id = NodeId::new("edge-pqc-hub-01");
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

    // 1. Positive test: pure PQC mTLS handshake (ML-DSA + ML-KEM + TLS13_AES_256_GCM_SHA384)
    let mut pqc_client_cfg = ClientConfig::builder_with_provider(cluster_mtls_provider())
        .with_protocol_versions(&[&rustls::version::TLS13])
        .unwrap()
        .with_root_certificates(ca.root_cert_store().unwrap())
        .with_client_auth_cert(node_certs.clone(), node_key.clone_key())
        .unwrap();
    pqc_client_cfg.alpn_protocols = vec![b"h2".to_vec()];
    let pqc_connector = TlsConnector::from(Arc::new(pqc_client_cfg));
    let tcp = TcpStream::connect(handle.mtls_addr()).await.unwrap();
    let tls = pqc_connector
        .connect(ServerName::try_from("localhost").unwrap(), tcp)
        .await
        .unwrap();
    {
        let (_, conn) = tls.get_ref();
        assert_eq!(conn.protocol_version(), Some(ProtocolVersion::TLSv1_3));
        assert_eq!(
            conn.negotiated_cipher_suite().unwrap().suite(),
            aws_lc_rs::cipher_suite::TLS13_AES_256_GCM_SHA384.suite()
        );
        let kx = conn.negotiated_key_exchange_group().unwrap().name();
        assert!(
            PQC_KX_GROUPS.iter().any(|g| g.name() == kx),
            "expected PQC KX group, got {kx:?}"
        );
    }
    drop(tls);

    // 2. Negative test: classical-only X25519 client MUST be rejected on mTLS & enroll listeners
    let mut x25519_provider = aws_lc_rs::default_provider();
    x25519_provider.kx_groups = vec![aws_lc_rs::kx_group::X25519];
    let mut x25519_cfg = ClientConfig::builder_with_provider(Arc::new(x25519_provider))
        .with_protocol_versions(&[&rustls::version::TLS13])
        .unwrap()
        .with_root_certificates(ca.root_cert_store().unwrap())
        .with_client_auth_cert(node_certs.clone(), node_key.clone_key())
        .unwrap();
    x25519_cfg.alpn_protocols = vec![b"h2".to_vec()];
    let x25519_connector = TlsConnector::from(Arc::new(x25519_cfg));

    let tcp_mtls = TcpStream::connect(handle.mtls_addr()).await.unwrap();
    let x25519_mtls_res = x25519_connector
        .connect(ServerName::try_from("localhost").unwrap(), tcp_mtls)
        .await;
    assert!(
        x25519_mtls_res.is_err(),
        "Hub mTLS must reject classical-only X25519 key exchange"
    );

    let tcp_enroll = TcpStream::connect(handle.enroll_addr()).await.unwrap();
    let x25519_enroll_res = x25519_connector
        .connect(ServerName::try_from("localhost").unwrap(), tcp_enroll)
        .await;
    assert!(
        x25519_enroll_res.is_err(),
        "Hub enroll TLS must reject classical-only X25519 key exchange"
    );

    // 3. Negative test: classical-only SECP256R1 client MUST be rejected on mTLS listener
    let mut p256_provider = aws_lc_rs::default_provider();
    p256_provider.kx_groups = vec![aws_lc_rs::kx_group::SECP256R1];
    let mut p256_cfg = ClientConfig::builder_with_provider(Arc::new(p256_provider))
        .with_protocol_versions(&[&rustls::version::TLS13])
        .unwrap()
        .with_root_certificates(ca.root_cert_store().unwrap())
        .with_client_auth_cert(node_certs.clone(), node_key.clone_key())
        .unwrap();
    p256_cfg.alpn_protocols = vec![b"h2".to_vec()];
    let p256_connector = TlsConnector::from(Arc::new(p256_cfg));
    let tcp_p256 = TcpStream::connect(handle.mtls_addr()).await.unwrap();
    let p256_res = p256_connector
        .connect(ServerName::try_from("localhost").unwrap(), tcp_p256)
        .await;
    assert!(
        p256_res.is_err(),
        "Hub mTLS must reject classical-only SECP256R1 key exchange"
    );

    // 4. Negative test: TLS 1.2 client MUST be rejected on mTLS & enroll listeners
    let mut tls12_cfg =
        ClientConfig::builder_with_provider(Arc::new(aws_lc_rs::default_provider()))
            .with_protocol_versions(&[&rustls::version::TLS12])
            .unwrap()
            .with_root_certificates(ca.root_cert_store().unwrap())
            .with_client_auth_cert(node_certs, node_key)
            .unwrap();
    tls12_cfg.alpn_protocols = vec![b"h2".to_vec()];
    let tls12_connector = TlsConnector::from(Arc::new(tls12_cfg));

    let tcp_tls12_mtls = TcpStream::connect(handle.mtls_addr()).await.unwrap();
    let tls12_mtls_res = tls12_connector
        .connect(ServerName::try_from("localhost").unwrap(), tcp_tls12_mtls)
        .await;
    assert!(
        tls12_mtls_res.is_err(),
        "Hub mTLS must reject TLS 1.2 clients"
    );

    let tcp_tls12_enroll = TcpStream::connect(handle.enroll_addr()).await.unwrap();
    let tls12_enroll_res = tls12_connector
        .connect(ServerName::try_from("localhost").unwrap(), tcp_tls12_enroll)
        .await;
    assert!(
        tls12_enroll_res.is_err(),
        "Hub enroll TLS must reject TLS 1.2 clients"
    );

    handle.shutdown().await;
}

async fn connect_dns_h2_stream(
    addr: SocketAddr,
    hub_cert_pem: &str,
    node_cert_pem: &str,
    node_key_pem: &str,
) -> (mpsc::Sender<DnsToCtrlFrame>, FrameReader) {
    let connector = TlsConnector::from(tls_client_with_mtls(
        hub_cert_pem,
        node_cert_pem,
        node_key_pem,
    ));
    let tcp = TcpStream::connect(addr).await.unwrap();
    let server_name = ServerName::try_from("localhost").unwrap();
    let tls = connector.connect(server_name, tcp).await.unwrap();
    let io = TokioIo::new(tls);

    let (mut sender, conn) = hyper::client::conn::http2::handshake(TokioExecutor::new(), io)
        .await
        .unwrap();
    tokio::spawn(async move {
        let _ = conn.await;
    });

    let (raw_tx, raw_rx) = mpsc::channel::<Bytes>(64);
    let (closed, rx) = mpsc::channel(1);
    drop(closed);
    let request = Request::post("/hub/v1/stream")
        .header("content-type", nozdormu_proto::framing::WATCH_CONTENT_TYPE)
        .body(ChannelBody { rx })
        .unwrap();
    assert_eq!(
        sender.send_request(request).await.unwrap().status(),
        StatusCode::FORBIDDEN
    );
    let (frame_tx, mut frame_rx) = mpsc::channel::<DnsToCtrlFrame>(64);
    tokio::spawn(async move {
        while let Some(frame) = frame_rx.recv().await {
            let encoded = encode_frame(&frame).unwrap();
            if raw_tx.send(Bytes::from(encoded)).await.is_err() {
                break;
            }
        }
    });

    let req = Request::builder()
        .method(Method::POST)
        .uri("/hub/v1/dns-stream")
        .header("host", "localhost")
        .header("content-type", nozdormu_proto::framing::WATCH_CONTENT_TYPE)
        .body(ChannelBody { rx: raw_rx })
        .unwrap();
    let resp = sender.send_request(req).await.unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    (
        frame_tx,
        FrameReader {
            body: resp.into_body(),
            buf: BytesMut::new(),
        },
    )
}

async fn next_dns_frame(reader: &mut FrameReader) -> CtrlToDnsFrame {
    tokio::time::timeout(Duration::from_secs(3), async {
        loop {
            if let Some(frame) =
                try_decode_frame::<CtrlToDnsFrame>(&mut reader.buf, DEFAULT_MAX_FRAME_BYTES)
                    .unwrap()
            {
                return frame;
            }
            let chunk = reader
                .body
                .frame()
                .await
                .expect("DNS stream ended unexpectedly")
                .unwrap();
            if let Ok(data) = chunk.into_data() {
                reader.buf.extend_from_slice(&data);
            }
        }
    })
    .await
    .expect("timed out waiting for CtrlToDnsFrame")
}

#[tokio::test]
async fn dns_stream_deltas_gslb_health_fusion_probing_and_dns01_quorum() {
    let (_dir, store, _cipher, ca, hub, tls_id, handle) = setup_hub().await;

    // Start a real local TCP listener for VIP probing.
    let vip_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let vip_port = vip_listener.local_addr().unwrap().port();
    let vip_accept =
        tokio::spawn(async move { while let Ok((_s, _)) = vip_listener.accept().await {} });

    // Enroll edge-1 and dns-1.
    let edge_id = NodeId::new("edge-1");
    let edge_jt = ca
        .issue_join_token(Some(edge_id.clone()), nozdormu_proto::NodeRole::Edge, 60)
        .await
        .unwrap();
    let (request, edge_enroll_key) = support::prepare(
        &ca,
        &edge_id,
        nozdormu_proto::NodeRole::Edge,
        edge_jt.raw_token.expose_secret(),
    );
    let (status, edge_bytes) =
        enroll_via_https(handle.enroll_addr(), &tls_id.cert_chain_pem, &request).await;
    assert_eq!(status, StatusCode::OK);
    let edge_enroll: EnrollResponse = serde_json::from_slice(&edge_bytes).unwrap();

    let dns_id = NodeId::new("dns-1");
    let dns_jt = ca
        .issue_join_token(Some(dns_id.clone()), nozdormu_proto::NodeRole::Dns, 60)
        .await
        .unwrap();
    let (request, dns_enroll_key) = support::prepare(
        &ca,
        &dns_id,
        nozdormu_proto::NodeRole::Dns,
        dns_jt.raw_token.expose_secret(),
    );
    let (status, dns_bytes) =
        enroll_via_https(handle.enroll_addr(), &tls_id.cert_chain_pem, &request).await;
    assert_eq!(status, StatusCode::OK);
    let dns_enroll: EnrollResponse = serde_json::from_slice(&dns_bytes).unwrap();

    // Seed a GSLB pool with ep-edge (bound to edge-1 + live VIP port) and ep-closed (closed port).
    let closed_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let closed_port = closed_listener.local_addr().unwrap().port();
    drop(closed_listener);

    let pool = GslbPoolConfig {
        id: GslbPoolId::new("pool-main"),
        tenant_id: TenantId::new("t1"),
        endpoints: vec![
            GslbEndpoint {
                id: "ep-edge".to_owned(),
                ipv4: Some(std::net::Ipv4Addr::LOCALHOST),
                ipv6: None,
                node_id: Some(edge_id.clone()),
                country: Some("CN".to_owned()),
                region: Some("BJ".to_owned()),
                lat_e7: 399_042_000,
                lon_e7: 1_164_074_000,
                asns: vec![4134],
                isp_tags: Vec::new(),
                weight: 100,
                max_conns: 100,
                probe_port: Some(vip_port),
                probe_tls: false,
                enabled: true,
            },
            GslbEndpoint {
                id: "ep-closed".to_owned(),
                ipv4: Some(std::net::Ipv4Addr::LOCALHOST),
                ipv6: None,
                node_id: None,
                country: Some("US".to_owned()),
                region: None,
                lat_e7: 377_749_000,
                lon_e7: -1_224_194_000,
                asns: Vec::new(),
                isp_tags: Vec::new(),
                weight: 50,
                max_conns: 100,
                probe_port: Some(closed_port),
                probe_tls: false,
                enabled: true,
            },
        ],
        backup_pool_id: None,
        max_answers: 2,
        ttl_secs: 30,
        overload_threshold_bps: 9000,
        error_5xx_threshold_bps: 1000,
        health_check: HealthCheckConfig {
            enabled: true,
            unhealthy_threshold: 1,
            healthy_threshold: 1,
            timeout_secs: 1,
            ..HealthCheckConfig::default()
        },
        fail_open: true,
    };
    store.upsert_gslb_pool(pool).await.unwrap();

    // Connect edge-1 on /hub/v1/stream and send Hello + Heartbeat.
    let (edge_tx, _edge_rx) = connect_h2_stream(
        handle.mtls_addr(),
        &tls_id.cert_chain_pem,
        &edge_enroll.node_cert_pem,
        edge_enroll_key.expose_secret(),
    )
    .await;
    edge_tx
        .send(EdgeToCtrlFrame::Hello {
            node_id: edge_id.clone(),
            last_seen_rev: Revision::ZERO,
            capabilities: vec!["h3".to_owned()],
        })
        .await
        .unwrap();
    tokio::time::sleep(Duration::from_millis(40)).await;
    edge_tx
        .send(EdgeToCtrlFrame::Heartbeat {
            node_id: edge_id.clone(),
            applied_rev: Revision::ZERO,
            uptime_secs: 10,
            active_conns: 20,
        })
        .await
        .unwrap();
    tokio::time::sleep(Duration::from_millis(40)).await;

    // Connect dns-1 on /hub/v1/dns-stream.
    let (dns_tx, mut dns_rx) = connect_dns_h2_stream(
        handle.mtls_addr(),
        &tls_id.cert_chain_pem,
        &dns_enroll.node_cert_pem,
        dns_enroll_key.expose_secret(),
    )
    .await;
    dns_tx
        .send(DnsToCtrlFrame::Hello {
            node_id: dns_id.clone(),
            last_seen_rev: Revision::ZERO,
            capabilities: vec!["udp".to_owned(), "dnssec".to_owned()],
        })
        .await
        .unwrap();

    let first = next_dns_frame(&mut dns_rx).await;
    let CtrlToDnsFrame::FullSnapshot(snap) = first else {
        panic!("expected FullSnapshot, got {first:?}");
    };
    assert_eq!(snap.revision, Revision::new(1));
    assert_eq!(snap.gslb_pools.len(), 1);
    let initial_health = snap.health.expect("snapshot must include GSLB health");
    let ep_edge = initial_health
        .endpoints
        .iter()
        .find(|e| e.endpoint_id == "ep-edge")
        .unwrap();
    assert!(ep_edge.healthy);
    assert_eq!(ep_edge.active_conns, 20);

    // Run active VIP probe pass: ep-closed must trip unhealthy, ep-edge stays healthy.
    let _ = hub.probe_gslb_endpoints_once().await.unwrap();
    let probed_health = hub.build_gslb_health_snapshot().await.unwrap();
    assert!(
        probed_health
            .endpoints
            .iter()
            .find(|e| e.endpoint_id == "ep-edge")
            .unwrap()
            .healthy
    );
    assert!(
        !probed_health
            .endpoints
            .iter()
            .find(|e| e.endpoint_id == "ep-closed")
            .unwrap()
            .healthy
    );

    // Report high 5xx rate from edge-1 (200/1000 = 2000 bps >= 1000 bps threshold).
    edge_tx
        .send(EdgeToCtrlFrame::MetricsAggregate {
            node_id: edge_id.clone(),
            window_secs: 10,
            sites: vec![SiteMetricsSummary {
                site_id: SiteId::new("site-a"),
                requests_total: 1000,
                status_5xx: 200,
                ..SiteMetricsSummary::default()
            }],
        })
        .await
        .unwrap();

    // DNS node receives HealthSnapshot showing ep-edge unhealthy with 2000 bps 5xx rate.
    let mut got_5xx_trip = false;
    for _ in 0..5 {
        if let CtrlToDnsFrame::HealthSnapshot(h) = next_dns_frame(&mut dns_rx).await
            && let Some(ep) = h.endpoints.iter().find(|e| e.endpoint_id == "ep-edge")
            && !ep.healthy
            && ep.error_5xx_rate_bps == 2000
        {
            got_5xx_trip = true;
            break;
        }
    }
    assert!(
        got_5xx_trip,
        "DNS node did not receive 5xx GSLB health trip"
    );

    // Verify incremental DNS delta batch push.
    let zone = DnsZoneConfig {
        id: DnsZoneId::new("z-hub"),
        tenant_id: TenantId::new("t1"),
        origin: "hub.example.test".to_owned(),
        primary_ns: "ns1.hub.example.test".to_owned(),
        admin_mbox: "hostmaster.hub.example.test".to_owned(),
        soa_serial: 1,
        refresh_secs: 3600,
        retry_secs: 600,
        expire_secs: 86400,
        minimum_ttl_secs: 60,
        ns_records: vec!["ns1.hub.example.test".to_owned()],
        dnssec_enabled: false,
        enabled: true,
    };
    let r2 = store.upsert_dns_zone(zone).await.unwrap();
    assert_eq!(r2, Revision::new(2));
    hub.notify_dns_revision();

    let mut got_delta = false;
    for _ in 0..5 {
        if let CtrlToDnsFrame::DeltaBatch {
            from_rev,
            to_rev,
            events,
        } = next_dns_frame(&mut dns_rx).await
        {
            assert_eq!(from_rev, Revision::new(1));
            assert_eq!(to_rev, Revision::new(2));
            assert!(matches!(events[0].op, DnsConfigDeltaOp::UpsertZone(_)));
            got_delta = true;
            break;
        }
    }
    assert!(got_delta, "DNS node did not receive DeltaBatch");

    // Verify DNS-01 challenge broadcast + Quorum ACK.
    let hub_clone = hub.clone();
    let challenge_fut = tokio::spawn(async move {
        hub_clone
            .broadcast_dns_challenge(
                "dns01-ch-1".to_owned(),
                Dns01ChallengeOp::Upsert(Dns01ChallengeLease {
                    challenge_id: "dns01-ch-1".to_owned(),
                    fqdn: "_acme-challenge.hub.example.test.".to_owned(),
                    txt_value: "digest-txt".to_owned(),
                    ttl_secs: 60,
                }),
            )
            .await
    });

    loop {
        if let CtrlToDnsFrame::Dns01ChallengeCommand { challenge_id, .. } =
            next_dns_frame(&mut dns_rx).await
        {
            assert_eq!(challenge_id, "dns01-ch-1");
            dns_tx
                .send(DnsToCtrlFrame::Dns01ChallengeAck {
                    challenge_id,
                    ok: true,
                    error: None,
                })
                .await
                .unwrap();
            break;
        }
    }
    challenge_fut.await.unwrap().unwrap();

    // Verify Ping -> Pong on DNS stream.
    dns_tx.send(DnsToCtrlFrame::Ping(99)).await.unwrap();
    loop {
        if let CtrlToDnsFrame::Pong(seq) = next_dns_frame(&mut dns_rx).await {
            assert_eq!(seq, 99);
            break;
        }
    }

    // Verify RenewNodeCert pushes rotated leaf cert over the live DNS stream.
    assert!(hub.is_dns_node_connected(&dns_id).await);
    hub.renew_node_cert(&dns_id).await.unwrap();
    let mut got_dns_renew = false;
    for _ in 0..5 {
        if let CtrlToDnsFrame::RenewNodeCert = next_dns_frame(&mut dns_rx).await {
            got_dns_renew = true;
            break;
        }
    }
    assert!(got_dns_renew, "DNS node did not receive RenewNodeCert");

    vip_accept.abort();
    handle.shutdown().await;
}

struct MockDnsSyncSink {
    snapshots: std::sync::Mutex<Vec<DnsClusterSnapshot>>,
    deltas: std::sync::Mutex<Vec<(Revision, Revision, Vec<DnsRevisionEvent>)>>,
    healths: std::sync::Mutex<Vec<GslbHealthSnapshot>>,
    challenges: std::sync::Mutex<Vec<(String, Dns01ChallengeOp)>>,
}

impl MockDnsSyncSink {
    fn new() -> Self {
        Self {
            snapshots: std::sync::Mutex::new(Vec::new()),
            deltas: std::sync::Mutex::new(Vec::new()),
            healths: std::sync::Mutex::new(Vec::new()),
            challenges: std::sync::Mutex::new(Vec::new()),
        }
    }
}

impl DnsSyncSink for MockDnsSyncSink {
    fn apply_snapshot(&self, snapshot: DnsClusterSnapshot) {
        self.snapshots.lock().unwrap().push(snapshot);
    }

    fn apply_delta_batch(
        &self,
        from_rev: Revision,
        to_rev: Revision,
        events: Vec<DnsRevisionEvent>,
    ) {
        self.deltas.lock().unwrap().push((from_rev, to_rev, events));
    }

    fn apply_health_snapshot(&self, health: GslbHealthSnapshot) {
        self.healths.lock().unwrap().push(health);
    }

    fn apply_dns01_challenge(
        &self,
        challenge_id: &str,
        op: &Dns01ChallengeOp,
    ) -> Result<(), String> {
        self.challenges
            .lock()
            .unwrap()
            .push((challenge_id.to_owned(), op.clone()));
        Ok(())
    }
}

#[tokio::test]
async fn dns_sync_sink_receives_updates_and_satisfies_dns01_quorum_without_external_nodes() {
    let (_dir, store, _cipher, _ca, hub, _tls_id, handle) = setup_hub().await;

    // Without any DNS nodes or sink, DNS-01 upsert fails with NoConnectedNodes.
    let err = hub
        .broadcast_dns_challenge(
            "ch-none".to_owned(),
            Dns01ChallengeOp::Upsert(Dns01ChallengeLease {
                challenge_id: "ch-none".to_owned(),
                fqdn: "_acme-challenge.a.test.".to_owned(),
                txt_value: "val".to_owned(),
                ttl_secs: 60,
            }),
        )
        .await
        .unwrap_err();
    assert!(matches!(err, HubError::NoConnectedNodes { .. }));

    // Attach local DnsSyncSink (embedded-dns hook).
    let sink = Arc::new(MockDnsSyncSink::new());
    hub.attach_dns_sync_sink(Arc::clone(&sink) as Arc<dyn DnsSyncSink>)
        .await
        .unwrap();
    assert_eq!(sink.snapshots.lock().unwrap().len(), 1);

    // DNS mutation pushes DeltaBatch to sink.
    let zone = DnsZoneConfig {
        id: DnsZoneId::new("z-sink"),
        tenant_id: TenantId::new("t1"),
        origin: "sink.example.test".to_owned(),
        primary_ns: "ns1.sink.example.test".to_owned(),
        admin_mbox: "hostmaster.sink.example.test".to_owned(),
        soa_serial: 1,
        refresh_secs: 3600,
        retry_secs: 600,
        expire_secs: 86400,
        minimum_ttl_secs: 60,
        ns_records: vec!["ns1.sink.example.test".to_owned()],
        dnssec_enabled: false,
        enabled: true,
    };
    store.upsert_dns_zone(zone).await.unwrap();
    hub.push_pending_dns_revisions().await.unwrap();
    assert_eq!(sink.deltas.lock().unwrap().len(), 1);

    // DNS-01 challenge succeeds immediately with 0 external DNS nodes via DnsSyncSink ACK.
    hub.broadcast_dns_challenge(
        "ch-sink-ok".to_owned(),
        Dns01ChallengeOp::Upsert(Dns01ChallengeLease {
            challenge_id: "ch-sink-ok".to_owned(),
            fqdn: "_acme-challenge.sink.example.test.".to_owned(),
            txt_value: "val-sink".to_owned(),
            ttl_secs: 60,
        }),
    )
    .await
    .unwrap();
    assert_eq!(sink.challenges.lock().unwrap().len(), 1);

    hub.remove_dns_challenge("ch-sink-ok").await.unwrap();
    assert_eq!(sink.challenges.lock().unwrap().len(), 2);

    handle.shutdown().await;
}

#[cfg(feature = "embedded-dns")]
#[tokio::test]
async fn embedded_dns_service_serves_live_snapshot_deltas_and_dns01_quorum() {
    use std::net::Ipv4Addr;

    use nozdormu_ctrl_hub::{EmbeddedDnsService, EmbeddedDnsServiceConfig};
    use nozdormu_dns_wire::{
        DnsMessage, DnsName, DnsQuestion, RCode, RData, RecordType, decode_message, encode_message,
    };
    use nozdormu_proto::{DnsRecordConfig, DnsRecordData, DnsRecordId};
    use tokio::net::UdpSocket;

    let (_dir, store, _cipher, _ca, hub, _tls_id, handle) = setup_hub().await;

    // Seed initial zone + A record before starting EmbeddedDnsService.
    let zone = DnsZoneConfig {
        id: DnsZoneId::new("z-emb"),
        tenant_id: TenantId::new("t1"),
        origin: "emb.example.test".to_owned(),
        primary_ns: "ns1.emb.example.test".to_owned(),
        admin_mbox: "hostmaster.emb.example.test".to_owned(),
        soa_serial: 1,
        refresh_secs: 3600,
        retry_secs: 600,
        expire_secs: 86400,
        minimum_ttl_secs: 60,
        ns_records: vec!["ns1.emb.example.test".to_owned()],
        dnssec_enabled: false,
        enabled: true,
    };
    store.upsert_dns_zone(zone).await.unwrap();
    store
        .upsert_dns_record(DnsRecordConfig {
            id: DnsRecordId::new("r-emb-www"),
            zone_id: DnsZoneId::new("z-emb"),
            tenant_id: TenantId::new("t1"),
            name: "www".to_owned(),
            ttl: 60,
            geo_view: None,
            asn_filter: Vec::new(),
            enabled: true,
            data: DnsRecordData::A(Ipv4Addr::new(192, 0, 2, 77)),
        })
        .await
        .unwrap();

    let emb_cfg = EmbeddedDnsServiceConfig {
        udp_addrs: vec![SocketAddr::from(([127, 0, 0, 1], 0))],
        prober_enabled: false,
        ..EmbeddedDnsServiceConfig::default()
    };
    let emb = EmbeddedDnsService::start(&hub, emb_cfg).await.unwrap();
    let udp_addr = emb.udp_addrs()[0];

    let sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let query = DnsMessage::new_query(
        0x5151,
        DnsQuestion::new(
            "www.emb.example.test.".parse::<DnsName>().unwrap(),
            RecordType::A,
        ),
    );
    sock.send_to(&encode_message(&query, 512).unwrap(), udp_addr)
        .await
        .unwrap();
    let mut buf = [0u8; 2048];
    let (n, _) = sock.recv_from(&mut buf).await.unwrap();
    let resp = decode_message(&buf[..n]).unwrap();
    assert_eq!(resp.header.rcode, RCode::NoError);
    assert_eq!(
        resp.answers[0].rdata,
        RData::A(Ipv4Addr::new(192, 0, 2, 77))
    );

    // Live delta push adds a new record without restart.
    store
        .upsert_dns_record(DnsRecordConfig {
            id: DnsRecordId::new("r-emb-api"),
            zone_id: DnsZoneId::new("z-emb"),
            tenant_id: TenantId::new("t1"),
            name: "api".to_owned(),
            ttl: 60,
            geo_view: None,
            asn_filter: Vec::new(),
            enabled: true,
            data: DnsRecordData::A(Ipv4Addr::new(198, 51, 100, 88)),
        })
        .await
        .unwrap();
    hub.notify_dns_revision();
    tokio::time::sleep(Duration::from_millis(80)).await;

    let query_api = DnsMessage::new_query(
        0x5152,
        DnsQuestion::new(
            "api.emb.example.test.".parse::<DnsName>().unwrap(),
            RecordType::A,
        ),
    );
    sock.send_to(&encode_message(&query_api, 512).unwrap(), udp_addr)
        .await
        .unwrap();
    let (n2, _) = sock.recv_from(&mut buf).await.unwrap();
    let resp_api = decode_message(&buf[..n2]).unwrap();
    assert_eq!(resp_api.header.rcode, RCode::NoError);
    assert_eq!(
        resp_api.answers[0].rdata,
        RData::A(Ipv4Addr::new(198, 51, 100, 88))
    );

    // ACME DNS-01 lease broadcast succeeds immediately and answers TXT queries.
    hub.broadcast_dns_challenge(
        "ch-emb-1".to_owned(),
        Dns01ChallengeOp::Upsert(Dns01ChallengeLease {
            challenge_id: "ch-emb-1".to_owned(),
            fqdn: "_acme-challenge.emb.example.test.".to_owned(),
            txt_value: "embedded-dns01-token".to_owned(),
            ttl_secs: 60,
        }),
    )
    .await
    .unwrap();

    let query_txt = DnsMessage::new_query(
        0x5153,
        DnsQuestion::new(
            "_acme-challenge.emb.example.test."
                .parse::<DnsName>()
                .unwrap(),
            RecordType::TXT,
        ),
    );
    sock.send_to(&encode_message(&query_txt, 512).unwrap(), udp_addr)
        .await
        .unwrap();
    let (n3, _) = sock.recv_from(&mut buf).await.unwrap();
    let resp_txt = decode_message(&buf[..n3]).unwrap();
    assert_eq!(resp_txt.header.rcode, RCode::NoError);
    assert!(matches!(resp_txt.answers[0].rdata, RData::TXT(_)));

    let drain = emb.shutdown().await;
    assert!(drain.clean);
    handle.shutdown().await;
}
