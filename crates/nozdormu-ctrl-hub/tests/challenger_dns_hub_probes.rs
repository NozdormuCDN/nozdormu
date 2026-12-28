#![allow(clippy::unwrap_used, clippy::expect_used, clippy::too_many_lines)]
//! Gate 2 Orthogonal Challenger adversarial probes for `WatchHub` DNS stream & `embedded-dns`
//! (`nozdormu-ctrl-hub`):
//! - Pure `PQC` `mTLS` `/hub/v1/dns-stream` rejecting classical `X25519`, `SECP256R1`/`SECP384R1`,
//!   `TLS 1.2`, and downgraded cipher suites
//! - Node certificate `SAN` (`node-a`) spoofing `Hello { node_id: "node-b" }` and `Heartbeat {
//!   node_id: "node-b" }` on `/hub/v1/dns-stream`
//! - Exact integer basis-point boundaries (`999 bps` pass vs `1000 bps` trip, `requests_total == 0`
//!   -> `0 bps`, overload `899/1000` vs `900/1000`) and concurrent Edge disconnect/reconnect + `5xx`
//!   spike convergence in `build_gslb_health_snapshot` (plus `embedded-dns` `A` record failover)

#[path = "../../nozdormu-ctrl-pki/tests/support/mod.rs"]
mod support;

use std::convert::Infallible;
use std::net::{Ipv4Addr, SocketAddr};
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::Duration;

use bytes::{Bytes, BytesMut};
use http::{Method, Request, StatusCode};
use http_body_util::BodyExt as _;
use hyper::body::{Body, Frame};
use hyper_util::rt::{TokioExecutor, TokioIo};
use nozdormu_ctrl_hub::{HubServer, HubServerConfig, HubTlsIdentity, WatchHub, WatchHubConfig};
use nozdormu_ctrl_pki::{ClusterCa, ClusterCaConfig};
use nozdormu_ctrl_store::{CtrlStore, EnvelopeCipher, RedbCtrlStore};
use nozdormu_proto::tls::{PQC_KX_GROUPS, cluster_mtls_provider};
use nozdormu_proto::{
    CtrlToDnsFrame, CtrlToEdgeFrame, DEFAULT_MAX_FRAME_BYTES, DnsToCtrlFrame, EdgeToCtrlFrame,
    GslbEndpoint, GslbPoolConfig, GslbPoolId, HealthCheckConfig, NodeId, Revision, SiteId,
    SiteMetricsSummary, TenantId, encode_frame, try_decode_frame,
};
use rustls::crypto::aws_lc_rs;
use rustls::pki_types::pem::PemObject as _;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, ServerName};
use rustls::{ClientConfig, ProtocolVersion, RootCertStore};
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

async fn setup_pqc_hub() -> (
    TempDir,
    Arc<dyn CtrlStore>,
    Arc<ClusterCa>,
    WatchHub,
    nozdormu_ctrl_hub::HubServerHandle,
) {
    let dir = TempDir::new().unwrap();
    let store: Arc<dyn CtrlStore> = Arc::new(
        RedbCtrlStore::open(dir.path().join("dns-hub-probe.redb"))
            .await
            .unwrap(),
    );
    let cipher = Arc::new(EnvelopeCipher::new(1, [0xA1u8; 32]).unwrap());
    let ca = Arc::new(
        ClusterCa::load_or_init(
            Arc::clone(&store),
            Arc::clone(&cipher),
            ClusterCaConfig::default(),
        )
        .await
        .unwrap(),
    );
    let signed_srv = ca
        .sign_server_cert(
            "nozdormu-ctrl-hub",
            &["localhost".to_owned(), "127.0.0.1".to_owned()],
            90,
        )
        .unwrap();
    let tls_identity = HubTlsIdentity::from_pem(signed_srv.chain_pem, signed_srv.key_pem);
    let hub = WatchHub::new(
        Arc::clone(&store),
        cipher,
        Arc::clone(&ca),
        WatchHubConfig {
            revision_poll_interval: Duration::from_millis(50),
            ..WatchHubConfig::default()
        },
    );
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
    (dir, store, ca, hub, handle)
}

async fn enroll_certs(
    ca: &ClusterCa,
    role: nozdormu_proto::NodeRole,
    node_id: &str,
) -> (Vec<CertificateDer<'static>>, PrivateKeyDer<'static>) {
    let nid = NodeId::new(node_id);
    let jt = ca
        .issue_join_token(Some(nid.clone()), role, 300)
        .await
        .unwrap();
    let (request, enrolled_key) = support::prepare(ca, &nid, role, jt.raw_token.expose_secret());
    let enrolled = ca.enroll_node(request).await.unwrap();
    let certs = CertificateDer::pem_slice_iter(enrolled.node_cert_pem.as_bytes())
        .collect::<Result<Vec<_>, _>>()
        .unwrap();
    let key = PrivateKeyDer::from_pem_slice(enrolled_key.expose_secret().as_bytes()).unwrap();
    (certs, key)
}

async fn open_dns_h2_stream(
    addr: SocketAddr,
    roots: RootCertStore,
    certs: Vec<CertificateDer<'static>>,
    key: PrivateKeyDer<'static>,
) -> (mpsc::Sender<Bytes>, hyper::Response<hyper::body::Incoming>) {
    let mut cfg = ClientConfig::builder_with_provider(cluster_mtls_provider())
        .with_protocol_versions(&[&rustls::version::TLS13])
        .unwrap()
        .with_root_certificates(roots)
        .with_client_auth_cert(certs, key)
        .unwrap();
    cfg.alpn_protocols = vec![b"h2".to_vec()];

    let connector = TlsConnector::from(Arc::new(cfg));
    let tcp = TcpStream::connect(addr).await.unwrap();
    let tls = connector
        .connect(ServerName::try_from("localhost").unwrap(), tcp)
        .await
        .unwrap();
    let (mut sender, conn) =
        hyper::client::conn::http2::handshake(TokioExecutor::new(), TokioIo::new(tls))
            .await
            .unwrap();
    tokio::spawn(async move {
        let _ = conn.await;
    });
    let (tx, rx) = mpsc::channel::<Bytes>(32);
    let req = Request::builder()
        .method(Method::POST)
        .uri("/hub/v1/dns-stream")
        .header("content-type", nozdormu_proto::framing::WATCH_CONTENT_TYPE)
        .body(ChannelBody { rx })
        .unwrap();
    let resp = sender.send_request(req).await.unwrap();
    (tx, resp)
}

async fn open_edge_h2_stream(
    addr: SocketAddr,
    roots: RootCertStore,
    certs: Vec<CertificateDer<'static>>,
    key: PrivateKeyDer<'static>,
) -> (
    mpsc::Sender<EdgeToCtrlFrame>,
    mpsc::Receiver<CtrlToEdgeFrame>,
) {
    let mut cfg = ClientConfig::builder_with_provider(cluster_mtls_provider())
        .with_protocol_versions(&[&rustls::version::TLS13])
        .unwrap()
        .with_root_certificates(roots)
        .with_client_auth_cert(certs, key)
        .unwrap();
    cfg.alpn_protocols = vec![b"h2".to_vec()];

    let connector = TlsConnector::from(Arc::new(cfg));
    let tcp = TcpStream::connect(addr).await.unwrap();
    let tls = connector
        .connect(ServerName::try_from("localhost").unwrap(), tcp)
        .await
        .unwrap();
    let (mut sender, conn) =
        hyper::client::conn::http2::handshake(TokioExecutor::new(), TokioIo::new(tls))
            .await
            .unwrap();
    tokio::spawn(async move {
        let _ = conn.await;
    });
    let (raw_tx, raw_rx) = mpsc::channel::<Bytes>(32);
    let req = Request::builder()
        .method(Method::POST)
        .uri("/hub/v1/stream")
        .header("content-type", nozdormu_proto::framing::WATCH_CONTENT_TYPE)
        .body(ChannelBody { rx: raw_rx })
        .unwrap();
    let mut resp = sender.send_request(req).await.unwrap();
    assert_eq!(resp.status(), StatusCode::OK);

    let (frame_tx, mut frame_rx) = mpsc::channel::<EdgeToCtrlFrame>(32);
    tokio::spawn(async move {
        while let Some(frame) = frame_rx.recv().await {
            if let Ok(encoded) = encode_frame(&frame)
                && raw_tx.send(Bytes::from(encoded)).await.is_err()
            {
                break;
            }
        }
    });

    let (in_tx, in_rx) = mpsc::channel::<CtrlToEdgeFrame>(32);
    tokio::spawn(async move {
        let mut buf = BytesMut::new();
        while let Some(Ok(frame)) = resp.body_mut().frame().await {
            if let Ok(data) = frame.into_data() {
                buf.extend_from_slice(&data);
                while let Ok(Some(msg)) =
                    try_decode_frame::<CtrlToEdgeFrame>(&mut buf, DEFAULT_MAX_FRAME_BYTES)
                {
                    if in_tx.send(msg).await.is_err() {
                        return;
                    }
                }
            }
        }
    });

    (frame_tx, in_rx)
}

#[tokio::test]
async fn dns_stream_rejects_classical_x25519_secp_and_tls12_clients_and_accepts_pqc() {
    let (_dir, _store, ca, _hub, handle) = setup_pqc_hub().await;
    let (node_certs, node_key) =
        enroll_certs(&ca, nozdormu_proto::NodeRole::Dns, "dns-pqc-probe").await;
    let roots = ca.root_cert_store().unwrap();

    // 1. Classical X25519 (TLS 1.3) MUST be rejected by /hub/v1/dns-stream mTLS listener.
    for (label, kx_groups) in [
        ("X25519", vec![aws_lc_rs::kx_group::X25519]),
        ("SECP256R1", vec![aws_lc_rs::kx_group::SECP256R1]),
        ("SECP384R1", vec![aws_lc_rs::kx_group::SECP384R1]),
    ] {
        let mut provider = aws_lc_rs::default_provider();
        provider.kx_groups = kx_groups;
        let mut cfg = ClientConfig::builder_with_provider(Arc::new(provider))
            .with_protocol_versions(&[&rustls::version::TLS13])
            .unwrap()
            .with_root_certificates(roots.clone())
            .with_client_auth_cert(node_certs.clone(), node_key.clone_key())
            .unwrap();
        cfg.alpn_protocols = vec![b"h2".to_vec()];
        let connector = TlsConnector::from(Arc::new(cfg));
        let tcp = TcpStream::connect(handle.mtls_addr()).await.unwrap();
        let res = connector
            .connect(ServerName::try_from("localhost").unwrap(), tcp)
            .await;
        assert!(
            res.is_err(),
            "pure PQC WatchHub mTLS must reject classical {label} client"
        );
    }

    // 2. TLS 1.2 client MUST be rejected by /hub/v1/dns-stream mTLS listener.
    {
        let mut cfg = ClientConfig::builder_with_provider(Arc::new(aws_lc_rs::default_provider()))
            .with_protocol_versions(&[&rustls::version::TLS12])
            .unwrap()
            .with_root_certificates(roots.clone())
            .with_client_auth_cert(node_certs.clone(), node_key.clone_key())
            .unwrap();
        cfg.alpn_protocols = vec![b"h2".to_vec()];
        let connector = TlsConnector::from(Arc::new(cfg));
        let tcp = TcpStream::connect(handle.mtls_addr()).await.unwrap();
        let res = connector
            .connect(ServerName::try_from("localhost").unwrap(), tcp)
            .await;
        assert!(res.is_err(), "WatchHub mTLS must reject TLS 1.2 client");
    }

    // 3. Valid PQC mTLS client succeeds on POST /hub/v1/dns-stream and negotiates TLS 1.3 + PQC KX.
    {
        let mut cfg = ClientConfig::builder_with_provider(cluster_mtls_provider())
            .with_protocol_versions(&[&rustls::version::TLS13])
            .unwrap()
            .with_root_certificates(roots)
            .with_client_auth_cert(node_certs, node_key)
            .unwrap();
        cfg.alpn_protocols = vec![b"h2".to_vec()];
        let connector = TlsConnector::from(Arc::new(cfg));
        let tcp = TcpStream::connect(handle.mtls_addr()).await.unwrap();
        let tls = connector
            .connect(ServerName::try_from("localhost").unwrap(), tcp)
            .await
            .unwrap();
        {
            let (_, conn) = tls.get_ref();
            assert_eq!(conn.protocol_version(), Some(ProtocolVersion::TLSv1_3));
            let negotiated_kx = conn.negotiated_key_exchange_group().unwrap().name();
            assert!(
                PQC_KX_GROUPS.iter().any(|g| g.name() == negotiated_kx),
                "expected PQC KX group, got {negotiated_kx:?}"
            );
        }
        let (mut sender, conn) =
            hyper::client::conn::http2::handshake(TokioExecutor::new(), TokioIo::new(tls))
                .await
                .unwrap();
        tokio::spawn(async move {
            let _ = conn.await;
        });
        let (tx, rx) = mpsc::channel::<Bytes>(8);
        let req = Request::builder()
            .method(Method::POST)
            .uri("/hub/v1/dns-stream")
            .header("content-type", nozdormu_proto::framing::WATCH_CONTENT_TYPE)
            .body(ChannelBody { rx })
            .unwrap();
        let mut resp = sender.send_request(req).await.unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        let hello = encode_frame(&DnsToCtrlFrame::Hello {
            node_id: NodeId::new("dns-pqc-probe"),
            last_seen_rev: Revision::ZERO,
            capabilities: vec!["udp".to_owned()],
        })
        .unwrap();
        tx.send(Bytes::from(hello)).await.unwrap();
        let first = tokio::time::timeout(Duration::from_secs(2), resp.body_mut().frame())
            .await
            .unwrap()
            .unwrap()
            .unwrap()
            .into_data()
            .unwrap();
        let mut buf = BytesMut::from(first.as_ref());
        let decoded =
            try_decode_frame::<CtrlToDnsFrame>(&mut buf, DEFAULT_MAX_FRAME_BYTES).unwrap();
        assert!(matches!(decoded, Some(CtrlToDnsFrame::FullSnapshot(_))));
        drop(tx);
    }

    handle.shutdown().await;
}

#[tokio::test]
async fn dns_stream_rejects_san_spoofed_hello_and_spoofed_heartbeat() {
    let (_dir, _store, ca, hub, handle) = setup_pqc_hub().await;
    let (certs_a, key_a) = enroll_certs(&ca, nozdormu_proto::NodeRole::Dns, "node-a").await;
    let _ = enroll_certs(&ca, nozdormu_proto::NodeRole::Dns, "node-b").await;
    let roots = ca.root_cert_store().unwrap();

    // Probe 1: node-a cert sends Hello { node_id: "node-b" } -> MUST be rejected immediately.
    {
        let (tx, resp) = open_dns_h2_stream(
            handle.mtls_addr(),
            roots.clone(),
            certs_a.clone(),
            key_a.clone_key(),
        )
        .await;
        assert_eq!(resp.status(), StatusCode::OK);

        let spoofed_hello = encode_frame(&DnsToCtrlFrame::Hello {
            node_id: NodeId::new("node-b"),
            last_seen_rev: Revision::ZERO,
            capabilities: vec!["udp".to_owned()],
        })
        .unwrap();
        let _ = tx.send(Bytes::from(spoofed_hello)).await;

        let body = tokio::time::timeout(Duration::from_secs(2), resp.into_body().collect())
            .await
            .expect("server must close spoofed Hello dns-stream")
            .unwrap()
            .to_bytes();
        assert!(body.is_empty(), "spoofed Hello must receive no snapshot");
        drop(tx);

        assert!(!hub.is_dns_node_connected(&NodeId::new("node-b")).await);
        assert!(!hub.is_dns_node_connected(&NodeId::new("node-a")).await);
    }

    // Probe 2: node-a authenticates with Hello("node-a"), then sends Heartbeat { node_id: "node-b" }
    // -> MUST be rejected and unregister node-a without registering node-b.
    {
        let (tx, mut resp) = open_dns_h2_stream(handle.mtls_addr(), roots, certs_a, key_a).await;
        assert_eq!(resp.status(), StatusCode::OK);

        let valid_hello = encode_frame(&DnsToCtrlFrame::Hello {
            node_id: NodeId::new("node-a"),
            last_seen_rev: Revision::ZERO,
            capabilities: vec!["udp".to_owned()],
        })
        .unwrap();
        tx.send(Bytes::from(valid_hello)).await.unwrap();

        let first = tokio::time::timeout(Duration::from_secs(2), resp.body_mut().frame())
            .await
            .unwrap()
            .unwrap()
            .unwrap()
            .into_data()
            .unwrap();
        let mut buf = BytesMut::from(first.as_ref());
        assert!(matches!(
            try_decode_frame::<CtrlToDnsFrame>(&mut buf, DEFAULT_MAX_FRAME_BYTES).unwrap(),
            Some(CtrlToDnsFrame::FullSnapshot(_))
        ));
        assert!(hub.is_dns_node_connected(&NodeId::new("node-a")).await);

        let spoofed_hb = encode_frame(&DnsToCtrlFrame::Heartbeat {
            node_id: NodeId::new("node-b"),
            applied_rev: Revision::ZERO,
            uptime_secs: 5,
            queries_total: 100,
        })
        .unwrap();
        let _ = tx.send(Bytes::from(spoofed_hb)).await;

        // Server must close stream and unregister node-a
        let remaining_body =
            tokio::time::timeout(Duration::from_secs(2), resp.into_body().collect())
                .await
                .expect("server must close stream on spoofed Heartbeat")
                .unwrap()
                .to_bytes();
        assert!(remaining_body.is_empty());
        drop(tx);

        tokio::time::sleep(Duration::from_millis(30)).await;
        assert!(!hub.is_dns_node_connected(&NodeId::new("node-a")).await);
        assert!(!hub.is_dns_node_connected(&NodeId::new("node-b")).await);
    }

    handle.shutdown().await;
}

#[tokio::test]
async fn gslb_health_snapshot_exact_bps_boundaries_and_concurrent_edge_churn() {
    async fn await_applied(
        tx: &mpsc::Sender<EdgeToCtrlFrame>,
        rx: &mut mpsc::Receiver<CtrlToEdgeFrame>,
        marker: u64,
    ) {
        tokio::time::timeout(Duration::from_secs(2), async {
            tx.send(EdgeToCtrlFrame::Ping(marker)).await.unwrap();
            loop {
                match rx.recv().await.expect("edge stream closed before Pong") {
                    CtrlToEdgeFrame::Pong(seq) => {
                        assert_eq!(seq, marker);
                        break;
                    }
                    CtrlToEdgeFrame::FullSnapshot(_) | CtrlToEdgeFrame::DeltaBatch { .. } => {}
                    _ => panic!("unexpected control frame while awaiting Pong"),
                }
            }
        })
        .await
        .expect("Hub did not acknowledge the preceding updates");
    }

    async fn endpoint_a(hub: &WatchHub) -> nozdormu_proto::GslbEndpointHealth {
        hub.build_gslb_health_snapshot()
            .await
            .unwrap()
            .endpoints
            .into_iter()
            .find(|e| e.endpoint_id == "ep-a")
            .unwrap()
    }
    let (_dir, store, ca, hub, handle) = setup_pqc_hub().await;
    let roots = ca.root_cert_store().unwrap();

    let edge_a = NodeId::new("edge-bps-a");
    let edge_b = NodeId::new("edge-bps-b");
    let (certs_a, key_a) = enroll_certs(&ca, nozdormu_proto::NodeRole::Edge, "edge-bps-a").await;
    let (certs_b, key_b) = enroll_certs(&ca, nozdormu_proto::NodeRole::Edge, "edge-bps-b").await;

    let pool = GslbPoolConfig {
        id: GslbPoolId::new("pool-bps"),
        tenant_id: TenantId::new("t-bps"),
        endpoints: vec![
            GslbEndpoint {
                id: "ep-a".to_owned(),
                ipv4: Some(Ipv4Addr::new(192, 0, 2, 10)),
                ipv6: None,
                node_id: Some(edge_a.clone()),
                country: Some("US".to_owned()),
                region: None,
                lat_e7: 0,
                lon_e7: 0,
                asns: Vec::new(),
                isp_tags: Vec::new(),
                weight: 100,
                max_conns: 1000,
                probe_port: None,
                probe_tls: false,
                enabled: true,
            },
            GslbEndpoint {
                id: "ep-b".to_owned(),
                ipv4: Some(Ipv4Addr::new(192, 0, 2, 20)),
                ipv6: None,
                node_id: Some(edge_b.clone()),
                country: Some("US".to_owned()),
                region: None,
                lat_e7: 0,
                lon_e7: 0,
                asns: Vec::new(),
                isp_tags: Vec::new(),
                weight: 100,
                max_conns: 1000,
                probe_port: None,
                probe_tls: false,
                enabled: true,
            },
        ],
        backup_pool_id: None,
        max_answers: 2,
        ttl_secs: 30,
        overload_threshold_bps: 9000, // 90.00% -> 900/1000 trips, 899/1000 passes
        error_5xx_threshold_bps: 1000, // 10.00% -> 1000 bps trips, 999 bps passes
        health_check: HealthCheckConfig {
            enabled: false,
            ..HealthCheckConfig::default()
        },
        fail_open: false,
    };
    store.upsert_gslb_pool(pool).await.unwrap();

    // Connect both edges
    let (tx_a, mut rx_a) = open_edge_h2_stream(
        handle.mtls_addr(),
        roots.clone(),
        certs_a.clone(),
        key_a.clone_key(),
    )
    .await;
    tx_a.send(EdgeToCtrlFrame::Hello {
        node_id: edge_a.clone(),
        last_seen_rev: Revision::ZERO,
        capabilities: Vec::new(),
    })
    .await
    .unwrap();

    let (tx_b, _rx_b) =
        open_edge_h2_stream(handle.mtls_addr(), roots.clone(), certs_b, key_b).await;
    tx_b.send(EdgeToCtrlFrame::Hello {
        node_id: edge_b.clone(),
        last_seen_rev: Revision::ZERO,
        capabilities: Vec::new(),
    })
    .await
    .unwrap();

    for _ in 0..40 {
        if hub.is_node_connected(&edge_a).await && hub.is_node_connected(&edge_b).await {
            break;
        }
        tokio::time::sleep(Duration::from_millis(15)).await;
    }
    assert!(hub.is_node_connected(&edge_a).await);
    assert!(hub.is_node_connected(&edge_b).await);

    // 1. requests_total == 0 -> error_5xx_rate_bps == 0, healthy == true
    tx_a.send(EdgeToCtrlFrame::MetricsAggregate {
        node_id: edge_a.clone(),
        window_secs: 10,
        sites: vec![SiteMetricsSummary {
            site_id: SiteId::new("site-zero"),
            requests_total: 0,
            status_5xx: 5,
            ..SiteMetricsSummary::default()
        }],
    })
    .await
    .unwrap();
    await_applied(&tx_a, &mut rx_a, 1).await;
    let ep0 = endpoint_a(&hub).await;
    assert_eq!(ep0.error_5xx_rate_bps, 0);
    assert!(ep0.healthy);

    // 2. Exact 999 bps boundary across multi-site aggregation:
    //    site-1: 400 / 5000, site-2: 599 / 5000 => 999 / 10000 = 999 bps < 1000 => healthy!
    tx_a.send(EdgeToCtrlFrame::MetricsAggregate {
        node_id: edge_a.clone(),
        window_secs: 10,
        sites: vec![
            SiteMetricsSummary {
                site_id: SiteId::new("site-zero"),
                requests_total: 0,
                status_5xx: 0,
                ..SiteMetricsSummary::default()
            },
            SiteMetricsSummary {
                site_id: SiteId::new("site-1"),
                requests_total: 5000,
                status_5xx: 400,
                ..SiteMetricsSummary::default()
            },
            SiteMetricsSummary {
                site_id: SiteId::new("site-2"),
                requests_total: 5000,
                status_5xx: 599,
                ..SiteMetricsSummary::default()
            },
        ],
    })
    .await
    .unwrap();
    await_applied(&tx_a, &mut rx_a, 2).await;
    let ep999 = endpoint_a(&hub).await;
    assert_eq!(ep999.error_5xx_rate_bps, 999);
    assert!(
        ep999.healthy,
        "999 bps must PASS when threshold is 1000 bps"
    );

    // 3. Exact 1000 bps boundary: bump site-2 status_5xx to 600 => 1000 / 10000 = 1000 bps >= 1000 => TRIP!
    tx_a.send(EdgeToCtrlFrame::MetricsAggregate {
        node_id: edge_a.clone(),
        window_secs: 10,
        sites: vec![SiteMetricsSummary {
            site_id: SiteId::new("site-2"),
            requests_total: 5000,
            status_5xx: 600,
            ..SiteMetricsSummary::default()
        }],
    })
    .await
    .unwrap();
    await_applied(&tx_a, &mut rx_a, 3).await;
    let ep1000 = endpoint_a(&hub).await;
    assert_eq!(ep1000.error_5xx_rate_bps, 1000);
    assert!(
        !ep1000.healthy,
        "1000 bps must TRIP when threshold is 1000 bps"
    );

    // Reset 5xx to 0 and check overload exact boundary: 899/1000 passes vs 900/1000 trips
    tx_a.send(EdgeToCtrlFrame::MetricsAggregate {
        node_id: edge_a.clone(),
        window_secs: 10,
        sites: vec![
            SiteMetricsSummary {
                site_id: SiteId::new("site-1"),
                requests_total: 5000,
                status_5xx: 0,
                ..SiteMetricsSummary::default()
            },
            SiteMetricsSummary {
                site_id: SiteId::new("site-2"),
                requests_total: 5000,
                status_5xx: 0,
                ..SiteMetricsSummary::default()
            },
        ],
    })
    .await
    .unwrap();
    tx_a.send(EdgeToCtrlFrame::Heartbeat {
        node_id: edge_a.clone(),
        applied_rev: Revision::ZERO,
        uptime_secs: 10,
        active_conns: 899,
    })
    .await
    .unwrap();
    await_applied(&tx_a, &mut rx_a, 4).await;
    let ep899 = endpoint_a(&hub).await;
    assert_eq!(ep899.active_conns, 899);
    assert_eq!(ep899.error_5xx_rate_bps, 0);
    assert!(ep899.healthy);

    tx_a.send(EdgeToCtrlFrame::Heartbeat {
        node_id: edge_a.clone(),
        applied_rev: Revision::ZERO,
        uptime_secs: 11,
        active_conns: 900,
    })
    .await
    .unwrap();
    await_applied(&tx_a, &mut rx_a, 5).await;
    let ep900 = endpoint_a(&hub).await;
    assert_eq!(ep900.active_conns, 900);
    assert_eq!(ep900.error_5xx_rate_bps, 0);
    assert!(
        !ep900.healthy,
        "900/1000 conns (9000 bps) must trip overload threshold 9000 bps"
    );

    // 4. Concurrent disconnect/reconnect churn + 5xx burst + continuous snapshot reads:
    //    ep-b must remain healthy throughout; ep-a must drop unhealthy on disconnect and recover on reconnect!
    drop(tx_a);
    for _ in 0..40 {
        if !hub.is_node_connected(&edge_a).await {
            break;
        }
        tokio::time::sleep(Duration::from_millis(15)).await;
    }
    assert!(!hub.is_node_connected(&edge_a).await);
    let snap_disc = hub.build_gslb_health_snapshot().await.unwrap();
    assert!(
        !snap_disc
            .endpoints
            .iter()
            .find(|e| e.endpoint_id == "ep-a")
            .unwrap()
            .healthy
    );
    assert!(
        snap_disc
            .endpoints
            .iter()
            .find(|e| e.endpoint_id == "ep-b")
            .unwrap()
            .healthy
    );

    // Concurrent churn + parallel snapshot builder stress
    let hub_reader = hub.clone();
    let reader_task = tokio::spawn(async move {
        for _ in 0..25 {
            let s = hub_reader.build_gslb_health_snapshot().await.unwrap();
            let ep_b = s
                .endpoints
                .iter()
                .find(|e| e.endpoint_id == "ep-b")
                .unwrap();
            assert!(
                ep_b.healthy,
                "healthy edge-b must never flake during edge-a churn"
            );
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    });

    for round in 0..3 {
        let (tx_churn, mut rx_churn) = open_edge_h2_stream(
            handle.mtls_addr(),
            roots.clone(),
            certs_a.clone(),
            key_a.clone_key(),
        )
        .await;
        tx_churn
            .send(EdgeToCtrlFrame::Hello {
                node_id: edge_a.clone(),
                last_seen_rev: Revision::ZERO,
                capabilities: Vec::new(),
            })
            .await
            .unwrap();
        for _ in 0..40 {
            if hub.is_node_connected(&edge_a).await {
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        assert!(hub.is_node_connected(&edge_a).await);
        // Recovery heartbeat + clean metrics window (0 5xx)
        tx_churn
            .send(EdgeToCtrlFrame::Heartbeat {
                node_id: edge_a.clone(),
                applied_rev: Revision::ZERO,
                uptime_secs: 20 + round,
                active_conns: 10,
            })
            .await
            .unwrap();
        tx_churn
            .send(EdgeToCtrlFrame::MetricsAggregate {
                node_id: edge_a.clone(),
                window_secs: 10,
                sites: vec![SiteMetricsSummary {
                    site_id: SiteId::new("site-1"),
                    requests_total: 5000,
                    status_5xx: 0,
                    ..SiteMetricsSummary::default()
                }],
            })
            .await
            .unwrap();
        await_applied(&tx_churn, &mut rx_churn, 6 + 2 * round).await;
        let recovered = endpoint_a(&hub).await;
        assert_eq!(recovered.active_conns, 10);
        assert_eq!(recovered.error_5xx_rate_bps, 0);
        assert!(
            recovered.healthy,
            "round {round}: reconnected edge-a with 10 conns and 0 5xx must recover healthy"
        );
        // Now spike 5xx burst on site-1 (2500 / (5000 + 5000) = 2500 bps >= 1000) -> must trip immediately
        tx_churn
            .send(EdgeToCtrlFrame::MetricsAggregate {
                node_id: edge_a.clone(),
                window_secs: 10,
                sites: vec![SiteMetricsSummary {
                    site_id: SiteId::new("site-1"),
                    requests_total: 5000,
                    status_5xx: 2500,
                    ..SiteMetricsSummary::default()
                }],
            })
            .await
            .unwrap();
        await_applied(&tx_churn, &mut rx_churn, 7 + 2 * round).await;
        let spiked = endpoint_a(&hub).await;
        assert_eq!(spiked.active_conns, 10);
        assert_eq!(spiked.error_5xx_rate_bps, 2500);
        assert!(!spiked.healthy);
        drop(tx_churn);
        for _ in 0..40 {
            if !hub.is_node_connected(&edge_a).await {
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        assert!(!hub.is_node_connected(&edge_a).await);
    }

    reader_task.await.unwrap();
    drop(tx_b);
    handle.shutdown().await;
}

#[cfg(feature = "embedded-dns")]
#[tokio::test]
async fn embedded_dns_failover_tracks_exact_5xx_bps_and_edge_disconnect_recovery() {
    use nozdormu_ctrl_hub::{EmbeddedDnsService, EmbeddedDnsServiceConfig};
    use nozdormu_dns_wire::{
        DnsMessage, DnsName, DnsQuestion, RCode, RData, RecordType, decode_message, encode_message,
    };
    use nozdormu_proto::{DnsRecordConfig, DnsRecordData, DnsRecordId, DnsZoneConfig, DnsZoneId};
    use tokio::net::UdpSocket;

    let (_dir, store, ca, hub, handle) = setup_pqc_hub().await;
    let roots = ca.root_cert_store().unwrap();

    let edge_a = NodeId::new("emb-edge-a");
    let edge_b = NodeId::new("emb-edge-b");
    let (certs_a, key_a) = enroll_certs(&ca, nozdormu_proto::NodeRole::Edge, "emb-edge-a").await;
    let (certs_b, key_b) = enroll_certs(&ca, nozdormu_proto::NodeRole::Edge, "emb-edge-b").await;

    let pool = GslbPoolConfig {
        id: GslbPoolId::new("pool-emb"),
        tenant_id: TenantId::new("t-emb"),
        endpoints: vec![
            GslbEndpoint {
                id: "ep-a".to_owned(),
                ipv4: Some(Ipv4Addr::new(198, 51, 100, 1)),
                ipv6: None,
                node_id: Some(edge_a.clone()),
                country: Some("US".to_owned()),
                region: None,
                lat_e7: 0,
                lon_e7: 0,
                asns: Vec::new(),
                isp_tags: Vec::new(),
                weight: 100,
                max_conns: 100,
                probe_port: None,
                probe_tls: false,
                enabled: true,
            },
            GslbEndpoint {
                id: "ep-b".to_owned(),
                ipv4: Some(Ipv4Addr::new(198, 51, 100, 2)),
                ipv6: None,
                node_id: Some(edge_b.clone()),
                country: Some("US".to_owned()),
                region: None,
                lat_e7: 0,
                lon_e7: 0,
                asns: Vec::new(),
                isp_tags: Vec::new(),
                weight: 100,
                max_conns: 100,
                probe_port: None,
                probe_tls: false,
                enabled: true,
            },
        ],
        backup_pool_id: None,
        max_answers: 1,
        ttl_secs: 30,
        overload_threshold_bps: 9000,
        error_5xx_threshold_bps: 1000,
        health_check: HealthCheckConfig {
            enabled: false,
            ..HealthCheckConfig::default()
        },
        fail_open: false,
    };
    store.upsert_gslb_pool(pool).await.unwrap();
    store
        .upsert_dns_zone(DnsZoneConfig {
            id: DnsZoneId::new("z-emb-probe"),
            tenant_id: TenantId::new("t-emb"),
            origin: "emb-probe.test".to_owned(),
            primary_ns: "ns1.emb-probe.test".to_owned(),
            admin_mbox: "hostmaster.emb-probe.test".to_owned(),
            soa_serial: 1,
            refresh_secs: 3600,
            retry_secs: 600,
            expire_secs: 86400,
            minimum_ttl_secs: 60,
            ns_records: vec!["ns1.emb-probe.test".to_owned()],
            dnssec_enabled: false,
            enabled: true,
        })
        .await
        .unwrap();
    store
        .upsert_dns_record(DnsRecordConfig {
            id: DnsRecordId::new("r-emb-gslb"),
            zone_id: DnsZoneId::new("z-emb-probe"),
            tenant_id: TenantId::new("t-emb"),
            name: "app".to_owned(),
            ttl: 30,
            geo_view: None,
            asn_filter: Vec::new(),
            enabled: true,
            data: DnsRecordData::GslbPool {
                pool_id: GslbPoolId::new("pool-emb"),
                synthesize_https: false,
                https_alpn: Vec::new(),
                https_port: None,
            },
        })
        .await
        .unwrap();

    let emb = EmbeddedDnsService::start(
        &hub,
        EmbeddedDnsServiceConfig {
            udp_addrs: vec![SocketAddr::from(([127, 0, 0, 1], 0))],
            prober_enabled: false,
            ..EmbeddedDnsServiceConfig::default()
        },
    )
    .await
    .unwrap();
    let udp_addr = emb.udp_addrs()[0];
    let sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();

    let (tx_a, _rx_a) =
        open_edge_h2_stream(handle.mtls_addr(), roots.clone(), certs_a, key_a).await;
    tx_a.send(EdgeToCtrlFrame::Hello {
        node_id: edge_a.clone(),
        last_seen_rev: Revision::ZERO,
        capabilities: Vec::new(),
    })
    .await
    .unwrap();
    let (tx_b, _rx_b) = open_edge_h2_stream(handle.mtls_addr(), roots, certs_b, key_b).await;
    tx_b.send(EdgeToCtrlFrame::Hello {
        node_id: edge_b.clone(),
        last_seen_rev: Revision::ZERO,
        capabilities: Vec::new(),
    })
    .await
    .unwrap();

    for _ in 0..40 {
        if hub.is_node_connected(&edge_a).await && hub.is_node_connected(&edge_b).await {
            break;
        }
        tokio::time::sleep(Duration::from_millis(15)).await;
    }

    // Trip edge-a via exact 1000 bps 5xx burst -> embedded-dns MUST only return ep-b (198.51.100.2)
    tx_a.send(EdgeToCtrlFrame::MetricsAggregate {
        node_id: edge_a.clone(),
        window_secs: 10,
        sites: vec![SiteMetricsSummary {
            site_id: SiteId::new("s1"),
            requests_total: 10_000,
            status_5xx: 1000,
            ..SiteMetricsSummary::default()
        }],
    })
    .await
    .unwrap();
    tokio::time::sleep(Duration::from_millis(60)).await;

    let query = DnsMessage::new_query(
        0x7711,
        DnsQuestion::new(
            "app.emb-probe.test.".parse::<DnsName>().unwrap(),
            RecordType::A,
        ),
    );
    let wire = encode_message(&query, 512).unwrap();
    let mut buf = [0u8; 1024];
    for _ in 0..8 {
        sock.send_to(&wire, udp_addr).await.unwrap();
        let (n, _) = sock.recv_from(&mut buf).await.unwrap();
        let resp = decode_message(&buf[..n]).unwrap();
        assert_eq!(resp.header.rcode, RCode::NoError);
        assert_eq!(
            resp.answers[0].rdata,
            RData::A(Ipv4Addr::new(198, 51, 100, 2)),
            "tripped edge-a must never be returned by embedded-dns"
        );
    }

    // Now disconnect edge-b too (and heal edge-a with 0 5xx) -> embedded-dns MUST return only edge-a (198.51.100.1)
    tx_a.send(EdgeToCtrlFrame::MetricsAggregate {
        node_id: edge_a,
        window_secs: 10,
        sites: vec![SiteMetricsSummary {
            site_id: SiteId::new("s1"),
            requests_total: 10_000,
            status_5xx: 0,
            ..SiteMetricsSummary::default()
        }],
    })
    .await
    .unwrap();
    drop(tx_b);
    tokio::time::sleep(Duration::from_millis(80)).await;

    for _ in 0..8 {
        sock.send_to(&wire, udp_addr).await.unwrap();
        let (n, _) = sock.recv_from(&mut buf).await.unwrap();
        let resp = decode_message(&buf[..n]).unwrap();
        assert_eq!(resp.header.rcode, RCode::NoError);
        assert_eq!(
            resp.answers[0].rdata,
            RData::A(Ipv4Addr::new(198, 51, 100, 1)),
            "recovered edge-a must be returned once edge-b disconnects"
        );
    }

    let drain = emb.shutdown().await;
    assert!(drain.clean);
    drop(tx_a);
    handle.shutdown().await;
}
