//! Native HTTP/3 request-stream peer address observation across client migration.
#![cfg(unix)]
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::too_many_lines)]

use std::net::{SocketAddr, UdpSocket};
use std::sync::Arc;
use std::time::Duration;

use bytes::{Buf as _, Bytes};
use http::Request;
use nozdormu_edge_h3::{bind_h3_endpoint, serve_h3_endpoint};
use nozdormu_edge_proxy::{
    BoxFuture, IngressProtocol, PipelineContext, ProxyHooks, ProxyPipeline, ServerDrainConfig,
    SiteTable,
};
use nozdormu_edge_tls::{
    CertRoutingTable, SniCertRouter, TlsIngressState, certified_key_from_pem_strs,
};
use nozdormu_edge_upstream::{BoxBody, UpstreamPoolManager};
use nozdormu_proto::{
    CachePolicyConfig, CompressionConfig, EdgeSiteConfig, EdgeUpstreamPoolConfig,
    HealthCheckConfig, IpAclConfig, LbPolicy, SiteId, SiteWafBinding, TenantId, UpstreamEndpoint,
    UpstreamPoolId,
};
use rustls::crypto::aws_lc_rs;
use rustls::pki_types::CertificateDer;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio::sync::{Notify, watch};
use tokio::time::timeout;

const HOST: &str = "h3.example.com";
const LIMIT: Duration = Duration::from_secs(15);

struct ObservedPeer;

impl ProxyHooks for ObservedPeer {
    fn after_upstream<'a>(
        &'a self,
        ctx: &'a mut PipelineContext<'_>,
        response: &'a mut http::Response<BoxBody>,
    ) -> BoxFuture<'a, ()> {
        assert_eq!(ctx.conn.protocol, IngressProtocol::Http3);
        assert_eq!(ctx.client_ip, ctx.conn.client_addr.ip());
        response
            .headers_mut()
            .insert("g2-peer", ctx.conn.client_addr.to_string().parse().unwrap());
        Box::pin(async {})
    }
}

fn identity() -> (TlsIngressState, CertificateDer<'static>) {
    let rcgen::CertifiedKey { cert, signing_key } =
        rcgen::generate_simple_self_signed(vec![HOST.to_owned()]).unwrap();
    let key = certified_key_from_pem_strs(&cert.pem(), &signing_key.serialize_pem()).unwrap();
    let der = cert.der().clone();
    let mut table = CertRoutingTable::new();
    table
        .insert_subject(HOST, key)
        .expect("valid test identity");
    let router = Arc::new(SniCertRouter::with_table(table));
    (TlsIngressState::new(router).unwrap(), der)
}

fn socket() -> UdpSocket {
    let udp = UdpSocket::bind("127.0.0.1:0").unwrap();
    udp.set_nonblocking(true).unwrap();
    udp
}

fn pipeline(tls_state: &TlsIngressState, origin_addr: SocketAddr) -> Arc<ProxyPipeline> {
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
    let pipeline = Arc::new(
        ProxyPipeline::new(upstreams, tls_state.challenges().clone())
            .with_hooks(Arc::new(ObservedPeer)),
    );
    pipeline.reload_sites(SiteTable::from_sites(&[EdgeSiteConfig {
        automatic_https: std::collections::BTreeMap::new(),
        id: SiteId::new("s1"),
        tenant_id: TenantId::new("t1"),
        hosts: vec![HOST.to_owned()],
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
    pipeline
}

async fn read_body(
    stream: &mut h3::client::RequestStream<h3_quinn::BidiStream<Bytes>, Bytes>,
) -> Vec<u8> {
    let mut body = Vec::new();
    while let Some(mut chunk) = stream.recv_data().await.unwrap() {
        body.extend_from_slice(&chunk.copy_to_bytes(chunk.remaining()));
    }
    body
}

#[tokio::test]
async fn new_stream_observes_rebound_peer_only_with_generation_feature() {
    timeout(LIMIT, async {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let origin_addr = listener.local_addr().unwrap();
        let first_seen = Arc::new(Notify::new());
        let release = Arc::new(Notify::new());
        let origin_task = tokio::spawn({
            let first_seen = Arc::clone(&first_seen);
            let release = Arc::clone(&release);
            async move {
                for _ in 0..2 {
                    let (mut tcp, _) = listener.accept().await.unwrap();
                    let first_seen = Arc::clone(&first_seen);
                    let release = Arc::clone(&release);
                    tokio::spawn(async move {
                        let mut buf = vec![0u8; 4096];
                        let n = tcp.read(&mut buf).await.unwrap();
                        let raw = String::from_utf8_lossy(&buf[..n]);
                        let first_line = raw.lines().next().unwrap_or("");
                        if first_line.starts_with("GET /first ") {
                            first_seen.notify_one();
                            release.notified().await;
                        }
                        tcp.write_all(
                            b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok",
                        )
                        .await
                        .unwrap();
                        let _ = tcp.shutdown().await;
                    });
                }
            }
        });

        let (tls_state, cert) = identity();
        let pipeline = pipeline(&tls_state, origin_addr);
        let udp = UdpSocket::bind("127.0.0.1:0").unwrap();
        udp.set_nonblocking(true).unwrap();
        let front = udp.local_addr().unwrap();
        let endpoint = bind_h3_endpoint(udp, &tls_state).unwrap();
        let (shutdown_tx, shutdown_rx) = watch::channel(false);
        let server_task = tokio::spawn(serve_h3_endpoint(
            endpoint,
            pipeline,
            shutdown_rx,
            ServerDrainConfig {
                drain_timeout: Duration::from_secs(3),
            },
        ));

        let mut roots = rustls::RootCertStore::empty();
        roots.add(cert).unwrap();
        let mut tls =
            rustls::ClientConfig::builder_with_provider(Arc::new(aws_lc_rs::default_provider()))
                .with_protocol_versions(&[&rustls::version::TLS13])
                .unwrap()
                .with_root_certificates(roots)
                .with_no_client_auth();
        tls.alpn_protocols = vec![b"h3".to_vec()];
        tls.resumption = rustls::client::Resumption::disabled();
        let crypto = quinn::crypto::rustls::QuicClientConfig::try_from(tls).unwrap();
        let mut client = quinn::Endpoint::client(SocketAddr::from(([127, 0, 0, 1], 0))).unwrap();
        client.set_default_client_config(quinn::ClientConfig::new(Arc::new(crypto)));

        let conn = client.connect(front, HOST).unwrap().await.unwrap();
        let initial_local = client.local_addr().unwrap();
        let connection_id = conn.stable_id();
        let (mut driver, mut sender) = h3::client::new(h3_quinn::Connection::new(conn.clone()))
            .await
            .unwrap();
        let driver_task = tokio::spawn(async move {
            let _ = std::future::poll_fn(|cx| driver.poll_close(cx)).await;
        });

        let mut first = sender
            .send_request(
                Request::get("https://h3.example.com/first")
                    .body(())
                    .unwrap(),
            )
            .await
            .unwrap();
        let first_id = first.id();
        first.finish().await.unwrap();
        first_seen.notified().await;

        while conn.stats().frame_rx.new_connection_id == 0 {
            tokio::task::yield_now().await;
        }
        let retired = conn.stats().frame_tx.retire_connection_id;
        client.rebind(socket()).unwrap();
        let rebound_local = client.local_addr().unwrap();
        assert_ne!(rebound_local, initial_local);
        while conn.stats().frame_tx.retire_connection_id <= retired
            || conn.stats().frame_rx.path_challenge == 0
        {
            tokio::task::yield_now().await;
        }

        let mut probe = sender
            .send_request(
                Request::get("https://h3.example.com/current")
                    .body(())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_ne!(probe.id(), first_id);
        probe.finish().await.unwrap();
        let probe_response = probe.recv_response().await.unwrap();
        assert_eq!(probe_response.status(), 200);
        let probe_peer = probe_response.headers()["g2-peer"]
            .to_str()
            .unwrap()
            .to_owned();
        let expected_probe = if cfg!(feature = "experimental-generation") {
            rebound_local
        } else {
            initial_local
        };
        assert_eq!(probe_peer, expected_probe.to_string());
        assert_eq!(read_body(&mut probe).await, b"ok");

        release.notify_one();
        let first_response = first.recv_response().await.unwrap();
        assert_eq!(first_response.status(), 200);
        assert_eq!(
            first_response.headers()["g2-peer"].to_str().unwrap(),
            initial_local.to_string()
        );
        assert_eq!(read_body(&mut first).await, b"ok");

        assert_eq!(conn.stable_id(), connection_id);
        assert_eq!(client.stats().outgoing_handshakes, 1);
        assert_eq!(conn.stats().frame_rx.reset_stream, 0);
        assert_eq!(conn.stats().frame_tx.reset_stream, 0);
        assert!(conn.close_reason().is_none());
        drop(first);
        drop(probe);
        drop(sender);
        let _ = driver_task.await;
        client.wait_idle().await;
        let _ = shutdown_tx.send(true);
        server_task.await.unwrap();
        origin_task.await.unwrap();
    })
    .await
    .expect("address observation timed out");
}
