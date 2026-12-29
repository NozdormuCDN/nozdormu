//! End-to-end integration tests for `MeshQuicRelay` (`windlord` mTLS QUIC L7 + L4 TCP/UDP relay).

#![allow(
    clippy::expect_used,
    clippy::unwrap_used,
    clippy::too_many_lines,
    clippy::similar_names
)]

use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use bytes::Bytes;
use http::{Method, Request, Response, StatusCode};
use http_body_util::{BodyExt as _, Full};
use hyper::service::service_fn;
use hyper_util::rt::{TokioExecutor, TokioIo};
use hyper_util::server::conn::auto;
use nozdormu_edge_cache::{CacheConfig, CacheEngine, X_CACHE_HEADER};
use nozdormu_edge_proxy::{ConnContext, IngressProtocol, ProxyPipeline, SiteTable};
use nozdormu_edge_upstream::{
    MeshL4Stream, MeshTerminalL7Handler, MeshUdpSocket, SendOptions, UpstreamPoolManager,
    empty_body, full_body,
};
use nozdormu_mesh_te::{
    DirectedPeerEdgeV1, L7RelayRequestHeaderV1, MeshEngineState, MeshQuicRelay, MeshRelayTlsConfig,
    OriginLegEdgeV1, PopLsaV1,
};
use nozdormu_proto::{
    CachePolicyConfig, CompressionConfig, EdgeSiteConfig, EdgeUpstreamPoolConfig,
    HealthCheckConfig, IpAclConfig, LbPolicy, MeshExecutionMode, MeshPeerEndpointDto, NodeId,
    SiteId, SiteWafBinding, TenantId, UpstreamEndpoint, UpstreamPoolId, WafMode,
};
use time::OffsetDateTime;
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
use tokio::net::{TcpListener, UdpSocket};
use zeroize::Zeroizing;
use zilliax::listener::Challenges;
use zilliax::{Algorithm, Authority};

fn mesh_tls(ca: &Authority, id: &str) -> MeshRelayTlsConfig {
    let identity = nozdormu_node::CredentialKind::MeshPeer
        .identity(&NodeId::new(id), Algorithm::P256)
        .unwrap();
    let leaf = ca
        .issuer
        .issue(&identity, OffsetDateTime::now_utc())
        .unwrap();
    MeshRelayTlsConfig {
        ca_pem: ca.root_pem().into(),
        cert_pem: leaf.chain.pem().into(),
        key_pem: Zeroizing::new(leaf.key_pem().into()),
        server_name: None,
        pqc_strict: false,
    }
}

async fn spawn_http_origin(
    label: &'static str,
    hits: Arc<AtomicUsize>,
    saw_mesh_header: Arc<AtomicUsize>,
    payload_1mb: Bytes,
) -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind origin");
    let addr = listener.local_addr().expect("origin addr");
    tokio::spawn(async move {
        let server = auto::Builder::new(TokioExecutor::new());
        loop {
            let Ok((stream, _)) = listener.accept().await else {
                break;
            };
            let hits = Arc::clone(&hits);
            let saw_mesh_header = Arc::clone(&saw_mesh_header);
            let payload_1mb = payload_1mb.clone();
            let server = server.clone();
            tokio::spawn(async move {
                let svc = service_fn(move |req: Request<hyper::body::Incoming>| {
                    let hits = Arc::clone(&hits);
                    let saw_mesh_header = Arc::clone(&saw_mesh_header);
                    let payload_1mb = payload_1mb.clone();
                    async move {
                        hits.fetch_add(1, Ordering::Relaxed);
                        if req
                            .headers()
                            .keys()
                            .any(|k| k.as_str().starts_with("x-nozdormu-mesh-"))
                        {
                            saw_mesh_header.fetch_add(1, Ordering::Relaxed);
                        }
                        let path = req.uri().path().to_owned();
                        if path == "/1mb" {
                            let resp = Response::builder()
                                .status(StatusCode::OK)
                                .header("cache-control", "public, max-age=60")
                                .header("x-origin-label", label)
                                .body(Full::new(payload_1mb))
                                .expect("resp");
                            return Ok::<_, std::convert::Infallible>(resp);
                        }
                        let body = format!("{label}:{}:{path}", req.method());
                        let _ = req.into_body().collect().await;
                        let resp = Response::builder()
                            .status(StatusCode::OK)
                            .header("x-origin-label", label)
                            .body(Full::new(Bytes::from(body)))
                            .expect("resp");
                        Ok::<_, std::convert::Infallible>(resp)
                    }
                });
                let _ = server.serve_connection(TokioIo::new(stream), svc).await;
            });
        }
    });
    addr
}

async fn spawn_tcp_half_close_server() -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind tcp");
    let addr = listener.local_addr().expect("tcp addr");
    tokio::spawn(async move {
        while let Ok((mut sock, _)) = listener.accept().await {
            tokio::spawn(async move {
                let mut buf = Vec::new();
                // Read until client sends TCP FIN (half-close).
                if sock.read_to_end(&mut buf).await.is_ok() {
                    tokio::time::sleep(Duration::from_millis(15)).await;
                    let mut reply = b"ACK:".to_vec();
                    reply.extend_from_slice(&buf);
                    let _ = sock.write_all(&reply).await;
                    let _ = sock.shutdown().await;
                }
            });
        }
    });
    addr
}

async fn spawn_udp_echo_server() -> SocketAddr {
    let sock = UdpSocket::bind("127.0.0.1:0").await.expect("bind udp");
    let addr = sock.local_addr().expect("udp addr");
    tokio::spawn(async move {
        let mut buf = vec![0u8; 65_535];
        while let Ok((n, peer)) = sock.recv_from(&mut buf).await {
            let _ = sock.send_to(&buf[..n], peer).await;
        }
    });
    addr
}

fn pool_cfg(pool_id: &str, addr: SocketAddr) -> EdgeUpstreamPoolConfig {
    EdgeUpstreamPoolConfig {
        id: UpstreamPoolId::new(pool_id),
        endpoints: vec![UpstreamEndpoint {
            addr: addr.to_string(),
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
    }
}

fn peer_dto(id: &str, relay_addr: SocketAddr) -> MeshPeerEndpointDto {
    MeshPeerEndpointDto {
        node_id: NodeId::new(id),
        probe_addr: relay_addr.to_string(),
        relay_addr: relay_addr.to_string(),
        region: Some("test".to_owned()),
        relay_fingerprint: None,
        can_relay: true,
    }
}

fn make_cached_site(pool_id: &str) -> EdgeSiteConfig {
    EdgeSiteConfig {
        automatic_https: std::collections::BTreeMap::new(),
        id: SiteId::new("site-mesh"),
        tenant_id: TenantId::new("tenant-mesh"),
        hosts: vec!["cdn.example.com".to_owned()],
        upstream_pool: UpstreamPoolId::new(pool_id),
        origin_shield: None,
        rules: Vec::new(),
        acl: IpAclConfig::default(),
        rate_limit: None,
        url_auth: None,
        cache_policy: CachePolicyConfig {
            enabled: true,
            default_ttl_secs: 60,
            max_object_bytes: 8 * 1024 * 1024,
            ..CachePolicyConfig::default()
        },
        compression: CompressionConfig::default(),
        waf: SiteWafBinding {
            mode: WafMode::Off,
            profile_id: None,
            ..SiteWafBinding::default()
        },
        h3_alt_svc: false,
    }
}

#[allow(clippy::too_many_lines, clippy::similar_names, clippy::type_complexity)]
fn setup_three_pops(
    pool_id: &str,
    origin_a_addr: SocketAddr,
    origin_b_addr: SocketAddr,
    origin_c_addr: SocketAddr,
) -> (
    Arc<MeshEngineState>,
    Arc<MeshEngineState>,
    Arc<MeshEngineState>,
    Arc<UpstreamPoolManager>,
    MeshQuicRelay,
    MeshQuicRelay,
    MeshQuicRelay,
    Arc<ProxyPipeline>,
) {
    let ca = Authority::generate("mesh", Algorithm::P256, OffsetDateTime::now_utc()).unwrap();
    let secret = [0x42u8; 32];

    let up_a = Arc::new(
        UpstreamPoolManager::from_configs(&[pool_cfg(pool_id, origin_a_addr)]).expect("up_a"),
    );
    let up_b = Arc::new(
        UpstreamPoolManager::from_configs(&[pool_cfg(pool_id, origin_b_addr)]).expect("up_b"),
    );
    let up_c = Arc::new(
        UpstreamPoolManager::from_configs(&[pool_cfg(pool_id, origin_c_addr)]).expect("up_c"),
    );

    let eng_a = Arc::new(MeshEngineState::new(
        NodeId::new("pop-a"),
        1,
        secret,
        MeshExecutionMode::Enforce,
        2,
    ));
    let eng_b = Arc::new(MeshEngineState::new(
        NodeId::new("pop-b"),
        1,
        secret,
        MeshExecutionMode::Enforce,
        2,
    ));
    let eng_c = Arc::new(MeshEngineState::new(
        NodeId::new("pop-c"),
        1,
        secret,
        MeshExecutionMode::Enforce,
        2,
    ));

    let relay_a = MeshQuicRelay::bind(
        "127.0.0.1:0".parse().expect("addr"),
        NodeId::new("pop-a"),
        Arc::clone(&eng_a),
        Arc::clone(&up_a),
        &mesh_tls(&ca, "pop-a"),
    )
    .expect("relay_a");
    let relay_b = MeshQuicRelay::bind(
        "127.0.0.1:0".parse().expect("addr"),
        NodeId::new("pop-b"),
        Arc::clone(&eng_b),
        Arc::clone(&up_b),
        &mesh_tls(&ca, "pop-b"),
    )
    .expect("relay_b");
    let relay_c = MeshQuicRelay::bind(
        "127.0.0.1:0".parse().expect("addr"),
        NodeId::new("pop-c"),
        Arc::clone(&eng_c),
        Arc::clone(&up_c),
        &mesh_tls(&ca, "pop-c"),
    )
    .expect("relay_c");

    let peers = vec![
        peer_dto("pop-a", relay_a.local_addr()),
        peer_dto("pop-b", relay_b.local_addr()),
        peer_dto("pop-c", relay_c.local_addr()),
    ];
    eng_a
        .apply_roster(Some(secret), &peers, MeshExecutionMode::Enforce, 2)
        .expect("roster a");
    eng_b
        .apply_roster(Some(secret), &peers, MeshExecutionMode::Enforce, 2)
        .expect("roster b");
    eng_c
        .apply_roster(Some(secret), &peers, MeshExecutionMode::Enforce, 2)
        .expect("roster c");

    let cache_c = Arc::new(
        CacheEngine::open(CacheConfig {
            enabled: true,
            l1_max_bytes: 16 * 1024 * 1024,
            ..CacheConfig::default()
        })
        .expect("cache_c"),
    );
    let pipe_c =
        Arc::new(ProxyPipeline::new(Arc::clone(&up_c), Challenges::default()).with_cache(cache_c));
    pipe_c.reload_sites(SiteTable::from_sites(&[make_cached_site(pool_id)]));
    let terminal_c: Arc<dyn MeshTerminalL7Handler> = pipe_c;
    relay_c.set_terminal_l7_handler(Some(terminal_c));

    up_a.set_mesh_relay(Some(Arc::new(relay_a.clone())));

    let pipe_a = Arc::new(ProxyPipeline::new(Arc::clone(&up_a), Challenges::default()));
    pipe_a.reload_sites(SiteTable::from_sites(&[make_cached_site(pool_id)]));

    (eng_a, eng_b, eng_c, up_a, relay_a, relay_b, relay_c, pipe_a)
}

fn edge_summary(peer: &str, rtt_us: u32) -> DirectedPeerEdgeV1 {
    DirectedPeerEdgeV1 {
        peer: NodeId::new(peer),
        raw_offset_ns: i64::from(rtt_us) * 1_000,
        baseline_offset_ns: i64::from(rtt_us) * 1_000,
        owd_shift_us: 0,
        rtt_4ts_us: rtt_us,
        rtt_floor_us: rtt_us,
        jitter_us: 0,
        loss_q16: 0,
        windlord_q_ema_u16: 0,
        est_bw_kbps: 100_000,
        healthy: true,
        attribution_valid: true,
    }
}

#[allow(clippy::similar_names)]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn e2e_l7_asymmetric_strip_two_hop_cache_fallback_and_loop_guard() {
    let pool_id = "pool-e2e";
    let payload_1mb = Bytes::from(vec![0xABu8; 1024 * 1024]);
    let hits_a = Arc::new(AtomicUsize::new(0));
    let hits_b = Arc::new(AtomicUsize::new(0));
    let hits_c = Arc::new(AtomicUsize::new(0));
    let mesh_hdr_a = Arc::new(AtomicUsize::new(0));
    let mesh_hdr_b = Arc::new(AtomicUsize::new(0));
    let mesh_hdr_c = Arc::new(AtomicUsize::new(0));

    let orig_a = spawn_http_origin(
        "origin-a",
        Arc::clone(&hits_a),
        Arc::clone(&mesh_hdr_a),
        payload_1mb.clone(),
    )
    .await;
    let orig_b = spawn_http_origin(
        "origin-b",
        Arc::clone(&hits_b),
        Arc::clone(&mesh_hdr_b),
        payload_1mb.clone(),
    )
    .await;
    let orig_c = spawn_http_origin(
        "origin-c",
        Arc::clone(&hits_c),
        Arc::clone(&mesh_hdr_c),
        payload_1mb.clone(),
    )
    .await;

    let (eng_a, _eng_b, _eng_c, up_a, relay_a, relay_b, relay_c, pipe_a) =
        setup_three_pops(pool_id, orig_a, orig_b, orig_c);

    // 1. Configure asymmetric topology on pop-a:
    //    - pop-a direct origin has ttfb = 65ms (healthy).
    //    - pop-a -> pop-b forward has 40ms RTT + 5000 Q16 loss (+50ms penalty => Upload via pop-b ~80.5ms > 65ms direct).
    //    - pop-b -> pop-a reverse is clean => Download via pop-b ~30.5ms < 65ms direct.
    //    - pop-b origin healthy (10ms).
    eng_a.update_local_origins(vec![OriginLegEdgeV1 {
        pool_id: UpstreamPoolId::new(pool_id),
        healthy: true,
        ttfb_ewma_us: 65_000,
        rev_goodput_kbps: 10_000,
        error_rate_bps: 0,
        windlord_q_ema_u16: 0,
    }]);
    eng_a.handle_verified_lsa(PopLsaV1 {
        originator: NodeId::new("pop-b"),
        boot_epoch: 1,
        lsa_seq: 1,
        ttl_hops: 4,
        peers: vec![
            DirectedPeerEdgeV1 {
                peer: NodeId::new("pop-a"),
                raw_offset_ns: 20_000_000,
                baseline_offset_ns: 20_000_000,
                owd_shift_us: 0,
                rtt_4ts_us: 40_000,
                rtt_floor_us: 40_000,
                jitter_us: 0,
                loss_q16: 5_000,
                windlord_q_ema_u16: 0,
                est_bw_kbps: 100_000,
                healthy: true,
                attribution_valid: true,
            },
            edge_summary("pop-c", 20_000),
        ],
        origins: vec![OriginLegEdgeV1 {
            pool_id: UpstreamPoolId::new(pool_id),
            healthy: true,
            ttfb_ewma_us: 10_000,
            rev_goodput_kbps: 100_000,
            error_rate_bps: 0,
            windlord_q_ema_u16: 0,
        }],
    });
    let init_table = eng_a.recompute_routes();
    assert!(
        init_table
            .lookup_enforced(
                &UpstreamPoolId::new(pool_id),
                nozdormu_proto::MeshRouteColor::Download
            )
            .is_some_and(|r| r.hops == [NodeId::new("pop-b")]),
        "expected Download to enforce [pop-b]"
    );
    assert!(
        init_table
            .lookup_enforced(
                &UpstreamPoolId::new(pool_id),
                nozdormu_proto::MeshRouteColor::Upload
            )
            .is_none(),
        "expected Upload to stay direct"
    );

    // Verify GET traverses pop-b and strips public x-nozdormu-mesh-* header.
    let get_req = Request::builder()
        .method(Method::GET)
        .uri("/asset")
        .header("host", "cdn.example.com")
        .header("x-nozdormu-mesh-spoof", "evil")
        .body(empty_body())
        .expect("get req");
    let conn_ctx = ConnContext {
        client_addr: "127.0.0.1:40000".parse().expect("c"),
        local_addr: "127.0.0.1:80".parse().expect("l"),
        is_tls: false,
        tls_sni: None,
        protocol: IngressProtocol::Http1,
    };
    let get_resp = pipe_a.handle(get_req, &conn_ctx).await;
    assert_eq!(get_resp.status(), StatusCode::OK);
    let body = get_resp
        .into_body()
        .collect()
        .await
        .expect("get body")
        .to_bytes();
    assert!(
        std::str::from_utf8(&body)
            .expect("utf8")
            .starts_with("origin-b:GET:/asset"),
        "expected GET to relay via pop-b, got {:?}",
        String::from_utf8_lossy(&body)
    );
    assert_eq!(
        mesh_hdr_b.load(Ordering::Relaxed),
        0,
        "public mesh header must be stripped"
    );

    // Verify POST stays direct to origin-a (asymmetric Upload color).
    let post_req = Request::builder()
        .method(Method::POST)
        .uri("/upload")
        .header("host", "cdn.example.com")
        .body(full_body("up"))
        .expect("post req");
    let post_resp = pipe_a.handle(post_req, &conn_ctx).await;
    assert_eq!(post_resp.status(), StatusCode::OK);
    let post_body = post_resp
        .into_body()
        .collect()
        .await
        .expect("post body")
        .to_bytes();
    assert_eq!(
        post_body.as_ref(),
        b"origin-a:POST:/upload",
        "expected POST Upload to stay direct"
    );

    // 2. Two-hop streaming 1 MiB + terminal CacheEngine HIT on pop-c:
    //    Make pop-b unhealthy to origin directly so pop-a routes [pop-b, pop-c].
    eng_a.handle_verified_lsa(PopLsaV1 {
        originator: NodeId::new("pop-b"),
        boot_epoch: 1,
        lsa_seq: 2,
        ttl_hops: 4,
        peers: vec![edge_summary("pop-a", 12_000), edge_summary("pop-c", 12_000)],
        origins: vec![],
    });
    eng_a.handle_verified_lsa(PopLsaV1 {
        originator: NodeId::new("pop-c"),
        boot_epoch: 1,
        lsa_seq: 1,
        ttl_hops: 4,
        peers: vec![edge_summary("pop-b", 12_000)],
        origins: vec![OriginLegEdgeV1 {
            pool_id: UpstreamPoolId::new(pool_id),
            healthy: true,
            ttfb_ewma_us: 5_000,
            rev_goodput_kbps: 100_000,
            error_rate_bps: 0,
            windlord_q_ema_u16: 0,
        }],
    });
    eng_a.update_local_origins(vec![OriginLegEdgeV1 {
        pool_id: UpstreamPoolId::new(pool_id),
        healthy: false,
        ttfb_ewma_us: 250_000,
        rev_goodput_kbps: 1_000,
        error_rate_bps: 5_000,
        windlord_q_ema_u16: 0,
    }]);
    let table = eng_a.recompute_routes();
    let dl_route = table.lookup_enforced(
        &UpstreamPoolId::new(pool_id),
        nozdormu_proto::MeshRouteColor::Download,
    );
    assert_eq!(
        dl_route.map(|r| r.hops.iter().map(NodeId::as_str).collect::<Vec<_>>()),
        Some(vec!["pop-b", "pop-c"]),
        "expected 2-hop route pop-a -> pop-b -> pop-c"
    );

    let hits_c_before = hits_c.load(Ordering::Relaxed);
    let r1 = up_a
        .send_request_with_host(
            &UpstreamPoolId::new(pool_id),
            "cdn.example.com",
            Request::builder()
                .method(Method::GET)
                .uri("/1mb")
                .header("host", "cdn.example.com")
                .body(empty_body())
                .expect("r1"),
            SendOptions::default(),
        )
        .await
        .expect("r1 send");
    assert_eq!(r1.response.status(), StatusCode::OK);
    let b1 = r1
        .response
        .into_body()
        .collect()
        .await
        .expect("b1")
        .to_bytes();
    assert_eq!(b1.len(), 1024 * 1024);
    assert_eq!(b1, payload_1mb);
    assert_eq!(hits_c.load(Ordering::Relaxed), hits_c_before + 1);

    // Second request through pop-a -> pop-b -> pop-c must hit pop-c's L1 CacheEngine!
    let r2 = up_a
        .send_request_with_host(
            &UpstreamPoolId::new(pool_id),
            "cdn.example.com",
            Request::builder()
                .method(Method::GET)
                .uri("/1mb")
                .header("host", "cdn.example.com")
                .body(empty_body())
                .expect("r2"),
            SendOptions::default(),
        )
        .await
        .expect("r2 send");
    assert_eq!(r2.response.status(), StatusCode::OK);
    assert_eq!(
        r2.response
            .headers()
            .get(X_CACHE_HEADER)
            .and_then(|v| v.to_str().ok()),
        Some("HIT"),
        "terminal exit pop-c must serve L1 cache HIT"
    );
    let b2 = r2
        .response
        .into_body()
        .collect()
        .await
        .expect("b2")
        .to_bytes();
    assert_eq!(b2, payload_1mb);
    assert_eq!(hits_c.load(Ordering::Relaxed), hits_c_before + 1);

    // 3. Loop guard rejection: send crafted cyclic header containing pop-b in visited.
    let loop_hdr = L7RelayRequestHeaderV1 {
        pool_id: pool_id.to_owned(),
        host: "cdn.example.com".to_owned(),
        method: "GET".to_owned(),
        uri: "/loop".to_owned(),
        headers: vec![],
        remaining_hops: vec![],
        hop_budget: 2,
        visited: vec!["pop-b".to_owned(), "pop-a".to_owned()],
        force_h1: false,
    };
    let loop_resp = relay_a
        .send_l7_raw_header(relay_b.local_addr(), &loop_hdr)
        .await
        .expect("loop resp");
    assert_eq!(loop_resp.status, StatusCode::LOOP_DETECTED.as_u16());
    assert!(relay_b.loop_rejections() >= 1);

    // 4. Relay kill seamless pre-send fallback: kill pop-b while pop-a still enforces [pop-b, pop-c].
    relay_b.shutdown().await;
    tokio::time::sleep(Duration::from_millis(50)).await;
    let hits_a_before = hits_a.load(Ordering::Relaxed);
    let fb_resp = up_a
        .send_request_with_host(
            &UpstreamPoolId::new(pool_id),
            "cdn.example.com",
            Request::builder()
                .method(Method::POST)
                .uri("/fallback")
                .header("host", "cdn.example.com")
                .body(full_body("hello"))
                .expect("fb"),
            SendOptions::default(),
        )
        .await
        .expect("fallback must succeed direct");
    assert_eq!(fb_resp.response.status(), StatusCode::OK);
    let fb_body = fb_resp
        .response
        .into_body()
        .collect()
        .await
        .expect("fb body")
        .to_bytes();
    assert_eq!(fb_body.as_ref(), b"origin-a:POST:/fallback");
    assert_eq!(hits_a.load(Ordering::Relaxed), hits_a_before + 1);
    assert_eq!(mesh_hdr_a.load(Ordering::Relaxed), 0);

    relay_a.shutdown().await;
    relay_c.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn e2e_l4_tcp_half_close_and_udp_datagram_fallback_cleanup() {
    let tcp_origin = spawn_tcp_half_close_server().await;
    let udp_origin = spawn_udp_echo_server().await;
    let dummy_http = spawn_http_origin(
        "unused",
        Arc::new(AtomicUsize::new(0)),
        Arc::new(AtomicUsize::new(0)),
        Bytes::new(),
    )
    .await;

    let pool_tcp = "pool-l4-tcp";
    let pool_udp = "pool-l4-udp";
    let ca = Authority::generate("mesh", Algorithm::P256, OffsetDateTime::now_utc()).unwrap();
    let secret = [0x99u8; 32];

    let up_a = Arc::new(
        UpstreamPoolManager::from_configs(&[
            pool_cfg(pool_tcp, dummy_http),
            pool_cfg(pool_udp, dummy_http),
        ])
        .expect("up_a"),
    );
    let up_b = Arc::new(
        UpstreamPoolManager::from_configs(&[
            pool_cfg(pool_tcp, tcp_origin),
            pool_cfg(pool_udp, udp_origin),
        ])
        .expect("up_b"),
    );
    let eng_a = Arc::new(MeshEngineState::new(
        NodeId::new("pop-a"),
        1,
        secret,
        MeshExecutionMode::Enforce,
        2,
    ));
    let eng_b = Arc::new(MeshEngineState::new(
        NodeId::new("pop-b"),
        1,
        secret,
        MeshExecutionMode::Enforce,
        2,
    ));

    let relay_a = MeshQuicRelay::bind(
        "127.0.0.1:0".parse().expect("a"),
        NodeId::new("pop-a"),
        Arc::clone(&eng_a),
        Arc::clone(&up_a),
        &mesh_tls(&ca, "pop-a"),
    )
    .expect("relay_a");
    let relay_b = MeshQuicRelay::bind(
        "127.0.0.1:0".parse().expect("b"),
        NodeId::new("pop-b"),
        Arc::clone(&eng_b),
        Arc::clone(&up_b),
        &mesh_tls(&ca, "pop-b"),
    )
    .expect("relay_b");

    let peers = vec![
        peer_dto("pop-a", relay_a.local_addr()),
        peer_dto("pop-b", relay_b.local_addr()),
    ];
    eng_a
        .apply_roster(Some(secret), &peers, MeshExecutionMode::Enforce, 2)
        .expect("roster a");
    eng_b
        .apply_roster(Some(secret), &peers, MeshExecutionMode::Enforce, 2)
        .expect("roster b");
    up_a.set_mesh_relay(Some(Arc::new(relay_a.clone())));

    // Enforce pop-a -> pop-b for both L4 pools.
    eng_a.update_local_origins(vec![
        OriginLegEdgeV1 {
            pool_id: UpstreamPoolId::new(pool_tcp),
            healthy: false,
            ttfb_ewma_us: 200_000,
            rev_goodput_kbps: 1_000,
            error_rate_bps: 10_000,
            windlord_q_ema_u16: 0,
        },
        OriginLegEdgeV1 {
            pool_id: UpstreamPoolId::new(pool_udp),
            healthy: false,
            ttfb_ewma_us: 200_000,
            rev_goodput_kbps: 1_000,
            error_rate_bps: 10_000,
            windlord_q_ema_u16: 0,
        },
    ]);
    eng_a.handle_verified_lsa(PopLsaV1 {
        originator: NodeId::new("pop-b"),
        boot_epoch: 1,
        lsa_seq: 1,
        ttl_hops: 4,
        peers: vec![edge_summary("pop-a", 10_000)],
        origins: vec![
            OriginLegEdgeV1 {
                pool_id: UpstreamPoolId::new(pool_tcp),
                healthy: true,
                ttfb_ewma_us: 5_000,
                rev_goodput_kbps: 100_000,
                error_rate_bps: 0,
                windlord_q_ema_u16: 0,
            },
            OriginLegEdgeV1 {
                pool_id: UpstreamPoolId::new(pool_udp),
                healthy: true,
                ttfb_ewma_us: 5_000,
                rev_goodput_kbps: 100_000,
                error_rate_bps: 0,
                windlord_q_ema_u16: 0,
            },
        ],
    });
    eng_a.recompute_routes();

    // L4 TCP half-close integrity
    let (mut stream, _) = up_a
        .dial_l4_stream(
            &UpstreamPoolId::new(pool_tcp),
            "k1",
            Some(Duration::from_secs(2)),
        )
        .await
        .expect("dial l4 tcp");
    assert!(
        matches!(stream, MeshL4Stream::Relayed(_)),
        "expected relayed L4 TCP stream"
    );
    stream
        .write_all(b"half-close-payload")
        .await
        .expect("write");
    stream.shutdown().await.expect("shutdown write-half");
    let mut reply = Vec::new();
    stream
        .read_to_end(&mut reply)
        .await
        .expect("read after half-close");
    assert_eq!(reply, b"ACK:half-close-payload");

    // L4 UDP small RFC 9221 datagram + oversized 4096 B stream fallback + cleanup on drop
    let sock = up_a
        .bind_l4_udp_socket(&UpstreamPoolId::new(pool_udp), "u1")
        .await
        .expect("bind l4 udp");
    assert!(
        matches!(sock, MeshUdpSocket::Relayed(_)),
        "expected relayed L4 UDP socket"
    );

    let small = vec![0x5Au8; 64];
    sock.send(&small).await.expect("send small");
    let mut rbuf = vec![0u8; 8192];
    let n = tokio::time::timeout(Duration::from_secs(2), sock.recv(&mut rbuf))
        .await
        .expect("small recv timeout")
        .expect("small recv");
    assert_eq!(&rbuf[..n], small.as_slice());

    let large = vec![0xC3u8; 4096];
    sock.send(&large).await.expect("send large");
    let n2 = tokio::time::timeout(Duration::from_secs(2), sock.recv(&mut rbuf))
        .await
        .expect("large recv timeout")
        .expect("large recv");
    assert_eq!(&rbuf[..n2], large.as_slice());

    assert_eq!(relay_a.active_udp_flows(), 1);
    drop(sock);
    tokio::time::sleep(Duration::from_millis(80)).await;
    assert_eq!(
        relay_a.active_udp_flows(),
        0,
        "local UDP flow leaked on drop"
    );
    assert_eq!(
        relay_b.active_udp_flows(),
        0,
        "remote UDP flow leaked on drop"
    );

    relay_a.shutdown().await;
    relay_b.shutdown().await;
}

#[tokio::test]
async fn e2e_quic_binds_both_tls_roles_to_the_live_roster_and_rotates_keys() {
    let ca = Authority::generate("mesh", Algorithm::P256, OffsetDateTime::now_utc()).unwrap();
    let bind = |id: &str, tls: &MeshRelayTlsConfig| {
        let engine = Arc::new(MeshEngineState::new(
            NodeId::new(id),
            1,
            [13; 32],
            MeshExecutionMode::Enforce,
            2,
        ));
        MeshQuicRelay::bind(
            "127.0.0.1:0".parse().unwrap(),
            NodeId::new(id),
            engine.clone(),
            Arc::new(UpstreamPoolManager::new()),
            tls,
        )
        .map(|relay| (engine, relay))
    };
    let tls_a = mesh_tls(&ca, "a");
    let tls_b = mesh_tls(&ca, "b");
    assert!(bind("a", &tls_b).is_err());
    let (engine_a, a) = bind("a", &tls_a).unwrap();
    let (engine_b, b) = bind("b", &tls_b).unwrap();
    let mut peer_a = peer_dto("a", a.local_addr());
    let mut peer_b = peer_dto("b", b.local_addr());
    peer_a.relay_fingerprint = Some(a.certificate().fingerprint);
    peer_b.relay_fingerprint = Some(b.certificate().fingerprint);
    let apply = |engine: &MeshEngineState, roster: &[MeshPeerEndpointDto]| {
        engine
            .apply_roster(None, roster, MeshExecutionMode::Enforce, 2)
            .unwrap();
    };
    let send = |from: &MeshQuicRelay, to: &MeshQuicRelay, last: &str| {
        let relay = from.clone();
        let addr = to.local_addr();
        let header = L7RelayRequestHeaderV1 {
            pool_id: "missing".into(),
            host: "unit.test".into(),
            method: "GET".into(),
            uri: "/".into(),
            headers: vec![],
            remaining_hops: vec![],
            hop_budget: 2,
            visited: vec![last.to_owned()],
            force_h1: false,
        };
        async move {
            tokio::time::timeout(
                Duration::from_secs(3),
                relay.send_l7_raw_header(addr, &header),
            )
            .await
            .unwrap()
            .map(|response| response.status)
        }
    };
    apply(&engine_a, std::slice::from_ref(&peer_b));
    assert!(send(&a, &b, "a").await.is_err());
    apply(&engine_b, std::slice::from_ref(&peer_a));
    assert_eq!(send(&a, &b, "unknown").await.unwrap(), 403);
    assert_eq!(b.total_l7_relayed(), 0);
    assert_eq!(send(&a, &b, "a").await.unwrap(), 502);
    assert_eq!(send(&b, &a, "b").await.unwrap(), 502);
    let mut next = mesh_tls(&ca, "b");
    let bad = MeshRelayTlsConfig {
        key_pem: tls_a.key_pem.clone(),
        ..next.clone()
    };
    assert!(b.reload_tls(&bad).is_err());
    assert!(b.reload_tls(&tls_a).is_err());
    assert_eq!(Some(b.certificate().fingerprint), peer_b.relay_fingerprint);
    assert_eq!(send(&a, &b, "a").await.unwrap(), 502);
    next.pqc_strict = true;
    b.reload_tls(&next).unwrap();
    assert_ne!(Some(b.certificate().fingerprint), peer_b.relay_fingerprint);
    assert!(send(&a, &b, "a").await.is_err());
    assert!(send(&b, &a, "b").await.is_err());
    peer_b.relay_fingerprint = Some(b.certificate().fingerprint);
    apply(&engine_a, std::slice::from_ref(&peer_b));
    assert_eq!(send(&a, &b, "a").await.unwrap(), 502);
    assert_eq!(send(&b, &a, "b").await.unwrap(), 502);
    let mut alias = peer_b.clone();
    alias.node_id = NodeId::new("other");
    apply(&engine_a, &[alias]);
    assert!(send(&a, &b, "a").await.is_err());
    apply(&engine_a, &[peer_b]);
    assert_eq!(send(&a, &b, "a").await.unwrap(), 502);
    let before = b.total_l7_relayed();
    apply(&engine_b, &[]);
    assert!(send(&a, &b, "a").await.is_err());
    assert_eq!(b.total_l7_relayed(), before);
    a.shutdown().await;
    b.shutdown().await;
}
