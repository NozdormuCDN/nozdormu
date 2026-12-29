//! Multi-container Linux kernel `tc qdisc netem` asymmetric 3-PoP cross-continent WAN benchmark.
//!
//! Skips cleanly unless `NOZDORMU_WAN_ROLE` is set (`origin`, `relay`, or `entry`).
//! Invoked by `run_wan_netem_bench.sh` inside 4 ephemeral Docker containers with `CAP_NET_ADMIN`
//! (zero host root changes).

#![allow(
    clippy::expect_used,
    clippy::unwrap_used,
    clippy::too_many_lines,
    clippy::similar_names,
    clippy::disallowed_methods,
    clippy::print_stdout,
    clippy::print_stderr,
    clippy::cast_precision_loss,
    clippy::cast_possible_truncation,
    clippy::cast_sign_loss,
    clippy::useless_conversion
)]

use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

use bytes::Bytes;
use http::{Method, Request, Response, StatusCode};
use http_body_util::{BodyExt as _, Full};
use hyper::service::service_fn;
use hyper_util::rt::{TokioExecutor, TokioIo};
use hyper_util::server::conn::auto;
use nozdormu_edge_upstream::{
    MeshL4Stream, MeshUdpSocket, SendOptions, UpstreamPoolManager, empty_body, full_body,
};
use nozdormu_mesh_te::{
    MeshEngineState, MeshQuicRelay, MeshRelayTlsConfig, OriginLegEdgeV1, spawn_mesh_probe_runtime,
};
use nozdormu_proto::{
    EdgeUpstreamPoolConfig, HealthCheckConfig, LbPolicy, MeshExecutionMode, MeshPeerEndpointDto,
    MeshRouteColor, NodeId, UpstreamEndpoint, UpstreamPoolId,
};
use rcgen::{
    BasicConstraints, CertificateParams, CertifiedIssuer, DistinguishedName,
    ExtendedKeyUsagePurpose, IsCa, KeyPair, KeyUsagePurpose,
};
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
use tokio::net::{TcpListener, UdpSocket};
use zeroize::Zeroizing;

const ORIGIN_IP: &str = "172.31.240.10";
const TYO_IP: &str = "172.31.240.11";
const SJC_IP: &str = "172.31.240.12";
const FRA_IP: &str = "172.31.240.13";

const HTTP_PORT: u16 = 18080;
const TCP_PORT: u16 = 18081;
const UDP_PORT: u16 = 18082;
const PROBE_PORT: u16 = 19450;
const RELAY_PORT: u16 = 19451;
const ASSET_BYTES: usize = 4 * 1024 * 1024;
const UPLOAD_BYTES: usize = 1024 * 1024;
const SHARED_SECRET: [u8; 32] = [0xA7u8; 32];

fn make_deterministic_payload(len: usize) -> Bytes {
    let buf: Vec<u8> = (0..len)
        .map(|i| u8::try_from((i.wrapping_mul(31) ^ (i >> 8)) & 0xFF).unwrap_or(0))
        .collect();
    Bytes::from(buf)
}

fn load_tls_from_env() -> MeshRelayTlsConfig {
    if let (Ok(ca), Ok(cert), Ok(key)) = (
        std::env::var("NOZDORMU_WAN_CA_PEM"),
        std::env::var("NOZDORMU_WAN_CERT_PEM"),
        std::env::var("NOZDORMU_WAN_KEY_PEM"),
    ) {
        return MeshRelayTlsConfig {
            ca_pem: std::fs::read_to_string(ca).expect("read ca"),
            cert_pem: std::fs::read_to_string(cert).expect("read cert"),
            key_pem: Zeroizing::new(std::fs::read_to_string(key).expect("read key")),
            server_name: Some("nozdormu-mesh.internal".to_owned()),
            pqc_strict: false,
        };
    }
    let mut ca_params = CertificateParams::new(Vec::<String>::new()).unwrap();
    ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    ca_params.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
    ca_params.distinguished_name = DistinguishedName::new();
    let ca_key = KeyPair::generate().unwrap();
    let ca_issuer = CertifiedIssuer::self_signed(ca_params, ca_key).unwrap();
    let mut leaf = CertificateParams::new(vec!["nozdormu-mesh.internal".to_owned()]).unwrap();
    leaf.key_usages = vec![KeyUsagePurpose::DigitalSignature];
    leaf.extended_key_usages = vec![
        ExtendedKeyUsagePurpose::ServerAuth,
        ExtendedKeyUsagePurpose::ClientAuth,
    ];
    let leaf_key = KeyPair::generate().unwrap();
    let leaf_cert = leaf.signed_by(&leaf_key, &ca_issuer).unwrap();
    MeshRelayTlsConfig {
        ca_pem: ca_issuer.pem(),
        cert_pem: leaf_cert.pem(),
        key_pem: Zeroizing::new(leaf_key.serialize_pem()),
        server_name: Some("nozdormu-mesh.internal".to_owned()),
        pqc_strict: false,
    }
}

fn pool_cfg(pool_id: &str, addr: &str) -> EdgeUpstreamPoolConfig {
    EdgeUpstreamPoolConfig {
        id: UpstreamPoolId::new(pool_id),
        endpoints: vec![UpstreamEndpoint {
            addr: addr.to_owned(),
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

fn full_roster() -> Vec<MeshPeerEndpointDto> {
    vec![
        MeshPeerEndpointDto {
            node_id: NodeId::new("pop-tyo"),
            probe_addr: format!("{TYO_IP}:{PROBE_PORT}"),
            relay_addr: format!("{TYO_IP}:{RELAY_PORT}"),
            region: Some("ap-northeast".to_owned()),
            relay_fingerprint: None,
            can_relay: true,
        },
        MeshPeerEndpointDto {
            node_id: NodeId::new("pop-sjc"),
            probe_addr: format!("{SJC_IP}:{PROBE_PORT}"),
            relay_addr: format!("{SJC_IP}:{RELAY_PORT}"),
            region: Some("us-west".to_owned()),
            relay_fingerprint: None,
            can_relay: true,
        },
        MeshPeerEndpointDto {
            node_id: NodeId::new("pop-fra"),
            probe_addr: format!("{FRA_IP}:{PROBE_PORT}"),
            relay_addr: format!("{FRA_IP}:{RELAY_PORT}"),
            region: Some("eu-central".to_owned()),
            relay_fingerprint: None,
            can_relay: true,
        },
    ]
}

async fn run_origin_role() {
    let payload = make_deterministic_payload(ASSET_BYTES);
    let http_addr: SocketAddr = format!("0.0.0.0:{HTTP_PORT}").parse().unwrap();
    let tcp_addr: SocketAddr = format!("0.0.0.0:{TCP_PORT}").parse().unwrap();
    let udp_addr: SocketAddr = format!("0.0.0.0:{UDP_PORT}").parse().unwrap();

    let tcp_listener = TcpListener::bind(tcp_addr).await.unwrap();
    tokio::spawn(async move {
        while let Ok((mut sock, _)) = tcp_listener.accept().await {
            tokio::spawn(async move {
                let mut buf = Vec::new();
                if sock.read_to_end(&mut buf).await.is_ok() {
                    let mut reply = format!("LEN:{}:", buf.len()).into_bytes();
                    reply.extend_from_slice(&buf[..buf.len().min(64)]);
                    let _ = sock.write_all(&reply).await;
                    let _ = sock.shutdown().await;
                }
            });
        }
    });

    let udp_sock = UdpSocket::bind(udp_addr).await.unwrap();
    tokio::spawn(async move {
        let mut buf = vec![0u8; 65_535];
        while let Ok((n, peer)) = udp_sock.recv_from(&mut buf).await {
            let _ = udp_sock.send_to(&buf[..n], peer).await;
        }
    });

    let listener = TcpListener::bind(http_addr).await.unwrap();
    eprintln!("wan-origin ready on {http_addr}, {tcp_addr}, {udp_addr}");
    let server = auto::Builder::new(TokioExecutor::new());
    while let Ok((stream, _)) = listener.accept().await {
        let payload = payload.clone();
        let server = server.clone();
        tokio::spawn(async move {
            let svc = service_fn(move |req: Request<hyper::body::Incoming>| {
                let payload = payload.clone();
                async move {
                    let path = req.uri().path().to_owned();
                    if path == "/4mb-asset" {
                        return Ok::<_, std::convert::Infallible>(
                            Response::builder()
                                .status(StatusCode::OK)
                                .header("content-length", payload.len())
                                .body(Full::new(payload))
                                .unwrap(),
                        );
                    }
                    let body = req.into_body().collect().await.unwrap().to_bytes();
                    Ok::<_, std::convert::Infallible>(
                        Response::builder()
                            .status(StatusCode::OK)
                            .header("x-received-bytes", body.len())
                            .body(Full::new(Bytes::from(format!("ok:{}", body.len()))))
                            .unwrap(),
                    )
                }
            });
            let _ = server.serve_connection(TokioIo::new(stream), svc).await;
        });
    }
}

async fn run_relay_role(node_name: String) {
    let tls = load_tls_from_env();
    let upstreams = Arc::new(
        UpstreamPoolManager::from_configs(&[
            pool_cfg("pool-http", &format!("{ORIGIN_IP}:{HTTP_PORT}")),
            pool_cfg("pool-tcp", &format!("{ORIGIN_IP}:{TCP_PORT}")),
            pool_cfg("pool-udp", &format!("{ORIGIN_IP}:{UDP_PORT}")),
        ])
        .unwrap(),
    );
    let engine = Arc::new(MeshEngineState::new(
        NodeId::new(node_name.clone()),
        1,
        SHARED_SECRET,
        MeshExecutionMode::Observe,
        2,
    ));
    let goodput_http = Arc::new(AtomicU64::new(0));
    let ttfb_http_us = Arc::new(AtomicU64::new(100_000));
    let g_cb = Arc::clone(&goodput_http);
    let t_cb = Arc::clone(&ttfb_http_us);
    engine.set_origin_legs_callback(Arc::new(move || {
        let g = u32::try_from(g_cb.load(Ordering::Relaxed)).unwrap_or(0);
        let t = u32::try_from(t_cb.load(Ordering::Relaxed)).unwrap_or(100_000);
        vec![
            OriginLegEdgeV1 {
                pool_id: UpstreamPoolId::new("pool-http"),
                healthy: true,
                ttfb_ewma_us: t,
                rev_goodput_kbps: g,
                error_rate_bps: 0,
                windlord_q_ema_u16: 0,
            },
            OriginLegEdgeV1 {
                pool_id: UpstreamPoolId::new("pool-tcp"),
                healthy: true,
                ttfb_ewma_us: t,
                rev_goodput_kbps: g,
                error_rate_bps: 0,
                windlord_q_ema_u16: 0,
            },
            OriginLegEdgeV1 {
                pool_id: UpstreamPoolId::new("pool-udp"),
                healthy: true,
                ttfb_ewma_us: t,
                rev_goodput_kbps: g,
                error_rate_bps: 0,
                windlord_q_ema_u16: 0,
            },
        ]
    }));

    let _probe = spawn_mesh_probe_runtime(
        Arc::clone(&engine),
        format!("0.0.0.0:{PROBE_PORT}").parse().unwrap(),
    )
    .await
    .unwrap();
    let _relay = MeshQuicRelay::bind(
        format!("0.0.0.0:{RELAY_PORT}").parse().unwrap(),
        NodeId::new(node_name.clone()),
        Arc::clone(&engine),
        Arc::clone(&upstreams),
        &tls,
    )
    .unwrap();
    engine
        .apply_roster(
            Some(SHARED_SECRET),
            &full_roster(),
            MeshExecutionMode::Observe,
            2,
        )
        .unwrap();

    // Warm up keep-alive TCP connection so TTFB reflects steady-state HTTP RTT (no SYN RTT).
    let warmup = upstreams
        .send_request_with_host_direct(
            &UpstreamPoolId::new("pool-http"),
            "origin",
            Request::builder()
                .method(Method::GET)
                .uri("/ping")
                .body(empty_body())
                .unwrap(),
            SendOptions::default(),
        )
        .await
        .unwrap();
    let _ = warmup.response.into_body().collect().await;

    // Measure warm-up origin TTFB and reverse goodput directly over this PoP's link.
    let start = Instant::now();
    let resp = upstreams
        .send_request_with_host_direct(
            &UpstreamPoolId::new("pool-http"),
            "origin",
            Request::builder()
                .method(Method::GET)
                .uri("/4mb-asset")
                .body(empty_body())
                .unwrap(),
            SendOptions::default(),
        )
        .await
        .unwrap();
    let ttfb = u64::try_from(start.elapsed().as_micros()).unwrap_or(100_000);
    let body = resp
        .response
        .into_body()
        .collect()
        .await
        .unwrap()
        .to_bytes();
    let total_ms = start.elapsed().as_secs_f64().max(0.001) * 1000.0;
    let kbps = u64::try_from(
        ((body.len() as f64 * 8.0) / total_ms)
            .round()
            .clamp(1.0, 10_000_000.0) as u64,
    )
    .unwrap_or(100_000);
    ttfb_http_us.store(ttfb, Ordering::Relaxed);
    goodput_http.store(kbps, Ordering::Relaxed);
    engine.recompute_routes();
    eprintln!("{node_name} ready: origin_ttfb_us={ttfb} rev_goodput_kbps={kbps}");

    loop {
        tokio::time::sleep(Duration::from_secs(60)).await;
    }
}

async fn run_entry_role() {
    let tls = load_tls_from_env();
    let expected_payload = make_deterministic_payload(ASSET_BYTES);
    let upstreams = Arc::new(
        UpstreamPoolManager::from_configs(&[
            pool_cfg("pool-http", &format!("{ORIGIN_IP}:{HTTP_PORT}")),
            pool_cfg("pool-tcp", &format!("{ORIGIN_IP}:{TCP_PORT}")),
            pool_cfg("pool-udp", &format!("{ORIGIN_IP}:{UDP_PORT}")),
        ])
        .unwrap(),
    );
    let engine = Arc::new(MeshEngineState::new(
        NodeId::new("pop-tyo"),
        1,
        SHARED_SECRET,
        MeshExecutionMode::Observe,
        2,
    ));
    let goodput_http = Arc::new(AtomicU64::new(0));
    let ttfb_http_us = Arc::new(AtomicU64::new(130_000));
    let g_cb = Arc::clone(&goodput_http);
    let t_cb = Arc::clone(&ttfb_http_us);
    engine.set_origin_legs_callback(Arc::new(move || {
        let g = u32::try_from(g_cb.load(Ordering::Relaxed)).unwrap_or(0);
        let t = u32::try_from(t_cb.load(Ordering::Relaxed)).unwrap_or(130_000);
        vec![
            OriginLegEdgeV1 {
                pool_id: UpstreamPoolId::new("pool-http"),
                healthy: true,
                ttfb_ewma_us: t,
                rev_goodput_kbps: g,
                error_rate_bps: 0,
                windlord_q_ema_u16: 0,
            },
            OriginLegEdgeV1 {
                pool_id: UpstreamPoolId::new("pool-tcp"),
                healthy: true,
                ttfb_ewma_us: t,
                rev_goodput_kbps: g,
                error_rate_bps: 0,
                windlord_q_ema_u16: 0,
            },
            OriginLegEdgeV1 {
                pool_id: UpstreamPoolId::new("pool-udp"),
                healthy: true,
                ttfb_ewma_us: t,
                rev_goodput_kbps: g,
                error_rate_bps: 0,
                windlord_q_ema_u16: 0,
            },
        ]
    }));

    let probe = spawn_mesh_probe_runtime(
        Arc::clone(&engine),
        format!("0.0.0.0:{PROBE_PORT}").parse().unwrap(),
    )
    .await
    .unwrap();
    let relay = MeshQuicRelay::bind(
        format!("0.0.0.0:{RELAY_PORT}").parse().unwrap(),
        NodeId::new("pop-tyo"),
        Arc::clone(&engine),
        Arc::clone(&upstreams),
        &tls,
    )
    .unwrap();
    upstreams.set_mesh_relay(Some(Arc::new(relay.clone())));
    engine
        .apply_roster(
            Some(SHARED_SECRET),
            &full_roster(),
            MeshExecutionMode::Observe,
            2,
        )
        .unwrap();

    // Warm up keep-alive TCP connection with 3 pings so a single netem drop cannot inflate TTFB.
    let mut min_ping_ttfb_us = u64::MAX;
    for i in 0..3 {
        let tp = Instant::now();
        let warmup = upstreams
            .send_request_with_host_direct(
                &UpstreamPoolId::new("pool-http"),
                "origin",
                Request::builder()
                    .method(Method::GET)
                    .uri("/ping")
                    .body(empty_body())
                    .unwrap(),
                SendOptions::default(),
            )
            .await
            .unwrap();
        let elapsed_us = u64::try_from(tp.elapsed().as_micros()).unwrap_or(130_000);
        let _ = warmup.response.into_body().collect().await;
        if i > 0 {
            min_ping_ttfb_us = min_ping_ttfb_us.min(elapsed_us);
        }
    }

    // 1. Measure baseline GET /4mb-asset in Observe mode (direct congested reverse path).
    let t0 = Instant::now();
    let direct_resp = upstreams
        .send_request_with_host(
            &UpstreamPoolId::new("pool-http"),
            "origin",
            Request::builder()
                .method(Method::GET)
                .uri("/4mb-asset")
                .body(empty_body())
                .unwrap(),
            SendOptions::default(),
        )
        .await
        .unwrap();
    let direct_ttfb_ms = t0.elapsed().as_secs_f64() * 1000.0;
    let direct_ttfb_us = u64::try_from(t0.elapsed().as_micros()).unwrap_or(130_000);
    let direct_body = direct_resp
        .response
        .into_body()
        .collect()
        .await
        .unwrap()
        .to_bytes();
    let direct_total_ms = t0.elapsed().as_secs_f64() * 1000.0;
    assert_eq!(direct_body, expected_payload, "direct 4 MiB body mismatch");
    let direct_mbps = (direct_body.len() as f64 * 8.0) / (direct_total_ms * 1000.0);
    let direct_kbps = (direct_mbps * 1000.0).round().max(1.0) as u64;
    eprintln!(
        "pop-tyo direct baseline (Observe): ttfb={direct_ttfb_ms:.1}ms total={direct_total_ms:.1}ms goodput={direct_mbps:.2}Mbps"
    );
    ttfb_http_us.store(min_ping_ttfb_us.min(direct_ttfb_us), Ordering::Relaxed);
    goodput_http.store(direct_kbps, Ordering::Relaxed);

    // Wait for probes + LSAs from pop-sjc / pop-fra to settle.
    tokio::time::sleep(Duration::from_millis(1800)).await;

    // 2. Flip to Enforce and measure convergence latency.
    let conv_start = Instant::now();
    engine.set_mode(MeshExecutionMode::Enforce);
    let mut dl_hops = Vec::new();
    let mut ul_hops = Vec::new();
    while conv_start.elapsed() < Duration::from_secs(3) {
        let rt = engine.recompute_routes();
        if let Some(dl) =
            rt.lookup_enforced(&UpstreamPoolId::new("pool-http"), MeshRouteColor::Download)
        {
            dl_hops = dl.hops.iter().map(|n| n.as_str().to_owned()).collect();
            ul_hops = rt
                .lookup_enforced(&UpstreamPoolId::new("pool-http"), MeshRouteColor::Upload)
                .map(|r| r.hops.iter().map(|n| n.as_str().to_owned()).collect())
                .unwrap_or_default();
            break;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    let convergence_ms = conv_start.elapsed().as_secs_f64() * 1000.0;
    let sim_table = engine.route_table();
    eprintln!(
        "pop-tyo Enforce converged={convergence_ms:.1}ms dl_hops={dl_hops:?} ul_hops={ul_hops:?} sim_dl={:?} sim_ul={:?} saved_us={}",
        sim_table.lookup_simulated(&UpstreamPoolId::new("pool-http"), MeshRouteColor::Download),
        sim_table.lookup_simulated(&UpstreamPoolId::new("pool-http"), MeshRouteColor::Upload),
        sim_table.simulated_saved_us
    );
    assert!(
        !dl_hops.is_empty(),
        "expected Download to enforce relay path via pop-sjc/pop-fra: {}",
        engine.debug_state_summary()
    );
    assert!(
        ul_hops.is_empty(),
        "expected Upload (POST) to stay direct, got {ul_hops:?}: {}",
        engine.debug_state_summary()
    );

    // 3. Measure enforced GET /4mb-asset via windlord QUIC relay.
    let relayed_before = relay.total_l7_relayed();
    let t1 = Instant::now();
    let rel_resp = upstreams
        .send_request_with_host(
            &UpstreamPoolId::new("pool-http"),
            "origin",
            Request::builder()
                .method(Method::GET)
                .uri("/4mb-asset")
                .body(empty_body())
                .unwrap(),
            SendOptions::default(),
        )
        .await
        .unwrap();
    let rel_ttfb_ms = t1.elapsed().as_secs_f64() * 1000.0;
    let rel_body = rel_resp
        .response
        .into_body()
        .collect()
        .await
        .unwrap()
        .to_bytes();
    let rel_total_ms = t1.elapsed().as_secs_f64() * 1000.0;
    assert_eq!(rel_body, expected_payload, "relayed 4 MiB body mismatch");
    assert_eq!(relay.total_l7_relayed(), relayed_before + 1);
    let rel_mbps = (rel_body.len() as f64 * 8.0) / (rel_total_ms * 1000.0);

    // 4. Verify POST /1mb-upload stays direct (relay counter does not increment).
    let upload_payload = make_deterministic_payload(UPLOAD_BYTES);
    let post_before = relay.total_l7_relayed();
    let t_post = Instant::now();
    let post_resp = upstreams
        .send_request_with_host(
            &UpstreamPoolId::new("pool-http"),
            "origin",
            Request::builder()
                .method(Method::POST)
                .uri("/1mb-upload")
                .body(full_body(upload_payload))
                .unwrap(),
            SendOptions::default(),
        )
        .await
        .unwrap();
    let post_total_ms = t_post.elapsed().as_secs_f64() * 1000.0;
    assert_eq!(post_resp.response.status(), StatusCode::OK);
    let post_body = post_resp
        .response
        .into_body()
        .collect()
        .await
        .unwrap()
        .to_bytes();
    assert_eq!(post_body.as_ref(), format!("ok:{UPLOAD_BYTES}").as_bytes());
    assert_eq!(
        relay.total_l7_relayed(),
        post_before,
        "POST /1mb-upload must stay direct"
    );

    // 5. L4 TCP (256 KiB + half-close) integrity.
    let tcp_payload = make_deterministic_payload(256 * 1024);
    let (mut tcp_stream, _) = upstreams
        .dial_l4_stream(
            &UpstreamPoolId::new("pool-tcp"),
            "wan-tcp",
            Some(Duration::from_secs(5)),
        )
        .await
        .unwrap();
    let tcp_is_relayed = matches!(tcp_stream, MeshL4Stream::Relayed(_));
    tcp_stream.write_all(&tcp_payload).await.unwrap();
    tcp_stream.shutdown().await.unwrap();
    let mut tcp_reply = Vec::new();
    tcp_stream.read_to_end(&mut tcp_reply).await.unwrap();
    let mut expected_tcp = format!("LEN:{}:", tcp_payload.len()).into_bytes();
    expected_tcp.extend_from_slice(&tcp_payload[..64]);
    assert_eq!(tcp_reply, expected_tcp, "L4 TCP half-close mismatch");

    // 6. L4 UDP (50 datagrams + 4096 B oversized fallback) integrity.
    let udp_sock = upstreams
        .bind_l4_udp_socket(&UpstreamPoolId::new("pool-udp"), "wan-udp")
        .await
        .unwrap();
    let udp_is_relayed = matches!(udp_sock, MeshUdpSocket::Relayed(_));
    let mut rbuf = vec![0u8; 8192];
    for i in 0u8..50 {
        let pkt = vec![i; 128];
        udp_sock.send(&pkt).await.unwrap();
        let n = tokio::time::timeout(Duration::from_secs(3), udp_sock.recv(&mut rbuf))
            .await
            .expect("udp recv timeout")
            .expect("udp recv");
        assert_eq!(&rbuf[..n], pkt.as_slice());
    }
    let big = vec![0xD5u8; 4096];
    udp_sock.send(&big).await.unwrap();
    let nb = tokio::time::timeout(Duration::from_secs(3), udp_sock.recv(&mut rbuf))
        .await
        .expect("big udp recv timeout")
        .expect("big udp recv");
    assert_eq!(&rbuf[..nb], big.as_slice());
    drop(udp_sock);

    let summary = serde_json::json!({
        "convergence_ms": convergence_ms,
        "download_hops": dl_hops,
        "upload_hops": ul_hops,
        "direct_4mb_ttfb_ms": direct_ttfb_ms,
        "direct_4mb_total_ms": direct_total_ms,
        "direct_4mb_goodput_mbps": direct_mbps,
        "relayed_4mb_ttfb_ms": rel_ttfb_ms,
        "relayed_4mb_total_ms": rel_total_ms,
        "relayed_4mb_goodput_mbps": rel_mbps,
        "speedup_factor": rel_mbps / direct_mbps.max(0.001),
        "post_1mb_direct_ms": post_total_ms,
        "l4_tcp_relayed": tcp_is_relayed,
        "l4_udp_relayed": udp_is_relayed,
        "udp_packets_verified": 51,
    });
    println!("WAN_NETEM_BENCH_RESULT={summary}");
    assert!(
        rel_mbps > direct_mbps * 1.5,
        "expected relayed goodput ({rel_mbps:.2} Mbps) to substantially beat direct ({direct_mbps:.2} Mbps)"
    );

    relay.shutdown().await;
    probe.shutdown().await;
}

#[tokio::main(flavor = "multi_thread", worker_threads = 4)]
#[test]
async fn netns_wan_asymmetric_bench() {
    let Ok(role) = std::env::var("NOZDORMU_WAN_ROLE") else {
        eprintln!("skipping netns_wan_asymmetric_bench (set NOZDORMU_WAN_ROLE to run)");
        return;
    };
    match role.as_str() {
        "origin" => run_origin_role().await,
        "relay" => {
            let name = std::env::var("NOZDORMU_WAN_NODE").unwrap_or_else(|_| "pop-sjc".to_owned());
            run_relay_role(name).await;
        }
        "entry" => run_entry_role().await,
        other => panic!("unknown NOZDORMU_WAN_ROLE={other}"),
    }
}
