//! Integration tests covering HTTP/1.1 & HTTP/2 socket/window tuning and
//! `UpstreamProtocol::H3` / `AutoH3` blackhole failback.

#![allow(clippy::unwrap_used, clippy::expect_used)]

mod common;

use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, Instant};

use bytes::Bytes;
use http::{Request, Response, StatusCode};
use http_body_util::BodyExt as _;
use hyper::body::Incoming;
use hyper::server::conn::http2 as hyper_h2;
use hyper::service::service_fn;
use hyper_util::rt::{TokioExecutor, TokioIo};
use nozdormu_edge_upstream::{
    DEFAULT_TCP_NOTSENT_LOWAT_BYTES, H2WindowTuning, SendOptions, TcpTransportTuning, UpstreamPool,
    UpstreamPoolManager, apply_tcp_tuning, empty_body, full_body,
};
use nozdormu_gateway_ir::{
    GatewayEndpointSpec, GatewayHealthCheckSpec, GatewayLbPolicy, UpstreamPoolSpec,
    UpstreamProtocol,
};
use nozdormu_proto::{EdgeOriginMtls, SecretText, UpstreamPoolId};
use quinn::crypto::rustls::QuicServerConfig;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, pem::PemObject as _};
use tokio::net::{TcpListener, TcpStream, UdpSocket};

fn test_pool_spec(
    id: &str,
    protocol: UpstreamProtocol,
    endpoints: Vec<GatewayEndpointSpec>,
    ca_pem: Option<String>,
) -> UpstreamPoolSpec {
    UpstreamPoolSpec {
        id: UpstreamPoolId::new(id),
        endpoints,
        lb_policy: GatewayLbPolicy::P2cEwma,
        protocol,
        health_check: GatewayHealthCheckSpec::default(),
        origin_sni: Some("localhost".to_owned()),
        origin_mtls: ca_pem.map(EdgeOriginMtls::ServerAuth),
        pqc_strict: false,
        outlier_detection: None,
        session_affinity: nozdormu_gateway_ir::SessionAffinityPolicy::None,
        proxy_protocol_v2_outbound: false,
    }
}

#[tokio::test]
async fn tcp_notsent_lowat_is_applied_and_bad_congestion_falls_back_gracefully() {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("addr");
    let accept_task = tokio::spawn(async move {
        let (_s, _) = listener.accept().await.expect("accept");
        tokio::time::sleep(Duration::from_millis(50)).await;
    });

    let stream = TcpStream::connect(addr).await.expect("connect");
    let tuning = TcpTransportTuning {
        notsent_lowat_bytes: DEFAULT_TCP_NOTSENT_LOWAT_BYTES,
        congestion: Some(Arc::from("nonexistent_ca_algo_test")),
    };
    apply_tcp_tuning(&stream, &tuning);

    #[cfg(any(target_os = "linux", target_os = "macos"))]
    {
        let actual = socket2::SockRef::from(&stream)
            .tcp_notsent_lowat()
            .expect("get tcp_notsent_lowat");
        assert_eq!(actual, DEFAULT_TCP_NOTSENT_LOWAT_BYTES);
    }

    accept_task.await.expect("accept task");
}

#[allow(clippy::too_many_lines)]
#[tokio::test]
async fn h2_adaptive_window_multiplexes_large_and_small_streams() {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind h2");
    let addr = listener.local_addr().expect("addr");
    let large_payload = Bytes::from(vec![b'x'; 2 * 1024 * 1024]);

    let accept_count = Arc::new(AtomicUsize::new(0));
    let accept_count_srv = Arc::clone(&accept_count);
    let server_task = tokio::spawn(async move {
        loop {
            let Ok((stream, _)) = listener.accept().await else {
                break;
            };
            accept_count_srv.fetch_add(1, Ordering::Relaxed);
            let mut h2 = hyper_h2::Builder::new(TokioExecutor::new());
            h2.adaptive_window(true)
                .initial_stream_window_size(2 * 1024 * 1024)
                .initial_connection_window_size(8 * 1024 * 1024);
            let lp = large_payload.clone();
            tokio::spawn(async move {
                let svc = service_fn(move |req: Request<Incoming>| {
                    let lp = lp.clone();
                    async move {
                        let body = if req.uri().path() == "/large" {
                            full_body(lp)
                        } else {
                            full_body(Bytes::from_static(b"ok-small"))
                        };
                        Ok::<_, std::convert::Infallible>(Response::new(body))
                    }
                });
                let _ = h2.serve_connection(TokioIo::new(stream), svc).await;
            });
        }
    });

    let mut pool = UpstreamPool::from_gateway_spec(&test_pool_spec(
        "h2-mux",
        UpstreamProtocol::H2c,
        vec![GatewayEndpointSpec {
            addr: addr.to_string(),
            weight: 1,
            tls: false,
            status: nozdormu_gateway_ir::EndpointStatus::Ready,
        }],
        None,
    ))
    .expect("pool");
    pool.set_h2_tuning(H2WindowTuning::default());
    let pool = Arc::new(pool);

    // Warm up one H2 connection so the subsequent large & small streams multiplex on one socket.
    let warm = pool
        .send_request(
            "",
            Request::builder()
                .uri("/small")
                .body(empty_body())
                .expect("warm req"),
            SendOptions::default(),
        )
        .await
        .expect("warm resp");
    let _ = warm
        .response
        .into_body()
        .collect()
        .await
        .expect("warm body");

    let p_large = Arc::clone(&pool);
    let large_fut = tokio::spawn(async move {
        let resp = p_large
            .send_request(
                "",
                Request::builder()
                    .uri("/large")
                    .body(empty_body())
                    .expect("req"),
                SendOptions::default(),
            )
            .await
            .expect("large resp");
        let body = resp
            .response
            .into_body()
            .collect()
            .await
            .expect("collect")
            .to_bytes();
        assert_eq!(body.len(), 2 * 1024 * 1024);
    });

    let p_small = Arc::clone(&pool);
    let small_fut = tokio::spawn(async move {
        let resp = p_small
            .send_request(
                "",
                Request::builder()
                    .uri("/small")
                    .body(empty_body())
                    .expect("req"),
                SendOptions::default(),
            )
            .await
            .expect("small resp");
        let body = resp
            .response
            .into_body()
            .collect()
            .await
            .expect("collect")
            .to_bytes();
        assert_eq!(body.as_ref(), b"ok-small");
    });

    large_fut.await.expect("large task");
    small_fut.await.expect("small task");
    assert_eq!(
        accept_count.load(Ordering::Relaxed),
        1,
        "large and small H2 streams must multiplex over a single TCP connection"
    );
    server_task.abort();
}

fn spawn_h3_echo_server(
    cert_pem: &str,
    key_pem: &str,
    client_root: Option<&str>,
) -> (SocketAddr, tokio::task::JoinHandle<()>) {
    let certs: Vec<CertificateDer<'static>> = CertificateDer::pem_slice_iter(cert_pem.as_bytes())
        .collect::<Result<Vec<_>, _>>()
        .expect("certs");
    let key = PrivateKeyDer::from_pem_slice(key_pem.as_bytes()).expect("key");
    let provider = nozdormu_proto::tls::provider_for_pqc_strict(false);
    let builder = rustls::ServerConfig::builder_with_provider(provider.clone())
        .with_protocol_versions(&[&rustls::version::TLS13])
        .expect("tls13");
    let mut tls_cfg = match client_root {
        None => builder.with_no_client_auth(),
        Some(pem) => {
            let roots = zilliax::Trust::rustls_roots(pem).unwrap();
            let verifier = rustls::server::WebPkiClientVerifier::builder_with_provider(
                Arc::new(roots),
                provider,
            )
            .build()
            .unwrap();
            builder.with_client_cert_verifier(verifier)
        }
    }
    .with_single_cert(certs, key)
    .expect("single cert");
    tls_cfg.alpn_protocols = vec![b"h3".to_vec()];

    let quic_crypto = QuicServerConfig::try_from(tls_cfg).expect("quic crypto");
    let server_cfg = quinn::ServerConfig::with_crypto(Arc::new(quic_crypto));
    let endpoint = quinn::Endpoint::server(server_cfg, "127.0.0.1:0".parse().expect("addr"))
        .expect("h3 server endpoint");
    let addr = endpoint.local_addr().expect("h3 addr");

    let handle = tokio::spawn(async move {
        while let Some(incoming) = endpoint.accept().await {
            tokio::spawn(async move {
                let Ok(conn) = incoming.await else {
                    return;
                };
                let fingerprint = conn
                    .peer_identity()
                    .map(|identity| {
                        let chain = identity.downcast::<Vec<CertificateDer<'static>>>().unwrap();
                        zilliax::fingerprint(&chain[0])
                    })
                    .unwrap_or_default();
                let Ok(mut h3_conn) =
                    h3::server::Connection::new(h3_quinn::Connection::new(conn)).await
                else {
                    return;
                };
                while let Ok(Some(resolver)) = h3_conn.accept().await {
                    let fingerprint = fingerprint.clone();
                    tokio::spawn(async move {
                        let Ok((_req, mut stream)) = resolver.resolve_request().await else {
                            return;
                        };
                        let resp = Response::builder()
                            .status(StatusCode::OK)
                            .header("x-proto", "h3")
                            .header("x-client", fingerprint)
                            .body(())
                            .expect("resp");
                        if stream.send_response(resp).await.is_ok() {
                            let _ = stream.send_data(Bytes::from_static(b"hello-from-h3")).await;
                            let _ = stream.finish().await;
                        }
                    });
                }
            });
        }
    });
    (addr, handle)
}

#[tokio::test]
async fn upstream_h3_mtls_reload_replaces_the_quic_session() {
    let (server, root) = nozdormu_test_pki::server(["localhost"]);
    let issuer = nozdormu_test_pki::issuer();
    let (addr, task) = spawn_h3_echo_server(
        server.chain.pem(),
        server.key_pem(),
        Some(issuer.root_pem()),
    );
    let mut spec = test_pool_spec(
        "rotating",
        UpstreamProtocol::H3,
        vec![GatewayEndpointSpec {
            addr: addr.to_string(),
            weight: 1,
            tls: true,
            status: nozdormu_gateway_ir::EndpointStatus::Ready,
        }],
        None,
    );
    let manager = UpstreamPoolManager::new();
    for managed in [false, true] {
        let client = issuer
            .issue(
                &zilliax::Identity::new(zilliax::Profile::Client)
                    .with_uri("urn:nozdormu:origin:customer:rotating")
                    .unwrap(),
                time::OffsetDateTime::now_utc(),
            )
            .unwrap();
        spec.origin_mtls = Some(if managed {
            common::managed(&client, &root, "rotating")
        } else {
            EdgeOriginMtls::Mutual {
                client_cert_pem: client.chain.pem().to_owned(),
                client_key_pem: SecretText::new(client.key_pem()),
                ca_pem: Some(root.clone()),
            }
        });
        manager
            .reload_gateway_specs(std::slice::from_ref(&spec))
            .unwrap();
        let req = Request::builder().uri("/ping").body(empty_body()).unwrap();
        let resp = manager
            .send_request(&spec.id, "", req, SendOptions::default())
            .await
            .unwrap();
        assert_eq!(
            resp.response.headers()["x-client"],
            client.chain.info().unwrap().fingerprint
        );
        if managed {
            let pool = manager.get(&spec.id).unwrap();
            let evidence = pool
                .origin_deployment()
                .unwrap()
                .receipt(nozdormu_proto::Revision::new(8))
                .unwrap();
            assert_eq!(evidence.listener, addr);
            assert_eq!(evidence.protocol, "h3");
            assert_eq!(evidence.fingerprint, resp.response.headers()["x-client"]);
        }
        resp.response.into_body().collect().await.unwrap();
    }
    task.abort();
}

#[allow(clippy::too_many_lines)]
#[tokio::test]
async fn upstream_h3_pool_speaks_quic_and_auto_h3_falls_back_on_udp_blackhole() {
    let (server, root) = nozdormu_test_pki::server(["localhost", "127.0.0.1"]);
    let (h3_addr, h3_task) = spawn_h3_echo_server(server.chain.pem(), server.key_pem(), None);

    // 1. Forced UpstreamProtocol::H3 against real QUIC + h3 server.
    let h3_pool = UpstreamPool::from_gateway_spec(&test_pool_spec(
        "h3-origin",
        UpstreamProtocol::H3,
        vec![GatewayEndpointSpec {
            addr: h3_addr.to_string(),
            weight: 1,
            tls: true,
            status: nozdormu_gateway_ir::EndpointStatus::Ready,
        }],
        Some(root.clone()),
    ))
    .expect("h3 pool");

    let resp = h3_pool
        .send_request(
            "",
            Request::builder()
                .uri("/ping")
                .body(empty_body())
                .expect("req"),
            SendOptions::default(),
        )
        .await
        .expect("h3 request");
    assert_eq!(resp.response.status(), StatusCode::OK);
    assert_eq!(
        resp.response
            .headers()
            .get("x-proto")
            .and_then(|v| v.to_str().ok()),
        Some("h3")
    );
    let body = resp
        .response
        .into_body()
        .collect()
        .await
        .expect("collect")
        .to_bytes();
    assert_eq!(body.as_ref(), b"hello-from-h3");
    h3_task.abort();

    // 2. AutoH3 with a silent UDP blackhole on the same port as a live TCP H2 server.
    let tcp_listener = TcpListener::bind("127.0.0.1:0").await.expect("tcp bind");
    let shared_addr = tcp_listener.local_addr().expect("tcp addr");
    // Bind a UDP socket on the exact same port that swallows all packets (simulating UDP blackhole).
    let _blackhole_udp = UdpSocket::bind(shared_addr).await.ok();
    let tcp_hits = Arc::new(AtomicUsize::new(0));
    let tcp_hits_srv = Arc::clone(&tcp_hits);
    let tcp_server = tokio::spawn(async move {
        loop {
            let Ok((stream, _)) = tcp_listener.accept().await else {
                break;
            };
            let hits = Arc::clone(&tcp_hits_srv);
            tokio::spawn(async move {
                let svc = service_fn(move |_req: Request<Incoming>| {
                    let hits = Arc::clone(&hits);
                    async move {
                        hits.fetch_add(1, Ordering::Relaxed);
                        Ok::<_, std::convert::Infallible>(Response::new(full_body(
                            Bytes::from_static(b"tcp-fallback"),
                        )))
                    }
                });
                let _ = hyper::server::conn::http1::Builder::new()
                    .serve_connection(TokioIo::new(stream), svc)
                    .await;
            });
        }
    });

    let auto_pool = UpstreamPool::from_gateway_spec(&test_pool_spec(
        "auto-h3-blackhole",
        UpstreamProtocol::AutoH3,
        vec![GatewayEndpointSpec {
            addr: shared_addr.to_string(),
            weight: 1,
            tls: false,
            status: nozdormu_gateway_ir::EndpointStatus::Ready,
        }],
        Some(root),
    ))
    .expect("auto h3 pool");

    // First request probes UDP, hits blackhole timeout (<= 500ms), falls back seamlessly to TCP.
    let t0 = Instant::now();
    let r1 = auto_pool
        .send_request(
            "",
            Request::builder()
                .uri("/fallback1")
                .header(http::header::HOST, "localhost")
                .body(empty_body())
                .expect("req1"),
            SendOptions::default(),
        )
        .await
        .expect("fallback 1");
    let first_elapsed = t0.elapsed();
    assert!(
        first_elapsed < Duration::from_secs(1),
        "AutoH3 failback must complete in < 1s (took {first_elapsed:?})"
    );
    let b1 = r1
        .response
        .into_body()
        .collect()
        .await
        .expect("b1")
        .to_bytes();
    assert_eq!(b1.as_ref(), b"tcp-fallback");

    // Second request hits the 60s negative-cache cooldown immediately (< 100ms).
    let t1 = Instant::now();
    let r2 = auto_pool
        .send_request(
            "",
            Request::builder()
                .uri("/fallback2")
                .header(http::header::HOST, "localhost")
                .body(empty_body())
                .expect("req2"),
            SendOptions::default(),
        )
        .await
        .expect("fallback 2");
    let second_elapsed = t1.elapsed();
    assert!(
        second_elapsed < Duration::from_millis(100),
        "cooled-down AutoH3 must skip UDP probe immediately (took {second_elapsed:?})"
    );
    let b2 = r2
        .response
        .into_body()
        .collect()
        .await
        .expect("b2")
        .to_bytes();
    assert_eq!(b2.as_ref(), b"tcp-fallback");
    assert_eq!(tcp_hits.load(Ordering::Relaxed), 2);
    tcp_server.abort();
}
