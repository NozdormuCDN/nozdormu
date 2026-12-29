//! Integration tests for `nozdormu-edge-upstream`.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::too_many_lines)]

mod common;

use std::convert::Infallible;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::time::Duration;

use bytes::Bytes;
use http::{Request, Response, StatusCode};
use http_body_util::{BodyExt as _, Full};
use hyper::service::service_fn;
use hyper_util::rt::{TokioExecutor, TokioIo};
use hyper_util::server::conn::auto;
use nozdormu_edge_upstream::{
    SendOptions, UpstreamError, UpstreamPool, UpstreamPoolManager, empty_body, spawn_health_prober,
};
use nozdormu_proto::{
    EdgeOriginMtls, EdgeUpstreamPoolConfig, HealthCheckConfig, LbPolicy, SecretText,
    UpstreamEndpoint, UpstreamPoolId,
};
use rustls::ServerConfig;
use rustls::crypto::aws_lc_rs;
use rustls::pki_types::PrivateKeyDer;
use rustls::pki_types::pem::PemObject as _;
use rustls::server::WebPkiClientVerifier;
use tokio::net::TcpListener;
use tokio::sync::watch;
use tokio_rustls::TlsAcceptor;

async fn spawn_http_backend(
    healthy: Arc<AtomicBool>,
    req_count: Arc<AtomicUsize>,
    conn_count: Arc<AtomicUsize>,
    delay: Duration,
    label: &'static str,
) -> std::net::SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("addr");

    tokio::spawn(async move {
        let server = auto::Builder::new(TokioExecutor::new());
        loop {
            let Ok((stream, _)) = listener.accept().await else {
                break;
            };
            conn_count.fetch_add(1, Ordering::Relaxed);
            let healthy = Arc::clone(&healthy);
            let req_count = Arc::clone(&req_count);
            let server = server.clone();
            tokio::spawn(async move {
                let svc = service_fn(move |req: Request<hyper::body::Incoming>| {
                    let healthy = Arc::clone(&healthy);
                    let req_count = Arc::clone(&req_count);
                    async move {
                        req_count.fetch_add(1, Ordering::Relaxed);
                        if !delay.is_zero() {
                            tokio::time::sleep(delay).await;
                        }
                        if req.uri().path() == "/healthz" {
                            let status = if healthy.load(Ordering::Relaxed) {
                                StatusCode::OK
                            } else {
                                StatusCode::SERVICE_UNAVAILABLE
                            };
                            return Ok::<_, Infallible>(
                                Response::builder()
                                    .status(status)
                                    .body(Full::new(Bytes::from_static(b"health")))
                                    .expect("resp"),
                            );
                        }
                        Ok::<_, Infallible>(
                            Response::builder()
                                .status(StatusCode::OK)
                                .body(Full::new(Bytes::from(format!(
                                    "{label}:{}",
                                    req.uri().path()
                                ))))
                                .expect("resp"),
                        )
                    }
                });
                let _ = server.serve_connection(TokioIo::new(stream), svc).await;
            });
        }
    });

    addr
}

#[tokio::test]
async fn h1_lifo_pool_reuses_connections_and_p2c_prefers_fast_origin() {
    let healthy_a = Arc::new(AtomicBool::new(true));
    let req_a = Arc::new(AtomicUsize::new(0));
    let conn_a = Arc::new(AtomicUsize::new(0));
    let addr_a = spawn_http_backend(
        healthy_a,
        req_a.clone(),
        conn_a.clone(),
        Duration::from_millis(60),
        "slow",
    )
    .await;

    let healthy_b = Arc::new(AtomicBool::new(true));
    let req_b = Arc::new(AtomicUsize::new(0));
    let conn_b = Arc::new(AtomicUsize::new(0));
    let addr_b = spawn_http_backend(
        healthy_b,
        req_b.clone(),
        conn_b.clone(),
        Duration::from_millis(1),
        "fast",
    )
    .await;

    let cfg = EdgeUpstreamPoolConfig {
        id: UpstreamPoolId::new("origin-p2c"),
        endpoints: vec![
            UpstreamEndpoint {
                addr: addr_a.to_string(),
                weight: 1,
                tls: false,
            },
            UpstreamEndpoint {
                addr: addr_b.to_string(),
                weight: 1,
                tls: false,
            },
        ],
        lb_policy: LbPolicy::P2cEwma,
        health_check: HealthCheckConfig {
            enabled: false,
            ..Default::default()
        },
        origin_sni: None,
        origin_mtls: None,
        pqc_strict: false,
    };

    let mgr = UpstreamPoolManager::from_configs(&[cfg]).expect("manager");

    for i in 0..20 {
        let req = Request::builder()
            .uri(format!("/item/{i}"))
            .body(empty_body())
            .expect("req");
        let resp = mgr
            .send_request(
                &UpstreamPoolId::new("origin-p2c"),
                "key",
                req,
                SendOptions::default(),
            )
            .await
            .expect("upstream resp");
        let _ = resp.response.into_body().collect().await.expect("body");
    }

    // Fast backend must get the majority of traffic and reuse a single H1 pooled connection.
    assert!(req_b.load(Ordering::Relaxed) >= 12);
    assert!(conn_b.load(Ordering::Relaxed) <= 2);
}

#[tokio::test]
async fn ketama_consistent_hash_and_active_health_recovery() {
    let healthy_a = Arc::new(AtomicBool::new(true));
    let req_a = Arc::new(AtomicUsize::new(0));
    let conn_a = Arc::new(AtomicUsize::new(0));
    let addr_a =
        spawn_http_backend(healthy_a.clone(), req_a, conn_a, Duration::ZERO, "node-a").await;

    let healthy_b = Arc::new(AtomicBool::new(true));
    let req_b = Arc::new(AtomicUsize::new(0));
    let conn_b = Arc::new(AtomicUsize::new(0));
    let addr_b =
        spawn_http_backend(healthy_b.clone(), req_b, conn_b, Duration::ZERO, "node-b").await;

    let cfg = EdgeUpstreamPoolConfig {
        id: UpstreamPoolId::new("shield-ketama"),
        endpoints: vec![
            UpstreamEndpoint {
                addr: addr_a.to_string(),
                weight: 1,
                tls: false,
            },
            UpstreamEndpoint {
                addr: addr_b.to_string(),
                weight: 1,
                tls: false,
            },
        ],
        lb_policy: LbPolicy::KetamaHash,
        health_check: HealthCheckConfig {
            enabled: true,
            path: "/healthz".to_owned(),
            interval_secs: 1,
            timeout_secs: 1,
            unhealthy_threshold: 1,
            healthy_threshold: 1,
            expected_statuses: vec![200],
        },
        origin_sni: None,
        origin_mtls: None,
        pqc_strict: false,
    };

    let mgr = Arc::new(UpstreamPoolManager::from_configs(&[cfg]).expect("mgr"));
    let (tx, rx) = watch::channel(false);
    let prober = spawn_health_prober(Arc::clone(&mgr), rx);

    let mut chosen_addrs = Vec::new();
    for _ in 0..4 {
        let req = Request::builder()
            .uri("/stable")
            .body(empty_body())
            .unwrap();
        let res = mgr
            .send_request(
                &UpstreamPoolId::new("shield-ketama"),
                "/stable",
                req,
                SendOptions::default(),
            )
            .await
            .unwrap();
        let _ = res.response.into_body().collect().await.unwrap();
        chosen_addrs.push(res.endpoint_addr);
    }
    assert!(chosen_addrs.windows(2).all(|w| w[0] == w[1]));

    // Fail whichever node was selected
    let primary_addr = chosen_addrs[0].clone();
    if primary_addr == addr_a.to_string() {
        healthy_a.store(false, Ordering::Relaxed);
    } else {
        healthy_b.store(false, Ordering::Relaxed);
    }

    // Wait for prober to mark primary unhealthy
    let pool = mgr.get(&UpstreamPoolId::new("shield-ketama")).unwrap();
    let deadline = tokio::time::Instant::now() + Duration::from_secs(4);
    loop {
        if pool.endpoint_status(&primary_addr) == Some((false, true)) {
            break;
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "prober did not mark unhealthy"
        );
        tokio::time::sleep(Duration::from_millis(100)).await;
    }

    let req = Request::builder()
        .uri("/stable")
        .body(empty_body())
        .unwrap();
    let failover = mgr
        .send_request(
            &UpstreamPoolId::new("shield-ketama"),
            "/stable",
            req,
            SendOptions::default(),
        )
        .await
        .unwrap();
    let _ = failover.response.into_body().collect().await.unwrap();
    assert_ne!(failover.endpoint_addr, primary_addr);

    // Recover primary and wait for active prober to re-admit it
    healthy_a.store(true, Ordering::Relaxed);
    healthy_b.store(true, Ordering::Relaxed);
    let deadline = tokio::time::Instant::now() + Duration::from_secs(4);
    loop {
        if pool.endpoint_status(&primary_addr) == Some((true, false)) {
            break;
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "prober did not recover"
        );
        tokio::time::sleep(Duration::from_millis(100)).await;
    }

    let _ = tx.send(true);
    let _ = prober.await;
}

#[tokio::test]
async fn passive_circuit_breaker_trips_and_recovers() {
    // Bind a port and drop listener immediately so connections fail fast.
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let dead_addr = listener.local_addr().unwrap();
    drop(listener);

    let cfg = EdgeUpstreamPoolConfig {
        id: UpstreamPoolId::new("breaker-pool"),
        endpoints: vec![UpstreamEndpoint {
            addr: dead_addr.to_string(),
            weight: 1,
            tls: false,
        }],
        lb_policy: LbPolicy::P2cEwma,
        health_check: HealthCheckConfig {
            enabled: false,
            unhealthy_threshold: 2,
            healthy_threshold: 1,
            ..Default::default()
        },
        origin_sni: None,
        origin_mtls: None,
        pqc_strict: false,
    };

    let pool = UpstreamPool::from_config_with_breaker_cooldown(&cfg, Duration::from_millis(250))
        .expect("pool");

    // 2 consecutive connection failures trip the circuit breaker.
    for _ in 0..2 {
        let req = Request::builder().uri("/").body(empty_body()).unwrap();
        let err = pool
            .send_request("k", req, SendOptions::default())
            .await
            .unwrap_err();
        assert!(!matches!(err, UpstreamError::NoHealthyEndpoints(_)));
    }

    // Immediate 3rd request is short-circuited with NoHealthyEndpoints.
    let req = Request::builder().uri("/").body(empty_body()).unwrap();
    let err = pool
        .send_request("k", req, SendOptions::default())
        .await
        .unwrap_err();
    assert!(matches!(err, UpstreamError::NoHealthyEndpoints(_)));

    // After cooldown expires, half-open probe is permitted (still fails here because port is closed).
    tokio::time::sleep(Duration::from_millis(300)).await;
    let req = Request::builder().uri("/").body(empty_body()).unwrap();
    let err = pool
        .send_request("k", req, SendOptions::default())
        .await
        .unwrap_err();
    assert!(!matches!(err, UpstreamError::NoHealthyEndpoints(_)));
}

#[tokio::test]
async fn origin_sni_override_and_origin_mtls_h1_h2_rotation() {
    for protocol in [b"http/1.1".as_slice(), b"h2"] {
        let (server, root) = nozdormu_test_pki::server(["origin.internal"]);
        let issuer = nozdormu_test_pki::issuer();
        let identity = zilliax::Identity::client("edge-client")
            .unwrap()
            .with_uri("urn:nozdormu:origin:customer:origin-mtls")
            .unwrap();
        let client = issuer
            .issue(&identity, time::OffsetDateTime::now_utc())
            .unwrap();
        let roots = zilliax::Trust::rustls_roots(issuer.root_pem()).unwrap();
        let client_verifier = WebPkiClientVerifier::builder_with_provider(
            Arc::new(roots),
            Arc::new(aws_lc_rs::default_provider()),
        )
        .build()
        .unwrap();
        let srv_chain = server.chain.der().unwrap();
        let srv_priv = PrivateKeyDer::from_pem_slice(server.key_pem().as_bytes()).unwrap();
        let mut tls_cfg =
            ServerConfig::builder_with_provider(Arc::new(aws_lc_rs::default_provider()))
                .with_safe_default_protocol_versions()
                .unwrap()
                .with_client_cert_verifier(client_verifier)
                .with_single_cert(srv_chain, srv_priv)
                .unwrap();
        tls_cfg.alpn_protocols = vec![protocol.to_vec()];

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let acceptor = TlsAcceptor::from(Arc::new(tls_cfg));
        let serving = tokio::spawn(async move {
            let server = auto::Builder::new(TokioExecutor::new());
            while let Ok((tcp, _)) = listener.accept().await {
                let acceptor = acceptor.clone();
                let server = server.clone();
                tokio::spawn(async move {
                    let tls = acceptor.accept(tcp).await.unwrap();
                    let tls_session = tls.get_ref().1;
                    assert_eq!(tls_session.server_name(), Some("origin.internal"));
                    let leaf = &tls_session.peer_certificates().unwrap()[0];
                    assert_eq!(
                        zilliax::principal_uri(leaf, zilliax::Profile::Client).unwrap(),
                        "urn:nozdormu:origin:customer:origin-mtls"
                    );
                    let fingerprint = Bytes::from(zilliax::fingerprint(leaf));
                    let svc = service_fn(move |_req| {
                        let observed = fingerprint.clone();
                        async move { Ok::<_, Infallible>(Response::new(Full::new(observed))) }
                    });
                    let _ = server.serve_connection(TokioIo::new(tls), svc).await;
                });
            }
        });

        let mut cfg = EdgeUpstreamPoolConfig {
            id: UpstreamPoolId::new("origin-mtls"),
            endpoints: vec![UpstreamEndpoint {
                addr: addr.to_string(),
                weight: 1,
                tls: true,
            }],
            lb_policy: LbPolicy::P2cEwma,
            health_check: HealthCheckConfig {
                enabled: false,
                ..Default::default()
            },
            origin_sni: Some("origin.internal".to_owned()),
            origin_mtls: Some(EdgeOriginMtls::Mutual {
                client_cert_pem: client.chain.pem().to_owned(),
                client_key_pem: SecretText::new(client.key_pem()),
                ca_pem: Some(root.clone()),
            }),
            pqc_strict: false,
        };

        let mgr = UpstreamPoolManager::from_configs(std::slice::from_ref(&cfg)).expect("mgr");
        let mut plaintext = cfg.clone();
        plaintext.endpoints[0].tls = false;
        assert!(mgr.reload(&[plaintext]).is_err());
        for (chain, key) in [
            (server.chain.pem(), server.key_pem()),
            (client.chain.pem(), server.key_pem()),
            (client.chain.pem(), ""),
            ("", client.key_pem()),
        ] {
            let mut invalid = cfg.clone();
            invalid.origin_mtls = Some(EdgeOriginMtls::Mutual {
                client_cert_pem: chain.to_owned(),
                client_key_pem: SecretText::new(key),
                ca_pem: Some(root.clone()),
            });
            assert!(mgr.reload(&[invalid]).is_err());
        }
        let request = async || {
            let req = Request::builder()
                .uri("/secure")
                .header("host", "origin.internal")
                .body(empty_body())
                .unwrap();
            let resp = mgr
                .send_request(
                    &UpstreamPoolId::new("origin-mtls"),
                    "/secure",
                    req,
                    SendOptions::default(),
                )
                .await
                .unwrap();
            assert_eq!(resp.is_h2, protocol == b"h2");
            resp.response
                .into_body()
                .collect()
                .await
                .unwrap()
                .to_bytes()
        };
        let first = client.chain.info().unwrap().fingerprint;
        assert_eq!(request().await, first);
        let new_client = issuer
            .issue(&identity, time::OffsetDateTime::now_utc())
            .unwrap();
        cfg.origin_mtls = Some(common::managed(&new_client, &root, "other"));
        assert!(mgr.reload(std::slice::from_ref(&cfg)).is_err());
        cfg.origin_mtls = Some(common::managed(&new_client, &root, "origin-mtls"));
        mgr.reload(&[cfg]).unwrap();
        let second = new_client.chain.info().unwrap().fingerprint;
        assert_ne!(first, second);
        let deployed = mgr.get(&UpstreamPoolId::new("origin-mtls")).unwrap();
        let deployment = deployed.origin_deployment().unwrap();
        let revision = nozdormu_proto::Revision::new(42);
        assert!(deployment.receipt(revision).is_none());
        assert_eq!(request().await, second);
        let evidence = deployment.receipt(revision).unwrap();
        assert_eq!(evidence.fingerprint, second);
        assert_eq!(evidence.listener, addr);
        assert_eq!(evidence.protocol.as_bytes(), protocol);
        assert_eq!(evidence.revision, revision);
        assert_eq!(evidence.deployment, 2);
        serving.abort();
    }
}

#[tokio::test]
async fn upstream_pqc_strict_rejects_classical_only_origin_and_permissive_falls_back() {
    let (server, root) = nozdormu_test_pki::server(["origin.internal"]);
    let srv_chain = server.chain.der().unwrap();
    let srv_priv = PrivateKeyDer::from_pem_slice(server.key_pem().as_bytes()).unwrap();

    let spawn_origin = |provider: Arc<rustls::crypto::CryptoProvider>| {
        let srv_chain = srv_chain.clone();
        let srv_priv = srv_priv.clone_key();
        async move {
            let mut tls_cfg = ServerConfig::builder_with_provider(provider)
                .with_safe_default_protocol_versions()
                .unwrap()
                .with_no_client_auth()
                .with_single_cert(srv_chain, srv_priv)
                .unwrap();
            tls_cfg.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let addr = listener.local_addr().unwrap();
            let acceptor = TlsAcceptor::from(Arc::new(tls_cfg));
            let last_kx = Arc::new(std::sync::Mutex::new(None::<rustls::NamedGroup>));
            let last_kx_srv = Arc::clone(&last_kx);
            tokio::spawn(async move {
                let server = auto::Builder::new(TokioExecutor::new());
                while let Ok((tcp, _)) = listener.accept().await {
                    let acceptor = acceptor.clone();
                    let server = server.clone();
                    let last_kx_srv = Arc::clone(&last_kx_srv);
                    tokio::spawn(async move {
                        if let Ok(tls) = acceptor.accept(tcp).await {
                            *last_kx_srv.lock().unwrap() = tls
                                .get_ref()
                                .1
                                .negotiated_key_exchange_group()
                                .map(rustls::crypto::SupportedKxGroup::name);
                            let svc = service_fn(|_req| async {
                                Ok::<_, Infallible>(Response::new(Full::new(Bytes::from_static(
                                    b"ok",
                                ))))
                            });
                            let _ = server.serve_connection(TokioIo::new(tls), svc).await;
                        }
                    });
                }
            });
            (addr, last_kx)
        }
    };

    let (pqc_addr, pqc_kx) = spawn_origin(nozdormu_proto::tls::pqc_priority_provider()).await;
    let mut cls_provider = aws_lc_rs::default_provider();
    cls_provider.kx_groups = nozdormu_proto::tls::CLASSICAL_KX_GROUPS.to_vec();
    let (cls_addr, cls_kx) = spawn_origin(Arc::new(cls_provider)).await;

    let make_pool_cfg =
        |id: &str, addr: std::net::SocketAddr, pqc_strict: bool| EdgeUpstreamPoolConfig {
            id: UpstreamPoolId::new(id),
            endpoints: vec![UpstreamEndpoint {
                addr: addr.to_string(),
                weight: 1,
                tls: true,
            }],
            lb_policy: LbPolicy::P2cEwma,
            health_check: HealthCheckConfig {
                enabled: false,
                ..Default::default()
            },
            origin_sni: Some("origin.internal".to_owned()),
            origin_mtls: Some(EdgeOriginMtls::ServerAuth(root.clone())),
            pqc_strict,
        };

    let mgr = UpstreamPoolManager::from_configs(&[
        make_pool_cfg("pqc-origin-perm", pqc_addr, false),
        make_pool_cfg("cls-origin-perm", cls_addr, false),
        make_pool_cfg("pqc-origin-strict", pqc_addr, true),
        make_pool_cfg("cls-origin-strict", cls_addr, true),
    ])
    .expect("mgr");

    let mut mutual = make_pool_cfg("required", pqc_addr, false);
    let client = nozdormu_test_pki::issuer()
        .issue(
            &zilliax::Identity::new(zilliax::Profile::Client)
                .with_uri("urn:nozdormu:origin:customer:required")
                .unwrap(),
            time::OffsetDateTime::now_utc(),
        )
        .unwrap();
    mutual.origin_mtls = Some(common::managed(&client, &root, "required"));
    let pool = UpstreamPool::from_config(&mutual).unwrap();
    let req = Request::builder().uri("/").body(empty_body()).unwrap();
    assert!(
        pool.send_request("k", req, SendOptions::default())
            .await
            .is_err()
    );
    assert!(
        pool.origin_deployment()
            .unwrap()
            .receipt(nozdormu_proto::Revision::new(1))
            .is_none()
    );

    // 1. Permissive pool -> PQC origin negotiates X25519MLKEM768
    let r = mgr
        .send_request(
            &UpstreamPoolId::new("pqc-origin-perm"),
            "k",
            Request::builder().uri("/").body(empty_body()).unwrap(),
            SendOptions::default(),
        )
        .await
        .expect("pqc perm");
    let _ = r.response.into_body().collect().await.unwrap();
    assert_eq!(
        *pqc_kx.lock().unwrap(),
        Some(rustls::NamedGroup::X25519MLKEM768)
    );

    // 2. Permissive pool -> Classical-only origin falls back to classical KX (secp384r1)
    let r = mgr
        .send_request(
            &UpstreamPoolId::new("cls-origin-perm"),
            "k",
            Request::builder().uri("/").body(empty_body()).unwrap(),
            SendOptions::default(),
        )
        .await
        .expect("cls perm fallback");
    let _ = r.response.into_body().collect().await.unwrap();
    let negotiated = *cls_kx.lock().unwrap();
    assert_eq!(negotiated, Some(rustls::NamedGroup::secp384r1));
    assert!(!negotiated.unwrap().post_quantum_secure());

    // 3. Strict pool -> PQC origin succeeds with X25519MLKEM768
    let r = mgr
        .send_request(
            &UpstreamPoolId::new("pqc-origin-strict"),
            "k",
            Request::builder().uri("/").body(empty_body()).unwrap(),
            SendOptions::default(),
        )
        .await
        .expect("pqc strict");
    let _ = r.response.into_body().collect().await.unwrap();

    // 4. Strict pool -> Classical-only origin is rejected
    let err = mgr
        .send_request(
            &UpstreamPoolId::new("cls-origin-strict"),
            "k",
            Request::builder().uri("/").body(empty_body()).unwrap(),
            SendOptions::default(),
        )
        .await
        .unwrap_err();
    assert!(
        !matches!(err, UpstreamError::NoHealthyEndpoints(_)),
        "expected TLS handshake error, got {err:?}"
    );

    // 5. Reloading a pool from pqc_strict=false to pqc_strict=true immediately rejects classical origin
    mgr.reload(&[make_pool_cfg("cls-origin", cls_addr, false)])
        .expect("reload false");
    let ok = mgr
        .send_request(
            &UpstreamPoolId::new("cls-origin"),
            "k",
            Request::builder().uri("/").body(empty_body()).unwrap(),
            SendOptions::default(),
        )
        .await
        .expect("perm before reload");
    let _ = ok.response.into_body().collect().await.unwrap();

    mgr.reload(&[make_pool_cfg("cls-origin", cls_addr, true)])
        .expect("reload true");
    let rejected = mgr
        .send_request(
            &UpstreamPoolId::new("cls-origin"),
            "k",
            Request::builder().uri("/").body(empty_body()).unwrap(),
            SendOptions::default(),
        )
        .await;
    assert!(
        rejected.is_err(),
        "reloaded strict pool must reject classical origin"
    );
}

#[test]
fn global_bounded_direct_h1_pool_prevents_overflow_across_workers() {
    use nozdormu_edge_upstream::DirectH1PoolLimits;
    use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};

    const MAX_CONNS: usize = 16;
    const WORKERS: usize = 4;
    const CONNS_PER_WORKER: usize = 16; // 64 total concurrent requests > 16 max_conns

    let rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .unwrap();

    let (origin_addr, max_active, rejected_503, total_conns, stop_tx) = rt.block_on(async {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let active = Arc::new(AtomicUsize::new(0));
        let max_active = Arc::new(AtomicUsize::new(0));
        let rejected = Arc::new(AtomicUsize::new(0));
        let total_conns = Arc::new(AtomicUsize::new(0));
        let (stop_tx, mut stop_rx) = watch::channel(false);

        let a_srv = Arc::clone(&active);
        let m_srv = Arc::clone(&max_active);
        let r_srv = Arc::clone(&rejected);
        let t_srv = Arc::clone(&total_conns);

        tokio::spawn(async move {
            loop {
                tokio::select! {
                    _ = stop_rx.changed() => break,
                    acc = listener.accept() => {
                        let Ok((mut stream, _)) = acc else { break };
                        t_srv.fetch_add(1, Ordering::Relaxed);
                        let cur = a_srv.fetch_add(1, Ordering::AcqRel) + 1;
                        let mut prev = m_srv.load(Ordering::Relaxed);
                        while cur > prev {
                            match m_srv.compare_exchange_weak(
                                prev,
                                cur,
                                Ordering::AcqRel,
                                Ordering::Relaxed,
                            ) {
                                Ok(_) => break,
                                Err(p) => prev = p,
                            }
                        }
                        let over_limit = cur > MAX_CONNS;
                        if over_limit {
                            r_srv.fetch_add(1, Ordering::Relaxed);
                        }
                        let a_conn = Arc::clone(&a_srv);
                        tokio::spawn(async move {
                            let mut buf = [0u8; 4096];
                            loop {
                                match stream.read(&mut buf).await {
                                    Ok(0) | Err(_) => break,
                                    Ok(_) => {
                                        tokio::time::sleep(Duration::from_millis(2)).await;
                                        let resp: &[u8] = if over_limit {
                                            b"HTTP/1.1 503 Service Unavailable\r\nContent-Length: 4\r\nConnection: close\r\n\r\nbusy"
                                        } else {
                                            b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok"
                                        };
                                        if stream.write_all(resp).await.is_err() {
                                            break;
                                        }
                                        if over_limit {
                                            break;
                                        }
                                    }
                                }
                            }
                            a_conn.fetch_sub(1, Ordering::AcqRel);
                        });
                    }
                }
            }
        });

        (addr, max_active, rejected, total_conns, stop_tx)
    });

    let cfg = EdgeUpstreamPoolConfig {
        id: UpstreamPoolId::new("bounded-pool"),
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
    };

    let pool = Arc::new(
        UpstreamPool::from_config_with_limits(
            &cfg,
            Duration::from_secs(10),
            DirectH1PoolLimits {
                max_conns_per_endpoint: MAX_CONNS,
                max_conn_body_bytes: 2 * 1024 * 1024 * 1024,
            },
        )
        .unwrap(),
    );

    let mut threads = Vec::with_capacity(WORKERS);
    for _ in 0..WORKERS {
        let pool = Arc::clone(&pool);
        threads.push(std::thread::spawn(move || {
            let worker_rt = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .unwrap();
            worker_rt.block_on(async move {
                let mut tasks = Vec::with_capacity(CONNS_PER_WORKER);
                for _ in 0..CONNS_PER_WORKER {
                    let p = Arc::clone(&pool);
                    tasks.push(tokio::spawn(async move {
                        for _ in 0..4 {
                            let req = Request::builder()
                                .uri("/")
                                .header(http::header::HOST, "origin.local")
                                .body(empty_body())
                                .unwrap();
                            let resp = p
                                .send_request_fast("k", req, SendOptions::default())
                                .await
                                .expect("bounded pool request must succeed");
                            assert_eq!(resp.status(), StatusCode::OK);
                            let body = resp.into_body().collect().await.unwrap().to_bytes();
                            assert_eq!(body.as_ref(), b"ok");
                        }
                    }));
                }
                for t in tasks {
                    t.await.unwrap();
                }
                nozdormu_edge_upstream::clear_thread_local_h1_pool();
            });
        }));
    }

    for th in threads {
        th.join().unwrap();
    }
    let _ = stop_tx.send(true);

    assert_eq!(
        rejected_503.load(Ordering::Relaxed),
        0,
        "origin must never see > {MAX_CONNS} simultaneous connections"
    );
    assert!(
        max_active.load(Ordering::Relaxed) <= MAX_CONNS,
        "max_active={} exceeded MAX_CONNS={MAX_CONNS}",
        max_active.load(Ordering::Relaxed)
    );
    assert!(
        total_conns.load(Ordering::Relaxed) <= MAX_CONNS,
        "total_conns={} exceeded MAX_CONNS={MAX_CONNS}",
        total_conns.load(Ordering::Relaxed)
    );
}

#[tokio::test]
async fn direct_h1_soft_recycles_connection_after_body_byte_budget() {
    use nozdormu_edge_upstream::{DirectH1PoolLimits, full_body};

    let healthy = Arc::new(AtomicBool::new(true));
    let reqs = Arc::new(AtomicUsize::new(0));
    let conns = Arc::new(AtomicUsize::new(0));
    let addr = spawn_http_backend(healthy, reqs.clone(), conns.clone(), Duration::ZERO, "r").await;

    let cfg = EdgeUpstreamPoolConfig {
        id: UpstreamPoolId::new("recycle-pool"),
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
    };

    let pool = UpstreamPool::from_config_with_limits(
        &cfg,
        Duration::from_secs(10),
        DirectH1PoolLimits {
            max_conns_per_endpoint: 16,
            max_conn_body_bytes: 100,
        },
    )
    .unwrap();

    for _ in 0..3 {
        let req = Request::builder()
            .method(http::Method::POST)
            .uri("/upload")
            .header(http::header::HOST, "origin.local")
            .body(full_body(vec![b'a'; 128]))
            .unwrap();
        let resp = pool
            .send_request_fast("k", req, SendOptions::default())
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        let _ = resp.into_body().collect().await.unwrap();
    }

    assert_eq!(reqs.load(Ordering::Relaxed), 3);
    assert_eq!(
        conns.load(Ordering::Relaxed),
        3,
        "each >100B POST must recycle the connection cleanly after response"
    );
}
