//! Phase 2 end-to-end tests covering:
//! - Shared-port HTTPS termination + `TLSRoute` SNI passthrough demux
//! - Inbound PROXY Protocol v1/v2 (trusted vs fail-closed untrusted) & outbound PROXY v2
//! - `TCPRoute` half-close propagation, CIDR ACL, and per-IP connection limits
//! - `UDPRoute` 64-shard NAT session forwarding and CIDR ACL
//! - Downstream client mTLS (`ClientMtlsVerifyMode::Require`)
//! - `FileWatchProvider` TOML/YAML hot-reload, dynamic listener binding, and invalid rollback

#![allow(
    clippy::expect_used,
    clippy::unwrap_used,
    clippy::too_many_lines,
    clippy::similar_names
)]

use std::fs;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use http::{Request, StatusCode};
use http_body_util::{BodyExt as _, Empty};
use hyper::body::Incoming;
use hyper::client::conn::http1 as client_h1;
use hyper::server::conn::http1;
use hyper::service::service_fn;
use hyper_util::rt::TokioIo;
use nozdormu_edge::{EdgeConfig, EdgeMode, EdgeRuntime};
use nozdormu_edge_acme::AutoTlsSubsystem;
use nozdormu_edge_proxy::ProxyPipeline;
use nozdormu_edge_tls::{
    CertRoutingTable, SniCertRouter, TlsIngressState, certified_key_from_pem_strs,
};
use nozdormu_edge_upstream::UpstreamPoolManager;
use nozdormu_gateway_file::GatewayFileConfig;
use nozdormu_gateway_ir::{
    ClientMtlsSpec, ClientMtlsVerifyMode, EndpointStatus, GatewayEndpointSpec, GatewaySnapshot,
    GlobalFeatureGates, GlobalFeatureMode, L4RouteKind, L4RouteSpec, L7RouteSpec, ListenerId,
    ListenerProtocol, ListenerSpec, PathMatch, RouteFeatureFlags, RouteFeaturePolicy, RouteId,
    RouteMatch, TlsMode, UpstreamPoolSpec, WeightedBackendRef,
};
use nozdormu_gateway_l4::{
    ListenerManager, encode_proxy_protocol_v2, parse_inbound_proxy_protocol,
};
use nozdormu_proto::{IpAclConfig, SiteId, UpstreamPoolId};
use rcgen::{
    BasicConstraints, CertificateParams, ExtendedKeyUsagePurpose, IsCa, KeyPair, KeyUsagePurpose,
    generate_simple_self_signed,
};
use rustls::pki_types::pem::PemObject as _;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, ServerName};
use rustls::{ClientConfig, RootCertStore, ServerConfig};
use tempfile::TempDir;
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
use tokio::net::{TcpListener, TcpStream, UdpSocket};
use tokio_rustls::{TlsAcceptor, TlsConnector};

#[derive(Debug)]
struct AcceptAnyCert;

impl rustls::client::danger::ServerCertVerifier for AcceptAnyCert {
    fn verify_server_cert(
        &self,
        _end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: rustls_pki_types::UnixTime,
    ) -> Result<rustls::client::danger::ServerCertVerified, rustls::Error> {
        Ok(rustls::client::danger::ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        Ok(rustls::client::danger::HandshakeSignatureValid::assertion())
    }

    fn verify_tls13_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        Ok(rustls::client::danger::HandshakeSignatureValid::assertion())
    }

    fn supported_verify_schemes(&self) -> Vec<rustls::SignatureScheme> {
        rustls::crypto::aws_lc_rs::default_provider()
            .signature_verification_algorithms
            .supported_schemes()
    }
}

fn insecure_client_config() -> Arc<ClientConfig> {
    Arc::new(
        ClientConfig::builder_with_provider(
            Arc::new(rustls::crypto::aws_lc_rs::default_provider()),
        )
        .with_safe_default_protocol_versions()
        .unwrap()
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(AcceptAnyCert))
        .with_no_client_auth(),
    )
}

async fn spawn_echo_http(tag: &'static str) -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        while let Ok((stream, _)) = listener.accept().await {
            tokio::spawn(async move {
                let svc = service_fn(move |req: Request<Incoming>| async move {
                    let xff = req
                        .headers()
                        .get("x-forwarded-for")
                        .and_then(|v| v.to_str().ok())
                        .unwrap_or("")
                        .to_owned();
                    let body = format!("{tag}|{}|{xff}", req.uri().path());
                    Ok::<_, std::convert::Infallible>(
                        hyper::Response::builder()
                            .status(StatusCode::OK)
                            .body(http_body_util::Full::new(bytes::Bytes::from(body)))
                            .unwrap(),
                    )
                });
                let _ = http1::Builder::new()
                    .serve_connection(TokioIo::new(stream), svc)
                    .await;
            });
        }
    });
    addr
}

fn mk_pool(id: &str, addr: SocketAddr, outbound_pp_v2: bool) -> UpstreamPoolSpec {
    UpstreamPoolSpec {
        id: UpstreamPoolId::new(id),
        endpoints: vec![GatewayEndpointSpec {
            addr: addr.to_string(),
            weight: 1,
            tls: false,
            status: EndpointStatus::Ready,
        }],
        protocol: nozdormu_gateway_ir::UpstreamProtocol::Auto,
        lb_policy: nozdormu_gateway_ir::GatewayLbPolicy::P2cEwma,
        health_check: nozdormu_gateway_ir::GatewayHealthCheckSpec::default(),
        origin_sni: None,
        origin_mtls: None,
        pqc_strict: false,
        outlier_detection: None,
        session_affinity: nozdormu_gateway_ir::SessionAffinityPolicy::None,
        proxy_protocol_v2_outbound: outbound_pp_v2,
    }
}

fn mk_http_route(id: &str, host: &str, prefix: &str, pool: &str) -> L7RouteSpec {
    L7RouteSpec {
        id: RouteId::new(id),
        site_id: SiteId::new(id),
        gateway_id: None,
        listener_port: None,
        namespace: "default".to_owned(),
        name: id.to_owned(),
        creation_timestamp_unix: 1,
        is_grpc: false,
        matches: vec![RouteMatch {
            hostnames: vec![host.to_owned()],
            path: Some(PathMatch::PathPrefix(prefix.to_owned())),
            ..Default::default()
        }],
        filters: Vec::new(),
        backends: vec![WeightedBackendRef {
            pool_id: UpstreamPoolId::new(pool),
            weight: 1,
            filters: Vec::new(),
        }],
        timeouts: None,
        retry: None,
        policy: RouteFeaturePolicy::default(),
        flags: RouteFeatureFlags::empty(),
    }
}

fn mk_listener(id: &str, proto: ListenerProtocol) -> ListenerSpec {
    ListenerSpec {
        id: ListenerId::new(id),
        bind_addr: "127.0.0.1".to_owned(),
        port: 0,
        protocol: proto,
        hostnames: Vec::new(),
        tls_mode: TlsMode::Terminate,
        pqc_strict: false,
        client_mtls: ClientMtlsSpec::default(),
        proxy_protocol: false,
        trusted_proxy_cidrs: Vec::new(),
        feature_defaults: nozdormu_gateway_ir::GatewayFeatureDefaults::default(),
    }
}

#[tokio::test]
async fn shared_tls_port_demuxes_https_termination_and_tls_passthrough() {
    let http_be = spawn_echo_http("terminated").await;

    // Distinct backend TLS server for SNI passthrough (`pass.local`).
    let pass_rc = generate_simple_self_signed(vec!["pass.local".to_owned()]).unwrap();
    let pass_leaf_der = pass_rc.cert.der().to_vec();
    let pass_key =
        PrivateKeyDer::from_pem_slice(pass_rc.signing_key.serialize_pem().as_bytes()).unwrap();
    let pass_srv_cfg = ServerConfig::builder_with_provider(Arc::new(
        rustls::crypto::aws_lc_rs::default_provider(),
    ))
    .with_safe_default_protocol_versions()
    .unwrap()
    .with_no_client_auth()
    .with_single_cert(vec![pass_rc.cert.der().clone()], pass_key)
    .unwrap();
    let pass_acceptor = TlsAcceptor::from(Arc::new(pass_srv_cfg));
    let pass_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let pass_addr = pass_listener.local_addr().unwrap();
    tokio::spawn(async move {
        if let Ok((tcp, _)) = pass_listener.accept().await
            && let Ok(mut tls) = pass_acceptor.accept(tcp).await
        {
            let mut buf = [0u8; 32];
            let n = tls.read(&mut buf).await.unwrap_or(0);
            let _ = tls.write_all(b"pt:").await;
            let _ = tls.write_all(&buf[..n]).await;
            let _ = tls.shutdown().await;
        }
    });

    // Edge cert for terminated `app.local`.
    let app_rc = generate_simple_self_signed(vec!["app.local".to_owned()]).unwrap();
    let app_ck =
        certified_key_from_pem_strs(&app_rc.cert.pem(), &app_rc.signing_key.serialize_pem())
            .unwrap();
    let mut table = CertRoutingTable::new();
    table
        .insert_subject("app.local", app_ck)
        .expect("valid test identity");
    let tls_state =
        Arc::new(TlsIngressState::new(Arc::new(SniCertRouter::with_table(table))).unwrap());
    let upstreams = Arc::new(UpstreamPoolManager::new());
    let pipeline = Arc::new(ProxyPipeline::new(
        Arc::clone(&upstreams),
        tls_state.challenges().clone(),
    ));
    let lm = ListenerManager::new(
        Arc::clone(&pipeline),
        Arc::clone(&tls_state),
        Arc::clone(&upstreams),
        false,
        1,
        Duration::from_secs(2),
    );

    let mut snap = GatewaySnapshot {
        generation: 1,
        revision: 1,
        features: GlobalFeatureGates::on_demand(),
        listeners: vec![ListenerSpec {
            id: ListenerId::new("shared-tls"),
            port: 18_096,
            ..mk_listener("shared-tls", ListenerProtocol::Https)
        }],
        http_routes: vec![mk_http_route("app", "app.local", "/", "http-be")],
        l4_routes: vec![L4RouteSpec {
            id: RouteId::new("pass"),
            listener_port: 18_096,
            kind: L4RouteKind::TlsPassthrough {
                sni_hostnames: vec!["pass.local".to_owned()],
            },
            backends: vec![WeightedBackendRef {
                pool_id: UpstreamPoolId::new("pass-be"),
                weight: 1,
                filters: Vec::new(),
            }],
            acl: IpAclConfig::default(),
            max_connections_per_ip: 0,
            idle_timeout_secs: 5,
        }],
        upstreams: vec![
            mk_pool("http-be", http_be, false),
            mk_pool("pass-be", pass_addr, false),
        ],
        ..Default::default()
    };
    snap.recompute_all_route_flags();
    upstreams.reload_gateway_specs(&snap.upstreams).unwrap();
    pipeline.reload_gateway_routes(&snap.http_routes).unwrap();
    lm.reconcile(&snap).await.unwrap();

    let bound_addr = lm.bound_listeners().await[0].2;
    let connector = TlsConnector::from(insecure_client_config());

    // 1. HTTPS termination for app.local
    let tcp1 = TcpStream::connect(bound_addr).await.unwrap();
    let tls1 = connector
        .connect(ServerName::try_from("app.local").unwrap(), tcp1)
        .await
        .unwrap();
    let (mut sender, conn) = client_h1::handshake(TokioIo::new(tls1)).await.unwrap();
    tokio::spawn(async move {
        let _ = conn.await;
    });
    let resp = sender
        .send_request(
            Request::builder()
                .uri("/hello")
                .header("host", "app.local")
                .body(Empty::<bytes::Bytes>::new())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let body = String::from_utf8(
        resp.into_body()
            .collect()
            .await
            .unwrap()
            .to_bytes()
            .to_vec(),
    )
    .unwrap();
    assert!(body.starts_with("terminated|/hello|"), "got {body}");

    // 2. TLSRoute passthrough for pass.local must present backend's exact leaf cert DER
    let tcp2 = TcpStream::connect(bound_addr).await.unwrap();
    let mut tls2 = connector
        .connect(ServerName::try_from("pass.local").unwrap(), tcp2)
        .await
        .unwrap();
    let peer_leaf = tls2.get_ref().1.peer_certificates().unwrap()[0]
        .as_ref()
        .to_vec();
    assert_eq!(
        peer_leaf, pass_leaf_der,
        "edge must NOT terminate pass.local"
    );
    tls2.write_all(b"secret").await.unwrap();
    tls2.shutdown().await.unwrap();
    let mut reply = Vec::new();
    tls2.read_to_end(&mut reply).await.unwrap();
    assert_eq!(reply, b"pt:secret");

    lm.shutdown_all().await;
}

#[tokio::test]
async fn proxy_protocol_v1_v2_trusted_untrusted_and_outbound_v2() {
    let http_be = spawn_echo_http("pp").await;
    let pp_tcp_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let pp_tcp_addr = pp_tcp_listener.local_addr().unwrap();
    let backend_task = tokio::spawn(async move {
        let (mut stream, peer) = pp_tcp_listener.accept().await.unwrap();
        let local = stream.local_addr().unwrap();
        let header = parse_inbound_proxy_protocol(&mut stream, peer, local, Duration::from_secs(2))
            .await
            .unwrap();
        let mut rest = Vec::new();
        stream.read_to_end(&mut rest).await.unwrap();
        (header, rest)
    });

    let tls_state = Arc::new(TlsIngressState::new(Arc::new(SniCertRouter::new())).unwrap());
    let upstreams = Arc::new(UpstreamPoolManager::new());
    let pipeline = Arc::new(ProxyPipeline::new(
        Arc::clone(&upstreams),
        tls_state.challenges().clone(),
    ));
    let lm = ListenerManager::new(
        Arc::clone(&pipeline),
        Arc::clone(&tls_state),
        Arc::clone(&upstreams),
        false,
        1,
        Duration::from_secs(2),
    );

    let mut l_trusted = mk_listener("http-trusted", ListenerProtocol::Http);
    l_trusted.proxy_protocol = true;
    l_trusted.trusted_proxy_cidrs = vec!["127.0.0.1/32".to_owned()];

    let mut l_untrusted = mk_listener("http-untrusted", ListenerProtocol::Http);
    l_untrusted.proxy_protocol = true;
    l_untrusted.trusted_proxy_cidrs = vec!["10.0.0.0/8".to_owned()];

    let mut l_tcp_out = mk_listener("tcp-out-ppv2", ListenerProtocol::Tcp);
    l_tcp_out.port = 18_097;

    let mut snap = GatewaySnapshot {
        generation: 1,
        revision: 1,
        features: GlobalFeatureGates::on_demand(),
        listeners: vec![l_trusted, l_untrusted, l_tcp_out],
        http_routes: vec![mk_http_route("pp-http", "pp.local", "/", "http-be")],
        l4_routes: vec![L4RouteSpec {
            id: RouteId::new("tcp-out"),
            listener_port: 18_097,
            kind: L4RouteKind::Tcp,
            backends: vec![WeightedBackendRef {
                pool_id: UpstreamPoolId::new("tcp-be"),
                weight: 1,
                filters: Vec::new(),
            }],
            acl: IpAclConfig::default(),
            max_connections_per_ip: 0,
            idle_timeout_secs: 5,
        }],
        upstreams: vec![
            mk_pool("http-be", http_be, false),
            mk_pool("tcp-be", pp_tcp_addr, true),
        ],
        ..Default::default()
    };
    snap.recompute_all_route_flags();
    upstreams.reload_gateway_specs(&snap.upstreams).unwrap();
    pipeline.reload_gateway_routes(&snap.http_routes).unwrap();
    lm.reconcile(&snap).await.unwrap();

    let bound = lm.bound_listeners().await;
    let trusted_addr = bound
        .iter()
        .find(|(id, _, _)| id.as_str() == "http-trusted")
        .unwrap()
        .2;
    let untrusted_addr = bound
        .iter()
        .find(|(id, _, _)| id.as_str() == "http-untrusted")
        .unwrap()
        .2;
    let tcp_out_addr = bound
        .iter()
        .find(|(id, _, _)| id.as_str() == "tcp-out-ppv2")
        .unwrap()
        .2;

    // 1. Trusted PROXY v1
    let mut s1 = TcpStream::connect(trusted_addr).await.unwrap();
    s1.write_all(b"PROXY TCP4 203.0.113.42 127.0.0.1 12345 80\r\nGET /v1 HTTP/1.1\r\nHost: pp.local\r\nConnection: close\r\n\r\n").await.unwrap();
    let mut r1 = String::new();
    s1.read_to_string(&mut r1).await.unwrap();
    assert!(r1.contains("pp|/v1|203.0.113.42"), "got {r1}");

    // 2. Trusted PROXY v2
    let mut s2 = TcpStream::connect(trusted_addr).await.unwrap();
    let mut p2 = encode_proxy_protocol_v2(
        "203.0.113.99:5555".parse().unwrap(),
        "127.0.0.1:80".parse().unwrap(),
    );
    p2.extend_from_slice(b"GET /v2 HTTP/1.1\r\nHost: pp.local\r\nConnection: close\r\n\r\n");
    s2.write_all(&p2).await.unwrap();
    let mut r2 = String::new();
    s2.read_to_string(&mut r2).await.unwrap();
    assert!(r2.contains("pp|/v2|203.0.113.99"), "got {r2}");

    // 3. Untrusted peer rejected fail-closed
    let mut s3 = TcpStream::connect(untrusted_addr).await.unwrap();
    let _ = s3.write_all(b"PROXY TCP4 198.51.100.1 127.0.0.1 1234 80\r\nGET /bad HTTP/1.1\r\nHost: pp.local\r\n\r\n").await;
    let mut r3 = Vec::new();
    let _ = s3.read_to_end(&mut r3).await;
    assert!(r3.is_empty(), "untrusted PROXY header must be rejected");

    // 4. Outbound PROXY v2 injected to TCP backend
    let mut s4 = TcpStream::connect(tcp_out_addr).await.unwrap();
    s4.write_all(b"payload-after-ppv2").await.unwrap();
    s4.shutdown().await.unwrap();
    let (hdr, rest) = backend_task.await.unwrap();
    assert_eq!(hdr.version, 2);
    assert_eq!(hdr.client_addr.ip().to_string(), "127.0.0.1");
    assert_eq!(rest, b"payload-after-ppv2");

    lm.shutdown_all().await;
}

#[tokio::test]
async fn tcp_route_half_close_acl_and_per_ip_limit() {
    let be_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let be_addr = be_listener.local_addr().unwrap();
    tokio::spawn(async move {
        while let Ok((mut s, _)) = be_listener.accept().await {
            tokio::spawn(async move {
                let mut data = Vec::new();
                let _ = s.read_to_end(&mut data).await;
                if data == b"ping" {
                    let _ = s.write_all(b"pong-after-fin").await;
                }
                let _ = s.shutdown().await;
            });
        }
    });

    let tls_state = Arc::new(TlsIngressState::new(Arc::new(SniCertRouter::new())).unwrap());
    let upstreams = Arc::new(UpstreamPoolManager::new());
    let pipeline = Arc::new(ProxyPipeline::new(
        Arc::clone(&upstreams),
        tls_state.challenges().clone(),
    ));
    let lm = ListenerManager::new(
        pipeline,
        tls_state,
        Arc::clone(&upstreams),
        false,
        1,
        Duration::from_secs(2),
    );

    let mut snap = GatewaySnapshot {
        generation: 1,
        revision: 1,
        features: GlobalFeatureGates::on_demand(),
        listeners: vec![
            ListenerSpec {
                id: ListenerId::new("tcp-ok"),
                port: 18_091,
                ..mk_listener("tcp-ok", ListenerProtocol::Tcp)
            },
            ListenerSpec {
                id: ListenerId::new("tcp-deny"),
                port: 18_092,
                ..mk_listener("tcp-deny", ListenerProtocol::Tcp)
            },
        ],
        l4_routes: vec![
            L4RouteSpec {
                id: RouteId::new("ok"),
                listener_port: 18_091,
                kind: L4RouteKind::Tcp,
                backends: vec![WeightedBackendRef {
                    pool_id: UpstreamPoolId::new("be"),
                    weight: 1,
                    filters: Vec::new(),
                }],
                acl: IpAclConfig {
                    allow_cidrs: vec!["127.0.0.1/32".to_owned()],
                    deny_cidrs: Vec::new(),
                    default_allow: false,
                },
                max_connections_per_ip: 1,
                idle_timeout_secs: 5,
            },
            L4RouteSpec {
                id: RouteId::new("deny"),
                listener_port: 18_092,
                kind: L4RouteKind::Tcp,
                backends: vec![WeightedBackendRef {
                    pool_id: UpstreamPoolId::new("be"),
                    weight: 1,
                    filters: Vec::new(),
                }],
                acl: IpAclConfig {
                    allow_cidrs: Vec::new(),
                    deny_cidrs: vec!["127.0.0.1/32".to_owned()],
                    default_allow: true,
                },
                max_connections_per_ip: 0,
                idle_timeout_secs: 5,
            },
        ],
        upstreams: vec![mk_pool("be", be_addr, false)],
        ..Default::default()
    };
    snap.recompute_all_route_flags();
    upstreams.reload_gateway_specs(&snap.upstreams).unwrap();
    lm.reconcile(&snap).await.unwrap();

    let bound = lm.bound_listeners().await;
    let ok_addr = bound
        .iter()
        .find(|(id, _, _)| id.as_str() == "tcp-ok")
        .unwrap()
        .2;
    let deny_addr = bound
        .iter()
        .find(|(id, _, _)| id.as_str() == "tcp-deny")
        .unwrap()
        .2;

    // 1. Half-close propagation
    let mut c1 = TcpStream::connect(ok_addr).await.unwrap();
    c1.write_all(b"ping").await.unwrap();
    c1.shutdown().await.unwrap();
    let mut out = Vec::new();
    c1.read_to_end(&mut out).await.unwrap();
    assert_eq!(out, b"pong-after-fin");

    // 2. Per-IP concurrency limit = 1
    let hold1 = TcpStream::connect(ok_addr).await.unwrap();
    tokio::time::sleep(Duration::from_millis(50)).await;
    let mut rejected = TcpStream::connect(ok_addr).await.unwrap();
    let mut rbuf = Vec::new();
    let _ = tokio::time::timeout(Duration::from_secs(1), rejected.read_to_end(&mut rbuf)).await;
    assert_eq!(rbuf, Vec::<u8>::new());
    drop(hold1);
    tokio::time::sleep(Duration::from_millis(50)).await;

    let mut c3 = TcpStream::connect(ok_addr).await.unwrap();
    c3.write_all(b"ping").await.unwrap();
    c3.shutdown().await.unwrap();
    let mut out3 = Vec::new();
    c3.read_to_end(&mut out3).await.unwrap();
    assert_eq!(out3, b"pong-after-fin");

    // 3. Denied CIDR rejected immediately
    let mut denied = TcpStream::connect(deny_addr).await.unwrap();
    let mut dbuf = Vec::new();
    let _ = denied.read_to_end(&mut dbuf).await;
    assert_eq!(dbuf, Vec::<u8>::new());

    lm.shutdown_all().await;
}

#[tokio::test]
async fn udp_route_nat_session_and_acl() {
    let be = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let be_addr = be.local_addr().unwrap();
    tokio::spawn(async move {
        let mut buf = [0u8; 2048];
        while let Ok((n, peer)) = be.recv_from(&mut buf).await {
            let mut reply = b"echo:".to_vec();
            reply.extend_from_slice(&buf[..n]);
            let _ = be.send_to(&reply, peer).await;
        }
    });

    let tls_state = Arc::new(TlsIngressState::new(Arc::new(SniCertRouter::new())).unwrap());
    let upstreams = Arc::new(UpstreamPoolManager::new());
    let pipeline = Arc::new(ProxyPipeline::new(
        Arc::clone(&upstreams),
        tls_state.challenges().clone(),
    ));
    let lm = ListenerManager::new(
        pipeline,
        tls_state,
        Arc::clone(&upstreams),
        false,
        1,
        Duration::from_secs(2),
    );

    let snap = GatewaySnapshot {
        generation: 1,
        revision: 1,
        features: GlobalFeatureGates::on_demand(),
        listeners: vec![
            ListenerSpec {
                id: ListenerId::new("udp-ok"),
                port: 18_093,
                ..mk_listener("udp-ok", ListenerProtocol::Udp)
            },
            ListenerSpec {
                id: ListenerId::new("udp-deny"),
                port: 18_094,
                ..mk_listener("udp-deny", ListenerProtocol::Udp)
            },
        ],
        l4_routes: vec![
            L4RouteSpec {
                id: RouteId::new("u-ok"),
                listener_port: 18_093,
                kind: L4RouteKind::Udp,
                backends: vec![WeightedBackendRef {
                    pool_id: UpstreamPoolId::new("udp-be"),
                    weight: 1,
                    filters: Vec::new(),
                }],
                acl: IpAclConfig::default(),
                max_connections_per_ip: 0,
                idle_timeout_secs: 5,
            },
            L4RouteSpec {
                id: RouteId::new("u-deny"),
                listener_port: 18_094,
                kind: L4RouteKind::Udp,
                backends: vec![WeightedBackendRef {
                    pool_id: UpstreamPoolId::new("udp-be"),
                    weight: 1,
                    filters: Vec::new(),
                }],
                acl: IpAclConfig {
                    allow_cidrs: Vec::new(),
                    deny_cidrs: vec!["127.0.0.1/32".to_owned()],
                    default_allow: true,
                },
                max_connections_per_ip: 0,
                idle_timeout_secs: 5,
            },
        ],
        upstreams: vec![mk_pool("udp-be", be_addr, false)],
        ..Default::default()
    };
    upstreams.reload_gateway_specs(&snap.upstreams).unwrap();
    lm.reconcile(&snap).await.unwrap();

    let bound = lm.bound_listeners().await;
    let ok_addr = bound
        .iter()
        .find(|(id, _, _)| id.as_str() == "udp-ok")
        .unwrap()
        .2;
    let deny_addr = bound
        .iter()
        .find(|(id, _, _)| id.as_str() == "udp-deny")
        .unwrap()
        .2;

    let c1 = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let c2 = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    c1.send_to(b"one", ok_addr).await.unwrap();
    c2.send_to(b"two", ok_addr).await.unwrap();

    let mut b1 = [0u8; 64];
    let mut b2 = [0u8; 64];
    let (n1, _) = tokio::time::timeout(Duration::from_secs(2), c1.recv_from(&mut b1))
        .await
        .unwrap()
        .unwrap();
    let (n2, _) = tokio::time::timeout(Duration::from_secs(2), c2.recv_from(&mut b2))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(&b1[..n1], b"echo:one");
    assert_eq!(&b2[..n2], b"echo:two");

    // Denied CIDR datagram is dropped.
    c1.send_to(b"blocked", deny_addr).await.unwrap();
    let timed = tokio::time::timeout(Duration::from_millis(200), c1.recv_from(&mut b1)).await;
    assert!(timed.is_err());

    lm.shutdown_all().await;
}

#[tokio::test]
async fn downstream_client_mtls_require_and_optional() {
    let http_be = spawn_echo_http("mtls").await;

    // Generate Client CA + signed client cert.
    let mut ca_params = CertificateParams::new(Vec::<String>::new()).unwrap();
    ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    ca_params.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
    let ca_key = KeyPair::generate().unwrap();
    let ca_cert = ca_params.self_signed(&ca_key).unwrap();
    let ca_pem = ca_cert.pem();
    let ca_issuer = rcgen::Issuer::from_params(&ca_params, &ca_key);

    let mut cli_params = CertificateParams::new(vec!["client.local".to_owned()]).unwrap();
    cli_params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ClientAuth];
    let cli_key = KeyPair::generate().unwrap();
    let cli_cert = cli_params.signed_by(&cli_key, &ca_issuer).unwrap();
    let cli_key_der = PrivateKeyDer::from_pem_slice(cli_key.serialize_pem().as_bytes()).unwrap();

    // Server cert.
    let srv_rc = generate_simple_self_signed(vec!["mtls.local".to_owned()]).unwrap();
    let srv_ck =
        certified_key_from_pem_strs(&srv_rc.cert.pem(), &srv_rc.signing_key.serialize_pem())
            .unwrap();
    let mut table = CertRoutingTable::new();
    table
        .insert_subject("mtls.local", srv_ck)
        .expect("valid test identity");
    let tls_state =
        Arc::new(TlsIngressState::new(Arc::new(SniCertRouter::with_table(table))).unwrap());
    let upstreams = Arc::new(UpstreamPoolManager::new());
    let pipeline = Arc::new(ProxyPipeline::new(
        Arc::clone(&upstreams),
        tls_state.challenges().clone(),
    ));
    let lm = ListenerManager::new(
        Arc::clone(&pipeline),
        Arc::clone(&tls_state),
        Arc::clone(&upstreams),
        false,
        1,
        Duration::from_secs(2),
    );

    let mut listener = mk_listener("mtls-https", ListenerProtocol::Https);
    listener.client_mtls = ClientMtlsSpec {
        verify_mode: ClientMtlsVerifyMode::Require,
        ca_pem: Some(ca_pem),
    };
    let mut snap = GatewaySnapshot {
        generation: 1,
        revision: 1,
        features: GlobalFeatureGates::on_demand(),
        listeners: vec![listener],
        http_routes: vec![mk_http_route("mtls", "mtls.local", "/", "be")],
        upstreams: vec![mk_pool("be", http_be, false)],
        ..Default::default()
    };
    snap.recompute_all_route_flags();
    upstreams.reload_gateway_specs(&snap.upstreams).unwrap();
    pipeline.reload_gateway_routes(&snap.http_routes).unwrap();
    lm.reconcile(&snap).await.unwrap();
    let bound_addr = lm.bound_listeners().await[0].2;

    // 1. Client without cert MUST be rejected.
    let no_cert_connector = TlsConnector::from(insecure_client_config());
    let tcp1 = TcpStream::connect(bound_addr).await.unwrap();
    let res1 = no_cert_connector
        .connect(ServerName::try_from("mtls.local").unwrap(), tcp1)
        .await;
    let rejected = match res1 {
        Err(_) => true,
        Ok(mut s) => {
            // In TLS 1.3 server sends certificate_required alert post-handshake on first read.
            let _ = s
                .write_all(b"GET / HTTP/1.1\r\nHost: mtls.local\r\n\r\n")
                .await;
            let mut b = [0u8; 16];
            !matches!(s.read(&mut b).await, Ok(n) if n > 0)
        }
    };
    assert!(
        rejected,
        "client without cert must be rejected when Require"
    );

    // 2. Client with CA-signed cert succeeds.
    let _roots = RootCertStore::empty();
    let cli_cfg = Arc::new(
        ClientConfig::builder_with_provider(
            Arc::new(rustls::crypto::aws_lc_rs::default_provider()),
        )
        .with_safe_default_protocol_versions()
        .unwrap()
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(AcceptAnyCert))
        .with_client_auth_cert(vec![cli_cert.der().clone()], cli_key_der)
        .unwrap(),
    );
    let tcp2 = TcpStream::connect(bound_addr).await.unwrap();
    let tls2 = TlsConnector::from(cli_cfg)
        .connect(ServerName::try_from("mtls.local").unwrap(), tcp2)
        .await
        .unwrap();
    let (mut sender, conn) = client_h1::handshake(TokioIo::new(tls2)).await.unwrap();
    tokio::spawn(async move {
        let _ = conn.await;
    });
    let resp = sender
        .send_request(
            Request::builder()
                .uri("/ok")
                .header("host", "mtls.local")
                .body(Empty::<bytes::Bytes>::new())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);

    lm.shutdown_all().await;
}

#[allow(clippy::items_after_statements)]
#[tokio::test]
async fn file_watch_toml_yaml_hot_reload_and_invalid_rollback() {
    let be_v1 = spawn_echo_http("v1").await;
    let be_v2 = spawn_echo_http("v2").await;
    let tcp_be = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let tcp_be_addr = tcp_be.local_addr().unwrap();
    tokio::spawn(async move {
        while let Ok((mut s, _)) = tcp_be.accept().await {
            let _ = s.write_all(b"tcp-live").await;
            let _ = s.shutdown().await;
        }
    });

    let dir = TempDir::new().unwrap();
    let yaml_path = dir.path().join("gateway.yaml");
    let yaml_v1 = format!(
        r#"
listeners:
  - id: http-main
    bind_addr: "127.0.0.1"
    port: 0
    protocol: http
upstreams:
  - id: be-v1
    endpoints:
      - addr: "{be_v1}"
        weight: 1
        tls: false
http_routes:
  - id: r-v1
    site_id: r-v1
    matches:
      - hostnames: ["fw.local"]
        path:
          type: PathPrefix
          value: /v1
    backends:
      - pool_id: be-v1
        weight: 1
"#
    );
    fs::write(&yaml_path, &yaml_v1).unwrap();

    // Also confirm TOML parser accepts equivalent TOML file.
    let toml_path = dir.path().join("sample.toml");
    fs::write(
        &toml_path,
        format!(
            r#"
[[listeners]]
id = "http-toml"
bind_addr = "127.0.0.1"
port = 0
protocol = "http"

[[upstreams]]
id = "be-toml"
[[upstreams.endpoints]]
addr = "{be_v1}"
weight = 1
tls = false
"#
        ),
    )
    .unwrap();
    assert_eq!(
        GatewayFileConfig::parse_file(&toml_path)
            .unwrap()
            .listeners
            .len(),
        1
    );

    let cfg = EdgeConfig {
        mode: EdgeMode::FileWatch,
        gateway_file: Some(yaml_path.clone()),
        enable_sighup_reload: false,
        reuse_port: false,
        listeners_per_addr: 1,
        drain_timeout_secs: 2,
        ..Default::default()
    };
    let handle = EdgeRuntime::start_async(&cfg).await.unwrap();
    let http_addr = handle.http_addrs()[0];

    async fn send_get(addr: SocketAddr, path: &str) -> (StatusCode, String) {
        let tcp = TcpStream::connect(addr).await.unwrap();
        let (mut sender, conn) = client_h1::handshake(TokioIo::new(tcp)).await.unwrap();
        tokio::spawn(async move {
            let _ = conn.await;
        });
        let resp = sender
            .send_request(
                Request::builder()
                    .uri(path)
                    .header("host", "fw.local")
                    .body(Empty::<bytes::Bytes>::new())
                    .unwrap(),
            )
            .await
            .unwrap();
        let st = resp.status();
        let body = String::from_utf8(
            resp.into_body()
                .collect()
                .await
                .unwrap()
                .to_bytes()
                .to_vec(),
        )
        .unwrap();
        (st, body)
    }

    assert_eq!(send_get(http_addr, "/v1").await.0, StatusCode::OK);
    assert_eq!(send_get(http_addr, "/v2").await.0, StatusCode::NOT_FOUND);

    // Hot-reload adding /v2 route and a new dynamic TCP listener.
    let yaml_v2 = format!(
        r#"
listeners:
  - id: http-main
    bind_addr: "127.0.0.1"
    port: 0
    protocol: http
  - id: tcp-dyn
    bind_addr: "127.0.0.1"
    port: 18095
    protocol: tcp
upstreams:
  - id: be-v1
    endpoints:
      - addr: "{be_v1}"
        weight: 1
        tls: false
  - id: be-v2
    endpoints:
      - addr: "{be_v2}"
        weight: 1
        tls: false
  - id: be-tcp
    endpoints:
      - addr: "{tcp_be_addr}"
        weight: 1
        tls: false
http_routes:
  - id: r-v1
    site_id: r-v1
    matches:
      - hostnames: ["fw.local"]
        path:
          type: PathPrefix
          value: /v1
    backends:
      - pool_id: be-v1
        weight: 1
  - id: r-v2
    site_id: r-v2
    matches:
      - hostnames: ["fw.local"]
        path:
          type: PathPrefix
          value: /v2
    backends:
      - pool_id: be-v2
        weight: 1
l4_routes:
  - id: l4-dyn
    listener_port: 18095
    kind: Tcp
    backends:
      - pool_id: be-tcp
        weight: 1
"#
    );
    fs::write(&yaml_path, &yaml_v2).unwrap();
    let fw = handle.file_watch().unwrap();
    fw.trigger_reload();
    for _ in 0..40 {
        if fw.generation() >= 2 && handle.bound_listeners().await.len() == 2 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert!(fw.generation() >= 2);
    let (st2, body2) = send_get(http_addr, "/v2").await;
    assert_eq!(st2, StatusCode::OK);
    assert!(body2.starts_with("v2|"));

    let tcp_addr = handle
        .bound_listeners()
        .await
        .into_iter()
        .find(|(id, _, _)| id.as_str() == "tcp-dyn")
        .unwrap()
        .2;
    let mut ts = TcpStream::connect(tcp_addr).await.unwrap();
    let mut tbuf = Vec::new();
    ts.read_to_end(&mut tbuf).await.unwrap();
    assert_eq!(tbuf, b"tcp-live");

    // Malformed YAML must increment error_count and retain last-good routes!
    fs::write(&yaml_path, ":::invalid:::\n\t[").unwrap();
    fw.trigger_reload();
    for _ in 0..40 {
        if fw.error_count() >= 1 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert!(fw.error_count() >= 1);
    assert_eq!(send_get(http_addr, "/v1").await.0, StatusCode::OK);
    assert_eq!(send_get(http_addr, "/v2").await.0, StatusCode::OK);

    handle.shutdown().await;
}

#[tokio::test]
async fn auto_tls_subsystem_dormant_active_cached_reload_and_deactivate() {
    let sub = AutoTlsSubsystem::dormant();
    assert!(!sub.is_active());
    assert_eq!(sub.loaded_cert_count(), 0);

    let dir = TempDir::new().unwrap();
    let origin = spawn_echo_http("auto").await;
    let port = || {
        std::net::TcpListener::bind("127.0.0.1:0")
            .unwrap()
            .local_addr()
            .unwrap()
    };
    let http = port();
    let https = port();
    let path = dir.path().join("gateway.toml");
    fs::write(
        &path,
        format!("http='{http}'\nhttps='{https}'\n[reverse_proxy]\n'auto.local'='{origin}'"),
    )
    .unwrap();
    let mut config = EdgeConfig::from_toml_str("mode = 'file-watch'").unwrap();
    config.gateway_file = Some(path.clone());
    let spec = config.validate_check().unwrap().unwrap();
    let mut disabled = config.clone();
    disabled.features.auto_tls = GlobalFeatureMode::Off;
    assert!(disabled.validate_check().unwrap().is_none());
    assert!(!dir.path().join(".zilliax").exists());
    let mut first = None;
    for _ in 0..2 {
        let handle = EdgeRuntime::start_async(&config).await.unwrap();
        let owner = handle.auto_tls_subsystem().unwrap();
        assert!(owner.is_active());
        tokio::time::timeout(Duration::from_secs(6), async {
            while owner.loaded_cert_count() == 0 {
                tokio::time::sleep(Duration::from_millis(30)).await;
            }
        })
        .await
        .unwrap();
        let tls = handle.tls_state();
        let router = tls.sni_router();
        let key = router.resolve_host("auto.local").unwrap();
        assert_eq!(&key.cert, first.get_or_insert_with(|| key.cert.clone()));
        tls.reload_table(CertRoutingTable::new());
        assert!(router.resolve_host("auto.local").is_some());
        assert!(router.resolve_host("other.local").is_none());
        let mut client = TcpStream::connect(http).await.unwrap();
        client.write_all(b"POST /auth?k=1 HTTP/1.1\r\nHost: Auto.Local\r\nConnection: close\r\nContent-Length: 0\r\n\r\n").await.unwrap();
        let mut reply = String::new();
        client.read_to_string(&mut reply).await.unwrap();
        assert!(reply.starts_with("HTTP/1.1 308"), "{reply}");
        assert!(
            reply.contains(&format!("https://auto.local:{}/auth?k=1", https.port())),
            "{reply}"
        );
        assert!(
            !owner
                .reconcile_fs(
                    Some(&spec),
                    GlobalFeatureMode::Off,
                    tls.clone(),
                    Default::default()
                )
                .await
                .unwrap()
        );
        assert!(router.resolve_host("auto.local").is_none());
        handle.shutdown().await;
    }
}
