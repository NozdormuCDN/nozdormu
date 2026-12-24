//! Phase 5a end-to-end tests:
//! - Backward-compatible `postcard` framing for legacy V1/V2 + additive V3 frames (`O <-> A'`)
//! - Stateless `nozdormu-k8s-ctrl` pushing `GatewaySnapshotV3` + fast `EndpointDeltaV3` over mTLS
//!   HTTP/2 `WatchHub` to a live `nozdormu-edge` `EdgeAgent` + `GatewayApplier` data plane.

#![allow(clippy::expect_used, clippy::unwrap_used, clippy::too_many_lines)]

use std::collections::BTreeMap;
use std::convert::Infallible;
use std::fs;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use bytes::Bytes;
use http::{Method, Request, Response, StatusCode};
use http_body_util::combinators::BoxBody;
use http_body_util::{BodyExt as _, Full};
use hyper::body::{Frame, Incoming};
use hyper::client::conn::http1 as client_h1;
use hyper::server::conn::http1;
use hyper::service::service_fn;
use hyper_util::rt::TokioIo;
use nozdormu_edge::GatewayApplier;
use nozdormu_edge_acme::AutoTlsSubsystem;
use nozdormu_edge_agent::{AgentConfig, AgentStatus, EdgeAgent, MetricsRegistry};
use nozdormu_edge_cache::{CacheConfig, CacheEngine, CacheSubsystem};
use nozdormu_edge_proxy::ProxyPipeline;
use nozdormu_edge_tls::{SniCertRouter, TlsIngressState};
use nozdormu_edge_upstream::UpstreamPoolManager;
use nozdormu_edge_waf::{WafProfilePool, WafSubsystem, noop_audit_sink};
use nozdormu_gateway_ir::GlobalFeatureGates;
use nozdormu_gateway_k8s::KubeProviderConfig;
use nozdormu_gateway_l4::ListenerManager;
use nozdormu_k8s_client::{KubeClient, KubeClientConfig};
use nozdormu_k8s_ctrl::{K8sCtrlConfig, K8sCtrlServer};
use nozdormu_proto::{
    CAP_GATEWAY_V3, CtrlToEdgeFrame, DEFAULT_MAX_FRAME_BYTES, NodeId, decode_frame_with_limit,
    encode_frame,
};
use parking_lot::Mutex;
use rcgen::{BasicConstraints, CertificateParams, IsCa, Issuer, KeyPair};
use serde_json::{Value, json};
use tempfile::TempDir;
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{broadcast, mpsc};

#[derive(Default)]
struct MockState {
    objects: BTreeMap<String, Value>,
    rv: u64,
}

struct MockApi {
    addr: SocketAddr,
    state: Arc<Mutex<MockState>>,
    watch_tx: broadcast::Sender<(String, String)>,
}

impl MockApi {
    async fn start() -> Self {
        let state = Arc::new(Mutex::new(MockState {
            rv: 1,
            ..Default::default()
        }));
        let (watch_tx, _) = broadcast::channel(128);
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let st_srv = Arc::clone(&state);
        let wtx_srv = watch_tx.clone();
        tokio::spawn(async move {
            while let Ok((stream, _)) = listener.accept().await {
                let st = Arc::clone(&st_srv);
                let wtx = wtx_srv.clone();
                tokio::spawn(async move {
                    let svc = service_fn(move |req: Request<Incoming>| {
                        let st = Arc::clone(&st);
                        let wtx = wtx.clone();
                        async move { Ok::<_, Infallible>(handle_mock(req, st, wtx).await) }
                    });
                    let _ = http1::Builder::new()
                        .serve_connection(TokioIo::new(stream), svc)
                        .await;
                });
            }
        });
        Self {
            addr,
            state,
            watch_tx,
        }
    }

    fn base_url(&self) -> String {
        format!("http://{}", self.addr)
    }

    fn put_event(&self, kind: &str, item_path: &str, mut obj: Value) {
        let (col, line) = {
            let mut st = self.state.lock();
            st.rv += 1;
            obj["metadata"]["resourceVersion"] = json!(st.rv.to_string());
            st.objects.insert(item_path.to_owned(), obj.clone());
            let col = item_path
                .rsplit_once('/')
                .map_or_else(|| item_path.to_owned(), |(p, _)| p.to_owned());
            let line = format!("{}\n", json!({ "type": kind, "object": obj }));
            (col, line)
        };
        let _ = self.watch_tx.send((col, line));
    }
}

struct ChanStream(mpsc::Receiver<Result<Frame<Bytes>, Infallible>>);

impl hyper::body::Body for ChanStream {
    type Data = Bytes;
    type Error = Infallible;

    fn poll_frame(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<Option<Result<Frame<Self::Data>, Self::Error>>> {
        self.0.poll_recv(cx)
    }
}

fn json_resp(status: StatusCode, val: &Value) -> Response<BoxBody<Bytes, Infallible>> {
    Response::builder()
        .status(status)
        .header("content-type", "application/json")
        .body(Full::new(Bytes::from(serde_json::to_vec(val).unwrap())).boxed())
        .unwrap()
}

async fn handle_mock(
    req: Request<Incoming>,
    state: Arc<Mutex<MockState>>,
    watch_tx: broadcast::Sender<(String, String)>,
) -> Response<BoxBody<Bytes, Infallible>> {
    let method = req.method().clone();
    let path = req.uri().path().to_owned();
    let query = req.uri().query().unwrap_or("").to_owned();

    if method == Method::GET && query.contains("watch=true") {
        let mut rx = watch_tx.subscribe();
        let (tx, body_rx) = mpsc::channel::<Result<Frame<Bytes>, Infallible>>(64);
        let col_match = path.clone();
        tokio::spawn(async move {
            let tail = col_match.rsplit('/').next().unwrap_or("").to_owned();
            while let Ok((col, line)) = rx.recv().await {
                let matches = col == col_match
                    || col.starts_with(&col_match)
                    || (!tail.is_empty() && col.ends_with(&format!("/{tail}")));
                if matches && tx.send(Ok(Frame::data(Bytes::from(line)))).await.is_err() {
                    break;
                }
            }
        });
        return Response::builder()
            .status(StatusCode::OK)
            .header("content-type", "application/json")
            .body(BoxBody::new(ChanStream(body_rx)))
            .unwrap();
    }

    let _ = req.into_body().collect().await;
    let st = state.lock();
    let rv_s = st.rv.to_string();
    let tail = path.rsplit('/').next().unwrap_or("");
    let items: Vec<Value> = st
        .objects
        .iter()
        .filter(|(k, _)| k.contains(&format!("/{tail}/")))
        .map(|(_, v)| v.clone())
        .collect();
    json_resp(
        StatusCode::OK,
        &json!({ "metadata": { "resourceVersion": rv_s }, "items": items }),
    )
}

async fn spawn_tag_backend(tag: &'static str) -> SocketAddr {
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = l.local_addr().unwrap();
    tokio::spawn(async move {
        while let Ok((s, _)) = l.accept().await {
            tokio::spawn(async move {
                let svc = service_fn(move |_req: Request<Incoming>| async move {
                    Ok::<_, Infallible>(
                        Response::builder()
                            .status(StatusCode::OK)
                            .body(Full::new(Bytes::from_static(tag.as_bytes())))
                            .unwrap(),
                    )
                });
                let _ = http1::Builder::new()
                    .serve_connection(TokioIo::new(s), svc)
                    .await;
            });
        }
    });
    addr
}

async fn http_get_body(addr: SocketAddr, host: &str, uri: &str) -> (StatusCode, String) {
    let tcp = TcpStream::connect(addr).await.unwrap();
    let (mut s, c) = client_h1::handshake(TokioIo::new(tcp)).await.unwrap();
    tokio::spawn(async move {
        let _ = c.await;
    });
    let r = s
        .send_request(
            Request::builder()
                .uri(uri)
                .header("host", host)
                .body(Full::new(Bytes::new()))
                .unwrap(),
        )
        .await
        .unwrap();
    let st = r.status();
    let body =
        String::from_utf8_lossy(&r.into_body().collect().await.unwrap().to_bytes()).into_owned();
    (st, body)
}

fn gen_mtls_bundle() -> (String, String, String, String, String) {
    let mut ca_params = CertificateParams::new(vec!["nozdormu-ca".to_owned()]).unwrap();
    ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    let ca_key = KeyPair::generate().unwrap();
    let ca_cert = ca_params.self_signed(&ca_key).unwrap();
    let ca_issuer = Issuer::from_params(&ca_params, &ca_key);

    let srv_params =
        CertificateParams::new(vec!["localhost".to_owned(), "127.0.0.1".to_owned()]).unwrap();
    let srv_key = KeyPair::generate().unwrap();
    let srv_cert = srv_params.signed_by(&srv_key, &ca_issuer).unwrap();

    let cli_params = CertificateParams::new(vec!["edge-k8s-01".to_owned()]).unwrap();
    let cli_key = KeyPair::generate().unwrap();
    let cli_cert = cli_params.signed_by(&cli_key, &ca_issuer).unwrap();

    (
        ca_cert.pem(),
        srv_cert.pem(),
        srv_key.serialize_pem(),
        cli_cert.pem(),
        cli_key.serialize_pem(),
    )
}

#[test]
fn proto_v3_frames_preserve_legacy_wire_compatibility() {
    let pong = CtrlToEdgeFrame::Pong(77);
    let bytes = encode_frame(&pong).unwrap();
    assert_eq!(
        decode_frame_with_limit::<CtrlToEdgeFrame>(&bytes, DEFAULT_MAX_FRAME_BYTES).unwrap(),
        pong
    );

    let snap_v3 = CtrlToEdgeFrame::GatewaySnapshotV3 {
        generation: 1,
        revision: 2,
        payload_json: b"{}".to_vec(),
    };
    let sbytes = encode_frame(&snap_v3).unwrap();
    assert_eq!(
        decode_frame_with_limit::<CtrlToEdgeFrame>(&sbytes, DEFAULT_MAX_FRAME_BYTES).unwrap(),
        snap_v3
    );
    assert_eq!(CAP_GATEWAY_V3, "gateway-v3");
}

#[tokio::test]
async fn stateless_k8s_ctrl_pushes_v3_snapshot_and_endpoint_delta_over_mtls() {
    let api = MockApi::start().await;
    let pod_a = spawn_tag_backend("pod-a-v3").await;
    let pod_b = spawn_tag_backend("pod-b-v3").await;

    api.put_event(
        "ADDED",
        "/apis/gateway.networking.k8s.io/v1/gatewayclasses/nozdormu",
        json!({ "metadata": { "name": "nozdormu" }, "spec": { "controllerName": "gateway.nozdormu.io/controller" } }),
    );
    api.put_event(
        "ADDED",
        "/apis/gateway.networking.k8s.io/v1/namespaces/app/gateways/main",
        json!({
            "metadata": { "name": "main", "namespace": "app", "generation": 1 },
            "spec": {
                "gatewayClassName": "nozdormu",
                "listeners": [{ "name": "http", "port": 18301, "protocol": "HTTP" }]
            }
        }),
    );
    api.put_event(
        "ADDED",
        "/api/v1/namespaces/app/services/svc",
        json!({
            "metadata": { "name": "svc", "namespace": "app" },
            "spec": { "ports": [{ "name": "http", "port": 80, "targetPort": pod_a.port() }] }
        }),
    );
    api.put_event(
        "ADDED",
        "/apis/discovery.k8s.io/v1/namespaces/app/endpointslices/svc-1",
        json!({
            "metadata": { "name": "svc-1", "namespace": "app", "labels": { "kubernetes.io/service-name": "svc" } },
            "addressType": "IPv4",
            "ports": [{ "name": "http", "port": pod_a.port() }],
            "endpoints": [{ "addresses": ["127.0.0.1"], "conditions": { "ready": true } }]
        }),
    );
    api.put_event(
        "ADDED",
        "/apis/gateway.networking.k8s.io/v1/namespaces/app/httproutes/web",
        json!({
            "metadata": { "name": "web", "namespace": "app", "generation": 1 },
            "spec": {
                "parentRefs": [{ "name": "main" }],
                "hostnames": ["v3.k8s.local"],
                "rules": [{ "matches": [{ "path": { "type": "PathPrefix", "value": "/" } }], "backendRefs": [{ "name": "svc", "port": 80 }] }]
            }
        }),
    );

    let (ca_pem, srv_cert, srv_key, cli_cert, cli_key) = gen_mtls_bundle();
    let kube_client = KubeClient::new(KubeClientConfig::plain(api.base_url())).unwrap();
    let ctrl = K8sCtrlServer::start(
        K8sCtrlConfig {
            listen_addr: "127.0.0.1:0".parse().unwrap(),
            cluster_ca_pem: ca_pem.clone(),
            server_cert_pem: srv_cert,
            server_key_pem: srv_key,
            provider: KubeProviderConfig {
                enable_status_updates: false,
                ..KubeProviderConfig::default()
            },
        },
        kube_client,
    )
    .await
    .unwrap();
    ctrl.wait_initial_sync().await;

    // Prepare Edge node state dir with pre-enrolled mTLS identity.
    let state_dir = TempDir::new().unwrap();
    fs::write(state_dir.path().join("cluster_ca.pem"), &ca_pem).unwrap();
    fs::write(state_dir.path().join("node_cert.pem"), &cli_cert).unwrap();
    fs::write(state_dir.path().join("node_key.pem"), &cli_key).unwrap();

    let upstreams = Arc::new(UpstreamPoolManager::new());
    let tls_state = Arc::new(TlsIngressState::new(Arc::new(SniCertRouter::new())).unwrap());
    let cache_cfg = CacheConfig {
        enabled: false,
        ..CacheConfig::default()
    };
    let cache_engine = Arc::new(CacheEngine::open(cache_cfg.clone()).unwrap());
    let cache_sub = Arc::new(CacheSubsystem::dormant(cache_cfg));
    let waf_pool = Arc::new(WafProfilePool::new());
    let waf_sub = Arc::new(WafSubsystem::dormant());
    let auto_tls = Arc::new(AutoTlsSubsystem::dormant());
    let metrics = Arc::new(MetricsRegistry::new());
    let admin_status = Arc::new(AgentStatus::default());
    let pipeline = Arc::new(
        ProxyPipeline::new(Arc::clone(&upstreams), tls_state.http01_responder().clone())
            .with_global_features(GlobalFeatureGates::on_demand())
            .with_cache_subsystem(Arc::clone(&cache_sub))
            .with_waf_subsystem(Arc::clone(&waf_sub))
            .with_waf_audit_sink(noop_audit_sink()),
    );
    let lm = Arc::new(ListenerManager::new(
        Arc::clone(&pipeline),
        Arc::clone(&tls_state),
        Arc::clone(&upstreams),
        false,
        1,
        Duration::from_secs(2),
    ));
    let applier = Arc::new(GatewayApplier::new(
        Arc::clone(&pipeline),
        Arc::clone(&upstreams),
        Arc::clone(&tls_state),
        Arc::clone(&cache_sub),
        Arc::clone(&waf_sub),
        Arc::clone(&lm),
        Arc::clone(&auto_tls),
        Arc::clone(&admin_status),
        Vec::new(),
        None,
    ));

    let (ev_tx, mut ev_rx) = mpsc::channel(64);
    let applier_bg = Arc::clone(&applier);
    let apply_task = tokio::spawn(async move {
        while let Some(ev) = ev_rx.recv().await {
            let _ = applier_bg.apply_event(ev).await;
        }
    });

    let mut agent_cfg = AgentConfig::new(
        NodeId::new("edge-k8s-01"),
        state_dir.path().to_path_buf(),
        format!("https://{}", ctrl.listen_addr()),
        format!("https://{}", ctrl.listen_addr()),
    );
    agent_cfg.gateway_event_tx = Some(ev_tx);
    let (_audit_tx, audit_rx) = mpsc::channel(16);
    let agent = EdgeAgent::start(
        agent_cfg,
        tls_state,
        upstreams,
        pipeline,
        waf_pool,
        cache_engine,
        metrics,
        audit_rx,
    )
    .await
    .unwrap();

    // 1. Wait for GatewaySnapshotV3 to bind :18301 and route to pod-a-v3.
    let http_addr = SocketAddr::from(([127, 0, 0, 1], 18301));
    let mut got_a = false;
    for _ in 0..80 {
        if let Ok(Ok((StatusCode::OK, body))) =
            tokio::time::timeout(Duration::from_millis(200), async {
                let tcp = TcpStream::connect(http_addr).await?;
                let (mut s, c) = client_h1::handshake(TokioIo::new(tcp)).await?;
                tokio::spawn(async move {
                    let _ = c.await;
                });
                let r = s
                    .send_request(
                        Request::builder()
                            .uri("/")
                            .header("host", "v3.k8s.local")
                            .body(Full::new(Bytes::new()))
                            .unwrap(),
                    )
                    .await?;
                let st = r.status();
                let b = String::from_utf8_lossy(&r.into_body().collect().await.unwrap().to_bytes())
                    .into_owned();
                Ok::<_, Box<dyn std::error::Error + Send + Sync>>((st, b))
            })
            .await
            && body == "pod-a-v3"
        {
            got_a = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert!(
        got_a,
        "EdgeAgent must apply GatewaySnapshotV3 from stateless k8s-ctrl"
    );

    // 2. Mutate EndpointSlice to pod_b -> fast EndpointDeltaV3 shifts traffic to pod-b-v3!
    api.put_event(
        "MODIFIED",
        "/apis/discovery.k8s.io/v1/namespaces/app/endpointslices/svc-1",
        json!({
            "metadata": { "name": "svc-1", "namespace": "app", "labels": { "kubernetes.io/service-name": "svc" } },
            "addressType": "IPv4",
            "ports": [{ "name": "http", "port": pod_b.port() }],
            "endpoints": [{ "addresses": ["127.0.0.1"], "conditions": { "ready": true } }]
        }),
    );
    let mut got_b = false;
    for _ in 0..80 {
        let (st, body) = http_get_body(http_addr, "v3.k8s.local", "/").await;
        if st == StatusCode::OK && body == "pod-b-v3" {
            got_b = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert!(got_b, "EndpointDeltaV3 must shift traffic to pod-b-v3");

    agent.shutdown().await;
    apply_task.abort();
    lm.shutdown_all().await;
    ctrl.shutdown().await;
}
