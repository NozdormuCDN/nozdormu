#![doc = "Kubernetes WatchHub framing, authentication, live routing and reconnection."]
#![allow(clippy::expect_used, clippy::unwrap_used, clippy::too_many_lines)]

use std::collections::BTreeMap;
use std::convert::Infallible;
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
use nozdormu_edge::{
    ClusterConfig, EdgeConfig, EdgeMode, EdgeRuntime, GlobalFeatureGates, KubernetesConfig,
};
use nozdormu_gateway_k8s::KubeProviderConfig;
use nozdormu_k8s_client::{KubeClient, KubeClientConfig};
use nozdormu_k8s_ctrl::{K8sCtrlConfig, K8sCtrlServer};
use nozdormu_proto::{
    CAP_GATEWAY_V3, CtrlToEdgeFrame, DEFAULT_MAX_FRAME_BYTES, decode_frame_with_limit, encode_frame,
};
use parking_lot::Mutex;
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

async fn spawn_tag_backend(tag: &'static str) -> (SocketAddr, String) {
    use rustls_pki_types::{PrivateKeyDer, pem::PemObject as _};

    let (leaf, root) = nozdormu_test_pki::server(["svc.app.svc.cluster.local"]);
    let server =
        rustls::ServerConfig::builder_with_provider(nozdormu_proto::tls::pqc_priority_provider())
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(
                leaf.chain.der().unwrap(),
                PrivateKeyDer::from_pem_slice(leaf.key_pem().as_bytes()).unwrap(),
            )
            .unwrap();
    let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(server));
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = l.local_addr().unwrap();
    tokio::spawn(async move {
        while let Ok((s, _)) = l.accept().await {
            let acceptor = acceptor.clone();
            tokio::spawn(async move {
                let Ok(s) = acceptor.accept(s).await else {
                    return;
                };
                assert_eq!(
                    s.get_ref().1.server_name(),
                    Some("svc.app.svc.cluster.local")
                );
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
    (addr, root)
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

#[path = "../../nozdormu-node/tests/support/mod.rs"]
mod support;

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
    let (pod_a, root_a) = spawn_tag_backend("pod-a-v3").await;
    let (pod_b, root_b) = spawn_tag_backend("pod-b-v3").await;
    let set_root = |name: &str, pem: &str, event: &str| {
        api.put_event(
            event,
            &format!("/api/v1/namespaces/app/configmaps/{name}"),
            json!({
                "metadata":{"name":name,"namespace":"app"}, "data":{"ca.crt":pem}
            }),
        );
    };
    set_root("current", &root_a, "ADDED");
    set_root("next", &root_b, "ADDED");
    api.put_event(
        "ADDED",
        "/apis/gateway.networking.k8s.io/v1/namespaces/app/backendtlspolicies/tls",
        json!({
            "metadata":{"namespace":"app", "name":"tls"},
            "spec":{"targetRefs":[{"group":"","kind":"Service","name":"svc", "sectionName":"http"}],
            "validation":{"hostname":"svc.app.svc.cluster.local", "caCertificateRefs":[
                {"group":"","kind":"ConfigMap","name":"current"},
                {"group":"","kind":"ConfigMap","name":"next"}]}}
        }),
    );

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

    let state_dir = TempDir::new().unwrap();
    let (ca_pem, server) = support::provision(state_dir.path(), "edge-k8s-01");
    let kube_client = KubeClient::new(KubeClientConfig::plain(api.base_url())).unwrap();
    let ctrl = K8sCtrlServer::start(
        K8sCtrlConfig {
            listen_addr: "127.0.0.1:0".parse().unwrap(),
            cluster_ca_pem: ca_pem.clone(),
            server_cert_pem: server.chain.pem().to_owned(),
            server_key_pem: server.key_pem().to_owned(),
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
    let cluster = ClusterConfig {
        node_id: "edge-k8s-01".into(),
        state_dir: state_dir.path().to_owned(),
        enroll_url: format!("https://{}", ctrl.listen_addr()),
        watch_url: format!("https://{}", ctrl.listen_addr()),
        ..ClusterConfig::default()
    };
    let cfg = EdgeConfig {
        mode: EdgeMode::Kubernetes,
        features: GlobalFeatureGates::on_demand(),
        h3_max_window_bytes: 1_048_576,
        reuse_port: false,
        listeners_per_addr: 1,
        drain_timeout_secs: 1,
        cluster: Some(cluster.clone()),
        ..EdgeConfig::default()
    };
    cfg.validate_check().unwrap();
    assert!(
        EdgeConfig {
            kubernetes: Some(KubernetesConfig::default()),
            ..cfg.clone()
        }
        .validate_check()
        .is_err()
    );
    let edge = EdgeRuntime::start_async(&cfg).await.unwrap();
    let http_addr = SocketAddr::from(([127, 0, 0, 1], 18301));
    assert_eq!(ctrl.connected_sessions().await, 1);
    assert_eq!(
        http_get_body(http_addr, "v3.k8s.local", "/").await,
        (StatusCode::OK, "pod-a-v3".into())
    );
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

    edge.shutdown().await;
    let rejoined = EdgeRuntime::start_async(&cfg).await.unwrap();
    assert_eq!(
        http_get_body(http_addr, "v3.k8s.local", "/").await,
        (StatusCode::OK, "pod-b-v3".into())
    );
    for (root, expected) in [
        ("malformed", StatusCode::INTERNAL_SERVER_ERROR),
        (root_b.as_str(), StatusCode::OK),
    ] {
        set_root("next", root, "MODIFIED");
        tokio::time::timeout(Duration::from_secs(4), async {
            while http_get_body(http_addr, "v3.k8s.local", "/").await.0 != expected {
                tokio::time::sleep(Duration::from_millis(40)).await;
            }
        })
        .await
        .expect("V3 must apply the active trust policy");
    }
    rejoined.shutdown().await;
    let agent = cluster.to_agent_config(None).unwrap();
    assert!(
        tokio::time::timeout(
            Duration::from_secs(3),
            agent
                .node_client()
                .watch::<CtrlToEdgeFrame>(nozdormu_proto::Revision::ZERO, &[])
        )
        .await
        .unwrap()
        .is_err()
    );
    assert_eq!(ctrl.connected_sessions().await, 0);
    ctrl.shutdown().await;
}
