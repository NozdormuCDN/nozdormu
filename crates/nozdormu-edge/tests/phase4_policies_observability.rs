//! Phase 4 end-to-end tests:
//! - Live hot-toggle of all 4 `gateway.nozdormu.io/v1alpha1` Policy Attachment CRDs against a mock
//!   Kubernetes `APIServer`:
//!   1. `NozdormuWafPolicy` (Off -> Blocking blocks `SQLi` 403 -> Off returns WAF dormant)
//!   2. `NozdormuCachePolicy` (Off -> L1+L2 `NVMe` HIT -> L1-Only detach -> Off with FD baseline)
//!   3. `NozdormuShieldPolicy` (`mode: peer-ring` self-bypass vs peer hop loop protection)
//!   4. `NozdormuTrafficPolicy` (rate-limit 429, IP ACL 403, gzip compression)
//! - Cloud-native observability: W3C `traceparent` propagation, JSON/CLF access log writer, and
//!   Prometheus `/metrics` `nozdormu_edge_feature_state` + `nozdormu_gateway_requests_total`.

#![allow(
    clippy::expect_used,
    clippy::unwrap_used,
    clippy::too_many_lines,
    clippy::similar_names
)]

use std::collections::BTreeMap;
use std::convert::Infallible;
use std::io::Write;
use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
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
    EdgeConfig, EdgeExtensions, EdgeMode, EdgeRuntime, KubernetesConfig, StandaloneCacheConfig,
};
use nozdormu_edge_agent::{AccessLogConfig, AccessLogEntry, AccessLogFormat, AccessLogWriter};
use nozdormu_edge_proxy::waf::mock::MockWafEngine;
use nozdormu_gateway_ir::GlobalFeatureGates;
use nozdormu_proto::current_open_fds;
use parking_lot::Mutex;
use serde_json::{Value, json};
use tempfile::TempDir;
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{broadcast, mpsc};

#[derive(Default)]
struct MockState {
    objects: BTreeMap<String, Value>,
    rv: u64,
    status_patches: Vec<(String, Value)>,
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
        let (watch_tx, _) = broadcast::channel(256);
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
            if kind == "DELETED" {
                st.objects.remove(item_path);
            } else {
                st.objects.insert(item_path.to_owned(), obj.clone());
            }
            let col = item_path
                .rsplit_once('/')
                .map_or_else(|| item_path.to_owned(), |(p, _)| p.to_owned());
            let line = format!("{}\n", json!({ "type": kind, "object": obj }));
            (col, line)
        };
        let _ = self.watch_tx.send((col, line));
    }

    fn seed(&self, item_path: &str, obj: Value) {
        self.put_event("ADDED", item_path, obj);
    }

    fn modify(&self, item_path: &str, obj: Value) {
        self.put_event("MODIFIED", item_path, obj);
    }

    fn delete(&self, item_path: &str) {
        let existing = self
            .state
            .lock()
            .objects
            .get(item_path)
            .cloned()
            .unwrap_or_else(|| json!({ "metadata": {} }));
        self.put_event("DELETED", item_path, existing);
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

    if method == Method::GET {
        let st = state.lock();
        if let Some(obj) = st.objects.get(&path) {
            return json_resp(StatusCode::OK, obj);
        }
        if path.contains("/leases/") {
            return json_resp(
                StatusCode::NOT_FOUND,
                &json!({ "code": 404, "reason": "NotFound" }),
            );
        }
        let rv_s = st.rv.to_string();
        let tail = path.rsplit('/').next().unwrap_or("");
        let items: Vec<Value> = st
            .objects
            .iter()
            .filter(|(k, _)| k.contains(&format!("/{tail}/")))
            .map(|(_, v)| v.clone())
            .collect();
        return json_resp(
            StatusCode::OK,
            &json!({ "metadata": { "resourceVersion": rv_s }, "items": items }),
        );
    }

    let body = req
        .into_body()
        .collect()
        .await
        .map_or_else(|_| Bytes::new(), http_body_util::Collected::to_bytes);
    let payload: Value = serde_json::from_slice(&body).unwrap_or_else(|_| json!({}));

    if method == Method::PATCH {
        state.lock().status_patches.push((path, payload.clone()));
        return json_resp(StatusCode::OK, &payload);
    }

    if method == Method::POST || method == Method::PUT {
        let mut st = state.lock();
        st.rv += 1;
        let mut stored = payload;
        stored["metadata"]["resourceVersion"] = json!(st.rv.to_string());
        let key = if method == Method::POST {
            let name = stored["metadata"]["name"].as_str().unwrap_or("x");
            format!("{}/{name}", path.trim_end_matches('/'))
        } else {
            path
        };
        st.objects.insert(key, stored.clone());
        return json_resp(StatusCode::OK, &stored);
    }

    json_resp(StatusCode::OK, &json!({ "status": "Success" }))
}

async fn http_get(
    addr: SocketAddr,
    host: &str,
    uri: &str,
    extra: &[(&str, &str)],
) -> (StatusCode, http::HeaderMap, String) {
    let tcp = TcpStream::connect(addr).await.unwrap();
    let (mut s, c) = client_h1::handshake(TokioIo::new(tcp)).await.unwrap();
    tokio::spawn(async move {
        let _ = c.await;
    });
    let mut builder = Request::builder().uri(uri).header("host", host);
    for (k, v) in extra {
        builder = builder.header(*k, *v);
    }
    let resp = s
        .send_request(builder.body(Full::new(Bytes::new())).unwrap())
        .await
        .unwrap();
    let status = resp.status();
    let headers = resp.headers().clone();
    let body =
        String::from_utf8_lossy(&resp.into_body().collect().await.unwrap().to_bytes()).into_owned();
    (status, headers, body)
}

#[derive(Clone, Default)]
struct SharedBuf(Arc<Mutex<Vec<u8>>>);

impl Write for SharedBuf {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        self.0.lock().extend_from_slice(buf);
        Ok(buf.len())
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

#[tokio::test]
async fn policy_crds_hot_toggle_waf_cache_l2_shield_traffic_and_observability() {
    let api = MockApi::start().await;
    let l2_dir = TempDir::new().unwrap();

    // Origin server returning large compressible cacheable body + echoing traceparent header.
    let origin_hits = Arc::new(AtomicUsize::new(0));
    let seen_traceparents = Arc::new(Mutex::new(Vec::<String>::new()));
    let origin_l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let origin_addr = origin_l.local_addr().unwrap();
    {
        let hits = Arc::clone(&origin_hits);
        let tps = Arc::clone(&seen_traceparents);
        tokio::spawn(async move {
            let big = "hello-nozdormu-gateway-".repeat(120);
            while let Ok((stream, _)) = origin_l.accept().await {
                let hits = Arc::clone(&hits);
                let tps = Arc::clone(&tps);
                let big = big.clone();
                tokio::spawn(async move {
                    let svc = service_fn(move |req: Request<Incoming>| {
                        let hits = Arc::clone(&hits);
                        let tps = Arc::clone(&tps);
                        let big = big.clone();
                        async move {
                            let n = hits.fetch_add(1, Ordering::Relaxed) + 1;
                            if let Some(tp) = req
                                .headers()
                                .get("traceparent")
                                .and_then(|v| v.to_str().ok())
                            {
                                tps.lock().push(tp.to_owned());
                            }
                            Ok::<_, Infallible>(
                                Response::builder()
                                    .status(StatusCode::OK)
                                    .header("content-type", "text/plain")
                                    .header("cache-control", "public, max-age=120")
                                    .header("x-origin-hit", n.to_string())
                                    .body(Full::new(Bytes::from(big)))
                                    .unwrap(),
                            )
                        }
                    });
                    let _ = http1::Builder::new()
                        .serve_connection(TokioIo::new(stream), svc)
                        .await;
                });
            }
        });
    }

    // Peer shield server (different IP:port, not self) verifying hop header forwarding.
    let shield_hits = Arc::new(AtomicUsize::new(0));
    let seen_shield_hops = Arc::new(Mutex::new(Vec::<String>::new()));
    let shield_l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let shield_addr = shield_l.local_addr().unwrap();
    {
        let hits = Arc::clone(&shield_hits);
        let hops = Arc::clone(&seen_shield_hops);
        tokio::spawn(async move {
            while let Ok((stream, _)) = shield_l.accept().await {
                let hits = Arc::clone(&hits);
                let hops = Arc::clone(&hops);
                tokio::spawn(async move {
                    let svc = service_fn(move |req: Request<Incoming>| {
                        let hits = Arc::clone(&hits);
                        let hops = Arc::clone(&hops);
                        async move {
                            hits.fetch_add(1, Ordering::Relaxed);
                            if let Some(h) = req
                                .headers()
                                .get("x-nozdormu-shield-hop")
                                .and_then(|v| v.to_str().ok())
                            {
                                hops.lock().push(h.to_owned());
                            }
                            Ok::<_, Infallible>(
                                Response::builder()
                                    .status(StatusCode::OK)
                                    .body(Full::new(Bytes::from_static(b"from-shield-peer")))
                                    .unwrap(),
                            )
                        }
                    });
                    let _ = http1::Builder::new()
                        .serve_connection(TokioIo::new(stream), svc)
                        .await;
                });
            }
        });
    }

    // Seed GatewayClass, Gateway, Service, EndpointSlice, HTTPRoute.
    api.seed(
        "/apis/gateway.networking.k8s.io/v1/gatewayclasses/nozdormu",
        json!({ "metadata": { "name": "nozdormu" }, "spec": { "controllerName": "gateway.nozdormu.io/controller" } }),
    );
    api.seed(
        "/apis/gateway.networking.k8s.io/v1/namespaces/app/gateways/main",
        json!({
            "metadata": { "name": "main", "namespace": "app", "generation": 1 },
            "spec": {
                "gatewayClassName": "nozdormu",
                "listeners": [{ "name": "http", "port": 18201, "protocol": "HTTP" }]
            }
        }),
    );
    api.seed(
        "/api/v1/namespaces/app/services/web",
        json!({
            "metadata": { "name": "web", "namespace": "app" },
            "spec": { "ports": [{ "name": "http", "port": 80, "targetPort": origin_addr.port() }] }
        }),
    );
    api.seed(
        "/apis/discovery.k8s.io/v1/namespaces/app/endpointslices/web-1",
        json!({
            "metadata": { "name": "web-1", "namespace": "app", "labels": { "kubernetes.io/service-name": "web" } },
            "addressType": "IPv4",
            "ports": [{ "name": "http", "port": origin_addr.port() }],
            "endpoints": [{ "addresses": ["127.0.0.1"], "conditions": { "ready": true } }]
        }),
    );
    api.seed(
        "/api/v1/namespaces/app/services/shield-peer",
        json!({
            "metadata": { "name": "shield-peer", "namespace": "app" },
            "spec": { "clusterIP": "None", "ports": [{ "name": "http", "port": shield_addr.port() }] }
        }),
    );
    api.seed(
        "/apis/discovery.k8s.io/v1/namespaces/app/endpointslices/shield-peer-1",
        json!({
            "metadata": { "name": "shield-peer-1", "namespace": "app", "labels": { "kubernetes.io/service-name": "shield-peer" } },
            "addressType": "IPv4",
            "ports": [{ "name": "http", "port": shield_addr.port() }],
            "endpoints": [{ "addresses": ["127.0.0.1"], "conditions": { "ready": true } }]
        }),
    );
    api.seed(
        "/apis/gateway.networking.k8s.io/v1/namespaces/app/httproutes/web",
        json!({
            "metadata": { "name": "web", "namespace": "app", "generation": 1 },
            "spec": {
                "parentRefs": [{ "name": "main" }],
                "hostnames": ["p4.k8s.local"],
                "rules": [{
                    "matches": [{ "path": { "type": "PathPrefix", "value": "/" } }],
                    "backendRefs": [{ "name": "web", "port": 80 }]
                }]
            }
        }),
    );

    let cfg = EdgeConfig {
        mode: EdgeMode::Kubernetes,
        features: GlobalFeatureGates::on_demand(),
        reuse_port: false,
        listeners_per_addr: 1,
        cache: StandaloneCacheConfig {
            enabled: true,
            cache_dir: Some(l2_dir.path().to_path_buf()),
            ..StandaloneCacheConfig::default()
        },
        admin: nozdormu_edge::AdminConfig {
            listen_addr: Some("127.0.0.1:0".parse().unwrap()),
        },
        kubernetes: Some(KubernetesConfig {
            kubeconfig_path: None,
            server_url: Some(api.base_url()),
            in_cluster_host: None,
            in_cluster_port: None,
            controller_name: "gateway.nozdormu.io/controller".to_owned(),
            namespaces: Vec::new(),
            lease_namespace: "app".to_owned(),
            lease_name: "p4-leader".to_owned(),
            pod_name: Some("p4-pod-0".to_owned()),
            pod_ip: Some("10.244.0.9".to_owned()), // distinct from shield peer 127.0.0.1
            enable_status_updates: true,
            auto_tls: None,
            shield_headless_service: None,
            gateway_addresses: Vec::new(),
            ..KubernetesConfig::default()
        }),
        ..Default::default()
    };

    let handle = EdgeRuntime::start_async_with_extensions(
        &cfg,
        EdgeExtensions::new().with_waf_engine(Arc::new(MockWafEngine)),
    )
    .await
    .unwrap();
    let http_addr = SocketAddr::from(([127, 0, 0, 1], 18201));
    let admin_addr = handle.admin_addr().unwrap();

    // Baseline: all lazy subsystems dormant!
    assert!(!handle.waf_subsystem().unwrap().is_active());
    assert!(!handle.cache_subsystem().unwrap().is_active());
    let baseline_fds = current_open_fds();

    // W3C traceparent propagates upstream with preserved trace-id and minted new span-id.
    let trace_id = "4bf92f3577b34da6a3ce929d0e0e4736";
    let inbound_tp = format!("00-{trace_id}-00f067aa0ba902b7-01");
    let (st, _, _) = http_get(
        http_addr,
        "p4.k8s.local",
        "/trace",
        &[("traceparent", &inbound_tp)],
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    let recorded_tps = seen_traceparents.lock().clone();
    assert!(
        recorded_tps
            .iter()
            .any(|tp| tp.starts_with(&format!("00-{trace_id}-")) && tp != &inbound_tp),
        "expected propagated W3C traceparent, got {recorded_tps:?}"
    );

    // 1. NozdormuWafPolicy: Off -> Blocking (blocks SQLi 403) -> Off (returns dormant).
    let waf_path = "/apis/gateway.nozdormu.io/v1alpha1/namespaces/app/nozdormuwafpolicies/web-waf";
    api.seed(
        waf_path,
        json!({
            "metadata": { "name": "web-waf", "namespace": "app", "generation": 1 },
            "spec": {
                "targetRef": { "kind": "HTTPRoute", "name": "web" },
                "mode": "blocking",
                "profileRef": "zephrys-fast-semantic",
                "inboundOnly": true
            }
        }),
    );
    let mut waf_blocked = false;
    for _ in 0..50 {
        let (st, _, _) = http_get(
            http_addr,
            "p4.k8s.local",
            "/search?q=union%20select%201",
            &[],
        )
        .await;
        if st == StatusCode::FORBIDDEN && handle.waf_subsystem().unwrap().is_active() {
            waf_blocked = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert!(
        waf_blocked,
        "NozdormuWafPolicy must activate WAF and block SQLi with 403"
    );

    api.delete(waf_path);
    let mut waf_route_off = false;
    for _ in 0..50 {
        let (st, _, _) = http_get(
            http_addr,
            "p4.k8s.local",
            "/search?q=union%20select%201",
            &[],
        )
        .await;
        if st == StatusCode::OK && !handle.pipeline().is_waf_active() {
            waf_route_off = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert!(
        waf_route_off,
        "deleting WAF policy must disable WAF on route immediately"
    );
    handle.waf_subsystem().unwrap().force_deactivate();
    assert!(
        !handle.waf_subsystem().unwrap().is_active(),
        "force_deactivate drops WAF pool after grace window"
    );

    // 2. NozdormuCachePolicy: L1+L2 NVMe -> L1-Only -> Off (FD count returns to baseline).
    let cache_path =
        "/apis/gateway.nozdormu.io/v1alpha1/namespaces/app/nozdormucachepolicies/web-cache";
    api.seed(
        cache_path,
        json!({
            "metadata": { "name": "web-cache", "namespace": "app", "generation": 1 },
            "spec": {
                "targetRef": { "kind": "HTTPRoute", "name": "web" },
                "l1Enabled": true,
                "l2NvmeEnabled": true,
                "defaultTtlSecs": 60
            }
        }),
    );
    let mut saw_hit = false;
    for _ in 0..50 {
        if handle.cache_subsystem().unwrap().is_l2_attached() {
            let _ = http_get(http_addr, "p4.k8s.local", "/asset", &[]).await;
            let (_, hdrs, _) = http_get(http_addr, "p4.k8s.local", "/asset", &[]).await;
            if hdrs.get("x-cache").and_then(|v| v.to_str().ok()) == Some("HIT") {
                saw_hit = true;
                break;
            }
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert!(
        saw_hit,
        "NozdormuCachePolicy must enable L1+L2 and serve X-Cache: HIT"
    );

    api.modify(
        cache_path,
        json!({
            "metadata": { "name": "web-cache", "namespace": "app", "generation": 2 },
            "spec": {
                "targetRef": { "kind": "HTTPRoute", "name": "web" },
                "l1Enabled": true,
                "l2NvmeEnabled": false,
                "defaultTtlSecs": 60
            }
        }),
    );
    for _ in 0..50 {
        if handle.cache_subsystem().unwrap().is_active()
            && !handle.cache_subsystem().unwrap().is_l2_attached()
        {
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert!(!handle.cache_subsystem().unwrap().is_l2_attached());

    api.delete(cache_path);
    for _ in 0..50 {
        if !handle.cache_subsystem().unwrap().is_active() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert!(!handle.cache_subsystem().unwrap().is_active());
    let after_fds = current_open_fds();
    assert!(
        after_fds <= baseline_fds + 4,
        "expected no FD leak after L2 detach: baseline={baseline_fds}, after={after_fds}"
    );

    // 3. NozdormuShieldPolicy: forwards to peer shield with x-nozdormu-shield-hop=1!
    let shield_path =
        "/apis/gateway.nozdormu.io/v1alpha1/namespaces/app/nozdormushieldpolicies/web-shield";
    api.seed(
        shield_path,
        json!({
            "metadata": { "name": "web-shield", "namespace": "app", "generation": 1 },
            "spec": {
                "targetRef": { "kind": "HTTPRoute", "name": "web" },
                "enabled": true,
                "mode": "peer-ring",
                "headlessService": "shield-peer",
                "port": shield_addr.port()
            }
        }),
    );
    let mut hit_peer = false;
    for _ in 0..50 {
        let (_, _, body) = http_get(http_addr, "p4.k8s.local", "/shielded", &[]).await;
        if body == "from-shield-peer" {
            hit_peer = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert!(hit_peer, "NozdormuShieldPolicy must route via peer shield");
    assert!(seen_shield_hops.lock().iter().any(|h| h == "1"));
    api.delete(shield_path);

    // 4. NozdormuTrafficPolicy: gzip compression + IP ACL / rate-limit.
    let traffic_path =
        "/apis/gateway.nozdormu.io/v1alpha1/namespaces/app/nozdormutrafficpolicies/web-traffic";
    api.seed(
        traffic_path,
        json!({
            "metadata": { "name": "web-traffic", "namespace": "app", "generation": 1 },
            "spec": {
                "targetRef": { "kind": "HTTPRoute", "name": "web" },
                "compression": { "gzip": true, "brotli": false, "minBytes": 64 }
            }
        }),
    );
    let mut saw_gzip = false;
    for _ in 0..50 {
        let (_, hdrs, _) = http_get(
            http_addr,
            "p4.k8s.local",
            "/comp",
            &[("accept-encoding", "gzip")],
        )
        .await;
        if hdrs.get("content-encoding").and_then(|v| v.to_str().ok()) == Some("gzip") {
            saw_gzip = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert!(
        saw_gzip,
        "NozdormuTrafficPolicy must enable gzip compression"
    );

    // Switch to deny 127.0.0.1/32 -> 403 Forbidden.
    api.modify(
        traffic_path,
        json!({
            "metadata": { "name": "web-traffic", "namespace": "app", "generation": 2 },
            "spec": {
                "targetRef": { "kind": "HTTPRoute", "name": "web" },
                "ipAcl": { "denyCidrs": ["127.0.0.1/32"] }
            }
        }),
    );
    let mut saw_acl_403 = false;
    for _ in 0..50 {
        let (st, _, _) = http_get(http_addr, "p4.k8s.local", "/acl", &[]).await;
        if st == StatusCode::FORBIDDEN {
            saw_acl_403 = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert!(saw_acl_403, "NozdormuTrafficPolicy IP ACL must return 403");

    // Rate-limit 1 rps burst 1 -> 429 Too Many Requests.
    api.modify(
        traffic_path,
        json!({
            "metadata": { "name": "web-traffic", "namespace": "app", "generation": 3 },
            "spec": {
                "targetRef": { "kind": "HTTPRoute", "name": "web" },
                "rateLimit": { "requestsPerSec": 1, "burst": 1, "key": "client_ip" }
            }
        }),
    );
    let mut saw_429 = false;
    for _ in 0..40 {
        let (st, _, _) = http_get(http_addr, "p4.k8s.local", "/rl", &[]).await;
        if st == StatusCode::TOO_MANY_REQUESTS {
            saw_429 = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    assert!(saw_429, "NozdormuTrafficPolicy rate limit must return 429");

    // 5. Prometheus /metrics exposes feature_state & gateway_requests_total.
    let (_, _, prom) = http_get(admin_addr, "localhost", "/metrics", &[]).await;
    assert!(prom.contains("nozdormu_edge_feature_state{feature=\"waf\"}"));
    assert!(prom.contains("nozdormu_edge_feature_state{feature=\"cache_l1\"}"));
    assert!(prom.contains("nozdormu_edge_feature_state{feature=\"cache_l2_nvme\"}"));
    assert!(prom.contains("nozdormu_edge_feature_state{feature=\"origin_shield\"}"));
    assert!(prom.contains("nozdormu_edge_feature_state{feature=\"auto_tls\"}"));
    assert!(prom.contains(
        "nozdormu_gateway_requests_total{namespace=\"app\",route=\"web\",protocol=\"http\"}"
    ));

    // 6. Verify PolicyAncestorStatus PATCHes emitted by leader.
    let patches = api.state.lock().status_patches.clone();
    assert!(
        patches
            .iter()
            .any(|(p, _)| p.contains("nozdormuwafpolicies/web-waf/status"))
    );
    assert!(
        patches
            .iter()
            .any(|(p, _)| p.contains("nozdormucachepolicies/web-cache/status"))
    );
    assert!(
        patches
            .iter()
            .any(|(p, _)| p.contains("nozdormushieldpolicies/web-shield/status"))
    );
    assert!(
        patches
            .iter()
            .any(|(p, _)| p.contains("nozdormutrafficpolicies/web-traffic/status"))
    );

    handle.shutdown().await;
}

#[tokio::test]
async fn access_log_stdout_writer_supports_json_and_clf_with_trace_id() {
    let json_buf = SharedBuf::default();
    let (jw, jh) = AccessLogWriter::spawn_with_writer(
        &AccessLogConfig::stdout(AccessLogFormat::Json),
        json_buf.clone(),
        false,
    );
    let entry = AccessLogEntry {
        timestamp_ms: 1_700_000_000_000,
        site_id: "http:app/web:0".to_owned(),
        client_ip: "127.0.0.1".to_owned(),
        method: "GET".to_owned(),
        host: "p4.k8s.local".to_owned(),
        path: "/ok".to_owned(),
        protocol: "HTTP/1.1".to_owned(),
        status: 200,
        cache_status: Some("HIT".to_owned()),
        bytes_in: 0,
        bytes_out: 42,
        duration_us: 123,
        waf_action: None,
        trace_id: Some("4bf92f3577b34da6a3ce929d0e0e4736".to_owned()),
    };
    assert!(jw.try_log(entry.clone()));
    jh.shutdown().await;
    let json_out = String::from_utf8(json_buf.0.lock().clone()).unwrap();
    assert!(json_out.contains("\"trace_id\":\"4bf92f3577b34da6a3ce929d0e0e4736\""));

    let clf_buf = SharedBuf::default();
    let (cw, ch) = AccessLogWriter::spawn_with_writer(
        &AccessLogConfig::stdout(AccessLogFormat::Clf),
        clf_buf.clone(),
        false,
    );
    assert!(cw.try_log(entry));
    ch.shutdown().await;
    let clf_out = String::from_utf8(clf_buf.0.lock().clone()).unwrap();
    assert!(clf_out.contains("\"GET /ok HTTP/1.1\" 200 42"));
    assert!(clf_out.contains("trace_id=4bf92f3577b34da6a3ce929d0e0e4736"));
}
