//! Phase 3 end-to-end tests against an in-process mock Kubernetes `APIServer`:
//! - `Reflector` List -> Watch (`allowWatchBookmarks`) -> `410 Gone` auto-relist + token file reload
//! - `LeaseElector` contention, failover step-down, and `StatusDeduplicator` suppression
//! - `EdgeRuntime::start_async` in `EdgeMode::Kubernetes`: `/readyz` barrier, `Gateway`/`HTTPRoute`,
//!   `GRPCRoute` (`h2c` trailers), `cert-manager`-style `Secret` TLS, `ReferenceGrant` live
//!   unlock, and `EndpointSlice` `terminating && serving -> Draining` fast `EndpointDelta`
//! - `KubeSecretLersStore` CRUD + fail-closed protection of unmanaged (`cert-manager`) Secrets

#![allow(
    clippy::expect_used,
    clippy::unwrap_used,
    clippy::too_many_lines,
    clippy::similar_names
)]

use std::collections::BTreeMap;
use std::convert::Infallible;
use std::fs;
use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as BASE64_STANDARD;
use bytes::Bytes;
use http::{Method, Request, Response, StatusCode};
use http_body_util::combinators::BoxBody;
use http_body_util::{BodyExt as _, Full};
use hyper::body::{Frame, Incoming};
use hyper::client::conn::{http1 as client_h1, http2 as client_h2};
use hyper::server::conn::{http1, http2};
use hyper::service::service_fn;
use hyper_util::rt::{TokioExecutor, TokioIo};
use lers::proto::SubjectId;
use lers::storage::{
    AccountId, AccountStore as _, CertName, CertStore as _, CertificateBundle, RenewalState,
    RenewalStateStore as _, StoredAccount,
};
use nozdormu_edge::{EdgeConfig, EdgeMode, EdgeRuntime, KubernetesConfig};
use nozdormu_gateway_ir::GlobalFeatureGates;
use nozdormu_gateway_k8s::{KubeSecretLersStore, MANAGED_BY_ANNOTATION, MANAGED_BY_LERS, Service};
use nozdormu_k8s_client::{
    KubeAuthMode, KubeCaSource, KubeClient, KubeClientConfig, LeaseConfig, LeaseElector, Reflector,
    ReflectorStore, StatusDeduplicator,
};
use parking_lot::Mutex;
use rcgen::generate_simple_self_signed;
use rustls::ClientConfig;
use rustls::pki_types::{CertificateDer, ServerName};
use secrecy::SecretString;
use serde_json::{Value, json};
use tempfile::TempDir;
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{broadcast, mpsc, watch};
use tokio_rustls::TlsConnector;

#[derive(Default)]
struct MockState {
    objects: BTreeMap<String, Value>, // key: item path (e.g. /api/v1/namespaces/default/services/foo)
    rv: u64,
    status_patches: Vec<(String, Value)>,
    seen_auth_headers: Vec<String>,
    inject_410_once: bool,
    watch_list_count: usize,
    watch_connect_count: usize,
}

struct MockApiServer {
    addr: SocketAddr,
    state: Arc<Mutex<MockState>>,
    watch_tx: broadcast::Sender<(String, String)>, // (collection_prefix, ndjson_line)
}

impl MockApiServer {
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
                        async move { Ok::<_, Infallible>(handle_mock_req(req, st, wtx).await) }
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

    fn seed(&self, item_path: &str, mut obj: Value) {
        let (col, line) = {
            let mut st = self.state.lock();
            st.rv += 1;
            let rv_s = st.rv.to_string();
            obj["metadata"]["resourceVersion"] = json!(rv_s);
            st.objects.insert(item_path.to_owned(), obj.clone());
            let col = collection_of(item_path);
            let line = format!("{}\n", json!({ "type": "ADDED", "object": obj }));
            (col, line)
        };
        let _ = self.watch_tx.send((col, line));
    }

    fn modify(&self, item_path: &str, mut obj: Value) {
        let (col, line) = {
            let mut st = self.state.lock();
            st.rv += 1;
            let rv_s = st.rv.to_string();
            obj["metadata"]["resourceVersion"] = json!(rv_s);
            st.objects.insert(item_path.to_owned(), obj.clone());
            let col = collection_of(item_path);
            let line = format!("{}\n", json!({ "type": "MODIFIED", "object": obj }));
            (col, line)
        };
        let _ = self.watch_tx.send((col, line));
    }

    fn emit_bookmark(&self, collection_path: &str) {
        let rv_s = {
            let mut st = self.state.lock();
            st.rv += 1;
            st.rv.to_string()
        };
        let line = format!(
            "{}\n",
            json!({
                "type": "BOOKMARK",
                "object": { "metadata": { "resourceVersion": rv_s } }
            })
        );
        let _ = self.watch_tx.send((collection_path.to_owned(), line));
    }

    fn emit_410_once(&self, collection_path: &str) {
        let line = format!(
            "{}\n",
            json!({
                "type": "ERROR",
                "object": { "code": 410, "reason": "Expired", "message": "too old" }
            })
        );
        let _ = self.watch_tx.send((collection_path.to_owned(), line));
    }
}

fn collection_of(item_path: &str) -> String {
    item_path
        .rsplit_once('/')
        .map_or_else(|| item_path.to_owned(), |(p, _)| p.to_owned())
}

fn json_resp(status: StatusCode, val: &Value) -> Response<BoxBody<Bytes, Infallible>> {
    let bytes = serde_json::to_vec(val).unwrap();
    Response::builder()
        .status(status)
        .header("content-type", "application/json")
        .body(Full::new(Bytes::from(bytes)).boxed())
        .unwrap()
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

async fn handle_mock_req(
    req: Request<Incoming>,
    state: Arc<Mutex<MockState>>,
    watch_tx: broadcast::Sender<(String, String)>,
) -> Response<BoxBody<Bytes, Infallible>> {
    let method = req.method().clone();
    let path = req.uri().path().to_owned();
    let query = req.uri().query().unwrap_or("").to_owned();
    if let Some(auth) = req
        .headers()
        .get("authorization")
        .and_then(|v| v.to_str().ok())
    {
        state.lock().seen_auth_headers.push(auth.to_owned());
    }

    // Watch stream
    if method == Method::GET && query.contains("watch=true") {
        let mut rx = watch_tx.subscribe();
        let (tx, body_rx) = mpsc::channel::<Result<Frame<Bytes>, Infallible>>(64);
        let col_match = path.clone();
        let inject_410 = {
            let mut st = state.lock();
            st.watch_connect_count += 1;
            let flag = st.inject_410_once;
            st.inject_410_once = false;
            flag
        };
        tokio::spawn(async move {
            if inject_410 {
                let line = format!(
                    "{}\n",
                    json!({ "type": "ERROR", "object": { "code": 410, "reason": "Expired" } })
                );
                let _ = tx.send(Ok(Frame::data(Bytes::from(line)))).await;
                return;
            }
            while let Ok((col, line)) = rx.recv().await {
                let tail = col_match.rsplit('/').next().unwrap_or("");
                let matches_watch = col == col_match
                    || col.starts_with(&col_match)
                    || (!tail.is_empty() && col.ends_with(&format!("/{tail}")));
                if matches_watch && tx.send(Ok(Frame::data(Bytes::from(line)))).await.is_err() {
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
        // Collection list?
        let is_item_lookup = path.contains("/leases/")
            || path.contains("/secrets/")
            || path.contains("/configmaps/")
            || path.contains("/services/");
        if is_item_lookup {
            return json_resp(
                StatusCode::NOT_FOUND,
                &json!({ "code": 404, "reason": "NotFound", "message": "not found" }),
            );
        }
        drop(st);
        let mut st = state.lock();
        st.watch_list_count += 1;
        let rv_s = st.rv.to_string();
        let prefix = format!("{}/", path.trim_end_matches('/'));
        let items: Vec<Value> = st
            .objects
            .iter()
            .filter(|(k, _)| {
                if let Some(rest) = k.strip_prefix(&prefix) {
                    !rest.contains('/')
                } else {
                    // Cluster-wide list matching `/namespaces/<ns>/<resource>/<name>`
                    let tail = path.rsplit('/').next().unwrap_or("");
                    k.contains(&format!("/{tail}/"))
                }
            })
            .map(|(_, v)| v.clone())
            .collect();
        return json_resp(
            StatusCode::OK,
            &json!({ "metadata": { "resourceVersion": rv_s }, "items": items }),
        );
    }

    let body_bytes = req
        .into_body()
        .collect()
        .await
        .map_or_else(|_| Bytes::new(), http_body_util::Collected::to_bytes);
    let payload: Value = serde_json::from_slice(&body_bytes).unwrap_or_else(|_| json!({}));

    if method == Method::POST {
        let name = payload["metadata"]["name"]
            .as_str()
            .unwrap_or("unnamed")
            .to_owned();
        let item_path = format!("{}/{name}", path.trim_end_matches('/'));
        let mut st = state.lock();
        if st.objects.contains_key(&item_path) {
            return json_resp(
                StatusCode::CONFLICT,
                &json!({ "code": 409, "reason": "AlreadyExists", "message": "exists" }),
            );
        }
        st.rv += 1;
        let mut stored = payload;
        stored["metadata"]["resourceVersion"] = json!(st.rv.to_string());
        stored["metadata"]["uid"] = json!(format!("generated-{}", st.rv));
        st.objects.insert(item_path.clone(), stored.clone());
        drop(st);
        let _ = watch_tx.send((
            path,
            format!("{}\n", json!({ "type": "ADDED", "object": stored })),
        ));
        return json_resp(StatusCode::CREATED, &stored);
    }

    if method == Method::PUT {
        let mut st = state.lock();
        if let Some(existing) = st.objects.get(&path) {
            let cur_rv = existing["metadata"]["resourceVersion"]
                .as_str()
                .unwrap_or("");
            let req_rv = payload["metadata"]["resourceVersion"]
                .as_str()
                .unwrap_or("");
            if !cur_rv.is_empty() && !req_rv.is_empty() && cur_rv != req_rv {
                return json_resp(
                    StatusCode::CONFLICT,
                    &json!({ "code": 409, "reason": "Conflict", "message": "rv mismatch" }),
                );
            }
        }
        st.rv += 1;
        let mut stored = payload;
        stored["metadata"]["resourceVersion"] = json!(st.rv.to_string());
        st.objects.insert(path.clone(), stored.clone());
        drop(st);
        let col = collection_of(&path);
        let _ = watch_tx.send((
            col,
            format!("{}\n", json!({ "type": "MODIFIED", "object": stored })),
        ));
        return json_resp(StatusCode::OK, &stored);
    }

    if method == Method::PATCH {
        let mut st = state.lock();
        st.status_patches.push((path.clone(), payload.clone()));
        return json_resp(StatusCode::OK, &payload);
    }

    if method == Method::DELETE {
        let mut st = state.lock();
        if let Some(preconditions) = payload.get("preconditions")
            && let Some(existing) = st.objects.get(&path)
            && (preconditions["uid"] != existing["metadata"]["uid"]
                || preconditions["resourceVersion"] != existing["metadata"]["resourceVersion"])
        {
            return json_resp(
                StatusCode::CONFLICT,
                &json!({"code":409, "reason":"Conflict", "message":"precondition mismatch"}),
            );
        }
        st.objects.remove(&path);
        return json_resp(StatusCode::OK, &json!({ "status": "Success" }));
    }

    json_resp(StatusCode::METHOD_NOT_ALLOWED, &json!({ "code": 405 }))
}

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

#[tokio::test]
async fn k8s_client_reflector_bookmark_410_relist_and_token_reload() {
    let api = MockApiServer::start().await;
    let dir = TempDir::new().unwrap();
    let tok_path = dir.path().join("token");
    fs::write(&tok_path, "token-v1\n").unwrap();

    let cfg = KubeClientConfig {
        server_url: api.base_url(),
        auth: KubeAuthMode::TokenFile {
            path: tok_path.clone(),
            reload_interval: Duration::from_millis(50),
        },
        ca_source: KubeCaSource::WebPkiRoots,
        default_namespace: "default".to_owned(),
        request_timeout: Duration::from_secs(5),
    };
    let client = KubeClient::new(cfg).unwrap();

    api.seed(
        "/api/v1/namespaces/default/services/svc-a",
        json!({
            "metadata": { "name": "svc-a", "namespace": "default" },
            "spec": { "ports": [{ "port": 80 }] }
        }),
    );

    let store: Arc<ReflectorStore<Service>> = Arc::new(ReflectorStore::new());
    let (tx, rx) = watch::channel(false);
    let task = Reflector::spawn(
        client.clone(),
        "/api/v1/services".to_owned(),
        "Service",
        Arc::clone(&store),
        false,
        |_| {},
        rx,
    );

    tokio::time::timeout(Duration::from_secs(2), store.wait_synced())
        .await
        .unwrap();
    assert_eq!(store.list().len(), 1);
    for _ in 0..40 {
        if api.state.lock().watch_connect_count >= 1 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    assert!(api.state.lock().watch_connect_count >= 1);

    // Emit bookmark + inject 410 Gone -> reflector must automatically relist and pick up svc-b!
    api.emit_bookmark("/api/v1/services");
    api.seed(
        "/api/v1/namespaces/default/services/svc-b",
        json!({
            "metadata": { "name": "svc-b", "namespace": "default" },
            "spec": { "ports": [{ "port": 8080 }] }
        }),
    );
    let lists_before = api.state.lock().watch_list_count;
    api.emit_410_once("/api/v1/services");
    for _ in 0..40 {
        if api.state.lock().watch_list_count > lists_before && store.list().len() == 2 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert!(api.state.lock().watch_list_count > lists_before);
    assert_eq!(store.list().len(), 2);

    // Token file hot reload.
    fs::write(&tok_path, "token-v2\n").unwrap();
    tokio::time::sleep(Duration::from_millis(80)).await;
    let _ = client.list::<Service>("/api/v1/services").await.unwrap();
    let auths = api.state.lock().seen_auth_headers.clone();
    assert!(auths.iter().any(|h| h == "Bearer token-v1"));
    assert!(auths.iter().any(|h| h == "Bearer token-v2"));

    let _ = tx.send(true);
    let _ = task.await;
}

#[tokio::test]
async fn conditional_delete_leaves_replaced_and_modified_objects_intact() {
    let api = MockApiServer::start().await;
    let client = KubeClient::new(KubeClientConfig::plain(api.base_url())).unwrap();
    let collection = "/api/v1/namespaces/app/secrets";
    let path = format!("{collection}/managed");
    let secret = json!({"metadata":{"name":"managed", "ownerReferences":[{"apiVersion":"gateway.networking.k8s.io/v1", "kind":"Gateway", "name":"web", "uid":"gw-1", "controller":true}]}});
    let live: nozdormu_gateway_k8s::Secret = client.create_json(collection, &secret).await.unwrap();
    assert_eq!(live.metadata.owner_references[0].uid, "gw-1");
    let uid = live.metadata.uid.unwrap();
    let rv = live.metadata.resource_version.unwrap();
    assert!(client.delete_version(&path, "old-uid", &rv).await.is_err());
    assert!(client.delete_version(&path, &uid, "old-rv").await.is_err());
    client.get_json::<Value>(&path).await.unwrap();
    client.delete_version(&path, &uid, &rv).await.unwrap();
    assert!(
        client
            .get_json::<Value>(&path)
            .await
            .unwrap_err()
            .is_not_found()
    );
}

#[tokio::test]
async fn lease_elector_failover_and_status_deduplication() {
    let api = MockApiServer::start().await;
    let client = KubeClient::new(KubeClientConfig::plain(api.base_url())).unwrap();

    let (tx1, rx1) = watch::channel(false);
    let (tx2, rx2) = watch::channel(false);
    let mut cfg1 = LeaseConfig::new("gateway-system", "leader", "pod-1");
    cfg1.renew_interval = Duration::from_millis(80);
    let mut cfg2 = LeaseConfig::new("gateway-system", "leader", "pod-2");
    cfg2.renew_interval = Duration::from_millis(80);

    let l1 = LeaseElector::spawn(client.clone(), cfg1.clone(), rx1);
    let l2 = LeaseElector::spawn(client.clone(), cfg2.clone(), rx2);

    for _ in 0..40 {
        if l1.is_leader() || l2.is_leader() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(30)).await;
    }
    assert_ne!(l1.is_leader(), l2.is_leader(), "exactly one replica leads");

    // Shut down active leader -> standby must take over after step-down!
    let (active, standby) = if l1.is_leader() {
        (cfg1, cfg2)
    } else {
        (cfg2, cfg1)
    };
    let initial = active.current_term(&client).await.unwrap().unwrap();
    assert!(standby.current_term(&client).await.unwrap().is_none());
    let (active_tx, active_h, standby_tx, standby_h) = if l1.is_leader() {
        (tx1, l1, tx2, l2)
    } else {
        (tx2, l2, tx1, l1)
    };
    let _ = active_tx.send(true);
    active_h.join().await;

    for _ in 0..40 {
        if standby_h.is_leader() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(30)).await;
    }
    assert!(standby_h.is_leader());
    assert!(active.current_term(&client).await.unwrap().is_none());
    assert_ne!(
        standby.current_term(&client).await.unwrap().unwrap(),
        initial
    );
    let _ = standby_tx.send(true);
    standby_h.join().await;

    // Status deduplicator suppresses identical repeats and detects generation/body changes.
    let mut dedup = StatusDeduplicator::new();
    let s1 = json!({ "status": { "accepted": true } });
    let s2 = json!({ "status": { "accepted": false } });
    assert!(dedup.should_patch("gw/a", 1, &s1));
    assert!(!dedup.should_patch("gw/a", 1, &s1));
    assert!(dedup.should_patch("gw/a", 2, &s1));
    assert!(dedup.should_patch("gw/a", 2, &s2));
}

#[tokio::test]
async fn kube_embedded_provider_gateway_api_reference_grant_draining_and_readyz() {
    let api = MockApiServer::start().await;

    // Spawn HTTP Pod A & Pod B for draining test.
    let pod_a_hits = Arc::new(AtomicUsize::new(0));
    let pod_b_hits = Arc::new(AtomicUsize::new(0));
    let spawn_pod = |tag: &'static str, ctr: Arc<AtomicUsize>| async move {
        let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = l.local_addr().unwrap();
        tokio::spawn(async move {
            while let Ok((s, _)) = l.accept().await {
                let ctr = Arc::clone(&ctr);
                tokio::spawn(async move {
                    let svc = service_fn(move |_req: Request<Incoming>| {
                        let ctr = Arc::clone(&ctr);
                        async move {
                            ctr.fetch_add(1, Ordering::Relaxed);
                            Ok::<_, Infallible>(
                                Response::builder()
                                    .status(StatusCode::OK)
                                    .body(Full::new(Bytes::from(tag)))
                                    .unwrap(),
                            )
                        }
                    });
                    let _ = http1::Builder::new()
                        .serve_connection(TokioIo::new(s), svc)
                        .await;
                });
            }
        });
        addr
    };
    let pod_a = spawn_pod("pod-a", Arc::clone(&pod_a_hits)).await;
    let pod_b = spawn_pod("pod-b", Arc::clone(&pod_b_hits)).await;

    // Spawn h2c gRPC backend returning trailing grpc-status: 0.
    let grpc_l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let grpc_addr = grpc_l.local_addr().unwrap();
    tokio::spawn(async move {
        while let Ok((s, _)) = grpc_l.accept().await {
            tokio::spawn(async move {
                let svc = service_fn(|_req: Request<Incoming>| async move {
                    let (tx, rx) = mpsc::channel::<Result<Frame<Bytes>, Infallible>>(2);
                    tokio::spawn(async move {
                        let _ = tx
                            .send(Ok(Frame::data(Bytes::from_static(b"grpc-ok"))))
                            .await;
                        let mut trailers = http::HeaderMap::new();
                        trailers.insert("grpc-status", "0".parse().unwrap());
                        let _ = tx.send(Ok(Frame::trailers(trailers))).await;
                    });
                    Ok::<_, Infallible>(
                        Response::builder()
                            .status(StatusCode::OK)
                            .header("content-type", "application/grpc")
                            .body(ChanStream(rx))
                            .unwrap(),
                    )
                });
                let _ = http2::Builder::new(TokioExecutor::new())
                    .serve_connection(TokioIo::new(s), svc)
                    .await;
            });
        }
    });

    // TLS cert Secret simulating cert-manager output.
    let rc = generate_simple_self_signed(vec!["gw.k8s.local".to_owned()]).unwrap();
    api.seed(
        "/api/v1/namespaces/app/secrets/gw-tls",
        json!({
            "metadata": { "name": "gw-tls", "namespace": "app" },
            "type": "kubernetes.io/tls",
            "data": {
                "tls.crt": BASE64_STANDARD.encode(rc.cert.pem().as_bytes()),
                "tls.key": BASE64_STANDARD.encode(rc.signing_key.serialize_pem().as_bytes())
            }
        }),
    );
    api.seed(
        "/apis/gateway.networking.k8s.io/v1/gatewayclasses/nozdormu",
        json!({
            "metadata": { "name": "nozdormu" },
            "spec": { "controllerName": "gateway.nozdormu.io/controller" }
        }),
    );
    api.seed(
        "/apis/gateway.networking.k8s.io/v1/namespaces/app/gateways/main",
        json!({
            "metadata": { "name": "main", "namespace": "app", "generation": 1 },
            "spec": {
                "gatewayClassName": "nozdormu",
                "listeners": [
                    { "name": "http", "port": 18101, "protocol": "HTTP" },
                    {
                        "name": "https",
                        "hostname": "gw.k8s.local",
                        "port": 18102,
                        "protocol": "HTTPS",
                        "tls": {
                            "mode": "Terminate",
                            "certificateRefs": [{ "name": "gw-tls" }]
                        }
                    }
                ]
            }
        }),
    );
    api.seed(
        "/api/v1/namespaces/app/services/api",
        json!({
            "metadata": { "name": "api", "namespace": "app" },
            "spec": { "ports": [{ "name": "http", "port": 80, "targetPort": pod_a.port() }] }
        }),
    );
    api.seed(
        "/apis/discovery.k8s.io/v1/namespaces/app/endpointslices/api-1",
        json!({
            "metadata": {
                "name": "api-1",
                "namespace": "app",
                "labels": { "kubernetes.io/service-name": "api" }
            },
            "addressType": "IPv4",
            "ports": [{ "name": "http", "port": pod_a.port() }],
            "endpoints": [{
                "addresses": ["127.0.0.1"],
                "conditions": { "ready": true, "serving": true, "terminating": false }
            }]
        }),
    );
    api.seed(
        "/apis/discovery.k8s.io/v1/namespaces/app/endpointslices/api-2",
        json!({
            "metadata": {
                "name": "api-2",
                "namespace": "app",
                "labels": { "kubernetes.io/service-name": "api" }
            },
            "addressType": "IPv4",
            "ports": [{ "name": "http", "port": pod_b.port() }],
            "endpoints": [{
                "addresses": ["127.0.0.1"],
                "conditions": { "ready": true, "serving": true, "terminating": false }
            }]
        }),
    );
    api.seed(
        "/api/v1/namespaces/other/services/secret-svc",
        json!({
            "metadata": { "name": "secret-svc", "namespace": "other" },
            "spec": { "ports": [{ "name": "http", "port": 80, "targetPort": pod_b.port() }] }
        }),
    );
    api.seed(
        "/apis/discovery.k8s.io/v1/namespaces/other/endpointslices/secret-svc-1",
        json!({
            "metadata": {
                "name": "secret-svc-1",
                "namespace": "other",
                "labels": { "kubernetes.io/service-name": "secret-svc" }
            },
            "addressType": "IPv4",
            "ports": [{ "name": "http", "port": pod_b.port() }],
            "endpoints": [{
                "addresses": ["127.0.0.1"],
                "conditions": { "ready": true, "serving": true, "terminating": false }
            }]
        }),
    );
    api.seed(
        "/api/v1/namespaces/app/services/grpc-svc",
        json!({
            "metadata": { "name": "grpc-svc", "namespace": "app" },
            "spec": { "ports": [{ "name": "grpc", "port": 50051, "appProtocol": "kubernetes.io/h2c", "targetPort": grpc_addr.port() }] }
        }),
    );
    api.seed(
        "/apis/discovery.k8s.io/v1/namespaces/app/endpointslices/grpc-1",
        json!({
            "metadata": {
                "name": "grpc-1",
                "namespace": "app",
                "labels": { "kubernetes.io/service-name": "grpc-svc" }
            },
            "addressType": "IPv4",
            "ports": [{ "name": "grpc", "port": grpc_addr.port() }],
            "endpoints": [{
                "addresses": ["127.0.0.1"],
                "conditions": { "ready": true, "serving": true, "terminating": false }
            }]
        }),
    );
    api.seed(
        "/apis/gateway.networking.k8s.io/v1/namespaces/app/httproutes/web",
        json!({
            "metadata": { "name": "web", "namespace": "app", "generation": 1 },
            "spec": {
                "parentRefs": [{ "name": "main" }],
                "hostnames": ["gw.k8s.local"],
                "rules": [
                    {
                        "matches": [{ "path": { "type": "PathPrefix", "value": "/ok" } }],
                        "backendRefs": [{ "name": "api", "port": 80 }]
                    },
                    {
                        "matches": [{ "path": { "type": "PathPrefix", "value": "/cross" } }],
                        "backendRefs": [{ "name": "secret-svc", "namespace": "other", "port": 80 }]
                    }
                ]
            }
        }),
    );
    api.seed(
        "/apis/gateway.networking.k8s.io/v1/namespaces/app/grpcroutes/rpc",
        json!({
            "metadata": { "name": "rpc", "namespace": "app", "generation": 1 },
            "spec": {
                "parentRefs": [{ "name": "main" }],
                "hostnames": ["gw.k8s.local"],
                "rules": [{
                    "matches": [{ "method": { "service": "pkg.Echo", "method": "Ping" } }],
                    "backendRefs": [{ "name": "grpc-svc", "port": 50051 }]
                }]
            }
        }),
    );

    let cfg = EdgeConfig {
        mode: EdgeMode::Kubernetes,
        features: GlobalFeatureGates::on_demand(),
        reuse_port: false,
        listeners_per_addr: 1,
        drain_timeout_secs: 2,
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
            lease_name: "nozdormu-test-leader".to_owned(),
            pod_name: Some("pod-0".to_owned()),
            pod_ip: Some("127.0.0.1".to_owned()),
            enable_status_updates: true,
            auto_tls: None,
            shield_headless_service: None,
            gateway_addresses: Vec::new(),
            ..KubernetesConfig::default()
        }),
        ..Default::default()
    };

    let handle = EdgeRuntime::start_async(&cfg).await.unwrap();
    assert!(
        !handle.cache_subsystem().unwrap().is_active(),
        "L1 cache must stay dormant when no cache policy is attached"
    );
    assert!(
        !handle.waf_subsystem().unwrap().is_active(),
        "WAF must stay dormant when no WAF policy is attached"
    );
    let admin_addr = handle.admin_addr().unwrap();
    let http_addr = SocketAddr::from(([127, 0, 0, 1], 18101));
    let https_addr = SocketAddr::from(([127, 0, 0, 1], 18102));

    // 1. /readyz must be 200 OK after initial sync barrier.
    let tcp = TcpStream::connect(admin_addr).await.unwrap();
    let (mut s, c) = client_h1::handshake(TokioIo::new(tcp)).await.unwrap();
    tokio::spawn(async move {
        let _ = c.await;
    });
    let r = s
        .send_request(
            Request::builder()
                .uri("/readyz")
                .header("host", "localhost")
                .body(Full::new(Bytes::new()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(r.status(), StatusCode::OK);

    // 2. Same-ns /ok returns 200; cross-ns /cross without ReferenceGrant is rejected (500)!
    let get_http = |path: &str| {
        let path = path.to_owned();
        async move {
            let tcp = TcpStream::connect(http_addr).await.unwrap();
            let (mut s, c) = client_h1::handshake(TokioIo::new(tcp)).await.unwrap();
            tokio::spawn(async move {
                let _ = c.await;
            });
            let r = s
                .send_request(
                    Request::builder()
                        .uri(path)
                        .header("host", "gw.k8s.local")
                        .body(Full::new(Bytes::new()))
                        .unwrap(),
                )
                .await
                .unwrap();
            let st = r.status();
            let body =
                String::from_utf8(r.into_body().collect().await.unwrap().to_bytes().to_vec())
                    .unwrap();
            (st, body)
        }
    };
    assert_eq!(get_http("/ok").await.0, StatusCode::OK);
    let cross_status = get_http("/cross").await.0;
    assert!(
        cross_status == StatusCode::INTERNAL_SERVER_ERROR
            || cross_status == StatusCode::SERVICE_UNAVAILABLE,
        "cross-ns route without ReferenceGrant must fail closed (got {cross_status})"
    );

    // 3. Leader emitted ResolvedRefs=False status PATCH for web route.
    let mut saw_ref_false = false;
    for _ in 0..30 {
        if api.state.lock().status_patches.iter().any(|(p, v)| {
            p.ends_with("/httproutes/web/status") && v.to_string().contains("RefNotPermitted")
        }) {
            saw_ref_false = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert!(saw_ref_false, "expected ResolvedRefs=False patch");

    // 4. Add ReferenceGrant via Watch -> /cross immediately succeeds (200 OK)!
    api.seed(
        "/apis/gateway.networking.k8s.io/v1beta1/namespaces/other/referencegrants/allow-app",
        json!({
            "metadata": { "name": "allow-app", "namespace": "other" },
            "spec": {
                "from": [{ "group": "gateway.networking.k8s.io", "kind": "HTTPRoute", "namespace": "app" }],
                "to": [{ "group": "", "kind": "Service", "name": "secret-svc" }]
            }
        }),
    );
    let mut cross_ok = false;
    for _ in 0..40 {
        if get_http("/cross").await.0 == StatusCode::OK {
            cross_ok = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert!(cross_ok, "ReferenceGrant must unlock cross-ns /cross");

    // 5. HTTPS serves cert-manager-style Secret cert.
    let cli_tls = Arc::new(
        ClientConfig::builder_with_provider(
            Arc::new(rustls::crypto::aws_lc_rs::default_provider()),
        )
        .with_safe_default_protocol_versions()
        .unwrap()
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(AcceptAnyCert))
        .with_no_client_auth(),
    );
    let tcp_tls = TcpStream::connect(https_addr).await.unwrap();
    let tls_s = TlsConnector::from(cli_tls)
        .connect(ServerName::try_from("gw.k8s.local").unwrap(), tcp_tls)
        .await
        .unwrap();
    let (mut ts, tc) = client_h1::handshake(TokioIo::new(tls_s)).await.unwrap();
    tokio::spawn(async move {
        let _ = tc.await;
    });
    let tr = ts
        .send_request(
            Request::builder()
                .uri("/ok")
                .header("host", "gw.k8s.local")
                .body(Full::new(Bytes::new()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(tr.status(), StatusCode::OK);

    // 6. GRPCRoute over h2c preserves grpc-status: 0 trailer.
    let g_tcp = TcpStream::connect(http_addr).await.unwrap();
    let (mut gs, gc) = client_h2::handshake(TokioExecutor::new(), TokioIo::new(g_tcp))
        .await
        .unwrap();
    tokio::spawn(async move {
        let _ = gc.await;
    });
    let gr = gs
        .send_request(
            Request::builder()
                .method(Method::POST)
                .uri("http://gw.k8s.local/pkg.Echo/Ping")
                .header("content-type", "application/grpc")
                .body(Full::new(Bytes::from_static(b"hi")))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(gr.status(), StatusCode::OK);
    let gcol = gr.into_body().collect().await.unwrap();
    assert_eq!(
        gcol.trailers()
            .and_then(|t| t.get("grpc-status"))
            .and_then(|v| v.to_str().ok()),
        Some("0")
    );

    // 7. EndpointSlice marks pod-a terminating+serving -> Draining shifts 100% traffic to pod-b!
    api.modify(
        "/apis/discovery.k8s.io/v1/namespaces/app/endpointslices/api-1",
        json!({
            "metadata": {
                "name": "api-1",
                "namespace": "app",
                "labels": { "kubernetes.io/service-name": "api" }
            },
            "addressType": "IPv4",
            "ports": [{ "name": "http", "port": pod_a.port() }],
            "endpoints": [{
                "addresses": ["127.0.0.1"],
                "conditions": { "ready": false, "serving": true, "terminating": true }
            }]
        }),
    );
    tokio::time::sleep(Duration::from_millis(150)).await;
    let a_before = pod_a_hits.load(Ordering::Relaxed);
    let b_before = pod_b_hits.load(Ordering::Relaxed);
    for _ in 0..10 {
        let (_, body) = get_http("/ok").await;
        assert_eq!(body, "pod-b");
    }
    assert_eq!(
        pod_a_hits.load(Ordering::Relaxed),
        a_before,
        "pod_a got unexpected traffic during draining"
    );
    let b_after = pod_b_hits.load(Ordering::Relaxed);
    assert!(
        b_after >= b_before + 10,
        "expected pod_b hits >= {}, got {b_after}",
        b_before + 10
    );

    handle.shutdown().await;
}

#[tokio::test]
async fn kube_secret_lers_store_crud_and_cert_manager_guard() {
    let api = MockApiServer::start().await;
    let client = KubeClient::new(KubeClientConfig::plain(api.base_url())).unwrap();
    let store = KubeSecretLersStore::new(client, "gateway-system");

    // 1. Account roundtrip
    let acc_id = AccountId::try_new("prod-acme").unwrap();
    let acc = StoredAccount {
        directory: url::Url::parse("https://acme.invalid/dir").unwrap(),
        account_url: url::Url::parse("https://acme.invalid/acct/1").unwrap(),
        contact: vec![url::Url::parse("mailto:ops@example.com").unwrap()],
        private_key_pem: SecretString::from("PEM-KEY"),
        pending_private_key_pem: None,
        created_at: time::OffsetDateTime::now_utc(),
    };
    store.save_account(&acc_id, &acc).await.unwrap();
    let loaded_acc = store.load_account(&acc_id).await.unwrap().unwrap();
    assert_eq!(loaded_acc.account_url, acc.account_url);

    // 2. Cert save/load/list with `managed-by: lers` annotation
    let rc = generate_simple_self_signed(vec!["lers.k8s.local".to_owned()]).unwrap();
    let cn = CertName::from_subject(&SubjectId::try_new("lers.k8s.local").unwrap());
    let bundle = CertificateBundle::try_new(
        cn.clone(),
        rc.cert.pem(),
        SecretString::from(rc.signing_key.serialize_pem()),
    )
    .unwrap();
    store.save_certificate(&bundle).await.unwrap();
    let loaded_cert = store.load_certificate(&cn).await.unwrap().unwrap();
    assert_eq!(loaded_cert.name(), &cn);
    assert_eq!(store.list_certificates().await.unwrap(), vec![cn.clone()]);
    let saved_obj = api
        .state
        .lock()
        .objects
        .get("/api/v1/namespaces/gateway-system/secrets/nozdormu-lers-cert-lers.k8s.local")
        .unwrap()
        .clone();
    assert_eq!(
        saved_obj["metadata"]["annotations"][MANAGED_BY_ANNOTATION].as_str(),
        Some(MANAGED_BY_LERS)
    );

    // 3. Renewal state roundtrip
    let rs = RenewalState::default();
    store.save_renewal_state(&cn, &rs).await.unwrap();
    assert!(store.load_renewal_state(&cn).await.unwrap().is_some());

    // 4. Pre-existing unmanaged (cert-manager) Secret MUST NOT be overwritten!
    let ext_cn = CertName::from_subject(&SubjectId::try_new("ext.k8s.local").unwrap());
    api.seed(
        "/api/v1/namespaces/gateway-system/secrets/nozdormu-lers-cert-ext.k8s.local",
        json!({
            "metadata": {
                "name": "nozdormu-lers-cert-ext.k8s.local",
                "namespace": "gateway-system",
                "annotations": { "cert-manager.io/issuer-name": "letsencrypt" }
            },
            "type": "kubernetes.io/tls",
            "data": { "tls.crt": "T0xE", "tls.key": "S0VZ" }
        }),
    );
    let ext_rc = generate_simple_self_signed(vec!["ext.k8s.local".to_owned()]).unwrap();
    let ext_bundle = CertificateBundle::try_new(
        ext_cn,
        ext_rc.cert.pem(),
        SecretString::from(ext_rc.signing_key.serialize_pem()),
    )
    .unwrap();
    assert!(store.save_certificate(&ext_bundle).await.is_err());
    let still_old = api
        .state
        .lock()
        .objects
        .get("/api/v1/namespaces/gateway-system/secrets/nozdormu-lers-cert-ext.k8s.local")
        .unwrap()["data"]["tls.crt"]
        .as_str()
        .unwrap()
        .to_owned();
    assert_eq!(still_old, "T0xE", "cert-manager Secret must stay untouched");
}
