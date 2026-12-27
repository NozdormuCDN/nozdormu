#![forbid(unsafe_code)]
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::too_many_lines)]
//! E2E test verifying `nozdormu-dns 0.1.1` observability:
//! - Multi-dimensional `qtype` / `rcode` counters & fixed-bucket latency histograms
//! - Per-upstream RTT histograms and cache residency/miss/eviction metrics
//! - Kubernetes Watch sync health metrics (`nozdormu_dns_k8s_*`)
//! - `CoreDNS`-compatible `coredns_*` metrics & Linux `process_*` metrics
//! - `GET /debug/recent-errors` bounded diagnostic ring buffer
//! - In-place hot-reload preserving warm cache entries and rejecting invalid configs

use std::collections::BTreeMap;
use std::convert::Infallible;
use std::net::{Ipv4Addr, SocketAddr};
use std::str::FromStr as _;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use bytes::Bytes;
use http::{Method, Request, StatusCode};
use http_body_util::combinators::BoxBody;
use http_body_util::{BodyExt as _, Full};
use hyper::body::Incoming;
use hyper::client::conn::http1 as client_http1;
use hyper::server::conn::http1;
use hyper::service::service_fn;
use hyper_util::rt::TokioIo;
use nozdormu_dns::{
    DnsClusterDnsConfig, DnsConfig, DnsForwardConfig, DnsKubernetesConfig, DnsListenersConfig,
    DnsMode, DnsObservabilityConfig, DnsRuntime,
};
use nozdormu_dns_wire::{
    DnsHeader, DnsMessage, DnsName, DnsQuestion, DnsRecord, Opcode, RCode, RData, RecordClass,
    RecordType, decode_message, encode_message,
};
use parking_lot::Mutex;
use serde_json::{Value, json};
use tokio::net::{TcpListener, TcpStream, UdpSocket};
use tokio::sync::{broadcast, mpsc};

struct MockApi {
    addr: SocketAddr,
    state: Arc<Mutex<BTreeMap<String, Value>>>,
}

impl MockApi {
    async fn start() -> Self {
        let state = Arc::new(Mutex::new(BTreeMap::new()));
        let (wtx, _) = broadcast::channel::<(String, String)>(16);
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let st_srv = Arc::clone(&state);
        tokio::spawn(async move {
            while let Ok((stream, _)) = listener.accept().await {
                let st = Arc::clone(&st_srv);
                let wtx = wtx.clone();
                tokio::spawn(async move {
                    let svc = service_fn(move |req: Request<Incoming>| {
                        let st = Arc::clone(&st);
                        let wtx = wtx.clone();
                        async move { Ok::<_, Infallible>(handle_mock(&req, &st, &wtx)) }
                    });
                    let _ = http1::Builder::new()
                        .serve_connection(TokioIo::new(stream), svc)
                        .await;
                });
            }
        });
        Self { addr, state }
    }

    fn seed(&self, key: &str, mut obj: Value) {
        obj["metadata"]["resourceVersion"] = json!("2");
        self.state.lock().insert(key.to_owned(), obj);
    }

    fn base_url(&self) -> String {
        format!("http://{}", self.addr)
    }
}

struct ChanStream(mpsc::Receiver<Result<hyper::body::Frame<Bytes>, Infallible>>);

impl hyper::body::Body for ChanStream {
    type Data = Bytes;
    type Error = Infallible;

    fn poll_frame(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<Option<Result<hyper::body::Frame<Self::Data>, Self::Error>>> {
        self.0.poll_recv(cx)
    }
}

fn handle_mock(
    req: &Request<Incoming>,
    state: &Arc<Mutex<BTreeMap<String, Value>>>,
    wtx: &broadcast::Sender<(String, String)>,
) -> http::Response<BoxBody<Bytes, Infallible>> {
    let path = req.uri().path().to_owned();
    let is_watch = req
        .uri()
        .query()
        .is_some_and(|q| q.split('&').any(|p| p == "watch=true"));
    if is_watch {
        let mut rx = wtx.subscribe();
        let (tx, mrx) = mpsc::channel(8);
        tokio::spawn(async move {
            while let Ok((col, line)) = rx.recv().await {
                if col == path
                    && tx
                        .send(Ok(hyper::body::Frame::data(Bytes::from(line))))
                        .await
                        .is_err()
                {
                    break;
                }
            }
        });
        return http::Response::builder()
            .status(StatusCode::OK)
            .header("content-type", "application/json")
            .body(ChanStream(mrx).boxed())
            .unwrap();
    }
    let prefix = format!("{path}/");
    let items: Vec<Value> = state
        .lock()
        .iter()
        .filter(|(k, _)| k.starts_with(&prefix))
        .map(|(_, v)| v.clone())
        .collect();
    let body = serde_json::to_vec(&json!({
        "metadata": { "resourceVersion": "2" },
        "items": items
    }))
    .unwrap();
    http::Response::builder()
        .status(StatusCode::OK)
        .header("content-type", "application/json")
        .body(Full::new(Bytes::from(body)).boxed())
        .unwrap()
}

fn make_query(id: u16, name: &str, qtype: RecordType) -> DnsMessage {
    DnsMessage {
        header: DnsHeader {
            id,
            qr: false,
            opcode: Opcode::Query,
            aa: false,
            tc: false,
            rd: true,
            ra: false,
            z: false,
            ad: false,
            cd: false,
            rcode: RCode::NoError,
            qd_count: 1,
            an_count: 0,
            ns_count: 0,
            ar_count: 0,
        },
        questions: vec![DnsQuestion {
            name: DnsName::from_str(name).unwrap(),
            qtype,
            qclass: RecordClass::IN,
        }],
        answers: Vec::new(),
        authorities: Vec::new(),
        additionals: Vec::new(),
        edns: None,
    }
}

async fn udp_query(server: SocketAddr, msg: &DnsMessage) -> DnsMessage {
    let sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let wire = encode_message(msg, 1232).unwrap();
    sock.send_to(&wire, server).await.unwrap();
    let mut buf = [0u8; 4096];
    let (n, _) = tokio::time::timeout(Duration::from_secs(3), sock.recv_from(&mut buf))
        .await
        .unwrap()
        .unwrap();
    decode_message(&buf[..n]).unwrap()
}

async fn http_get(addr: SocketAddr, uri: &str) -> (StatusCode, String) {
    let stream = TcpStream::connect(addr).await.unwrap();
    let (mut sender, conn) = client_http1::handshake(TokioIo::new(stream)).await.unwrap();
    tokio::spawn(async move {
        let _ = conn.await;
    });
    let req = Request::builder()
        .method(Method::GET)
        .uri(uri)
        .header("host", "localhost")
        .body(Full::new(Bytes::new()))
        .unwrap();
    let resp = sender.send_request(req).await.unwrap();
    let status = resp.status();
    let body = resp.into_body().collect().await.unwrap().to_bytes();
    (status, String::from_utf8(body.to_vec()).unwrap())
}

async fn spawn_udp_upstream(
    ip: Ipv4Addr,
    servfail_name: &'static str,
) -> (SocketAddr, Arc<AtomicUsize>) {
    let sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let addr = sock.local_addr().unwrap();
    let hits = Arc::new(AtomicUsize::new(0));
    let h = Arc::clone(&hits);
    tokio::spawn(async move {
        let mut buf = [0u8; 4096];
        while let Ok((n, peer)) = sock.recv_from(&mut buf).await {
            let Ok(q) = decode_message(&buf[..n]) else {
                continue;
            };
            h.fetch_add(1, Ordering::Relaxed);
            let q0 = q.questions[0].clone();
            let qname_str = q0.name.to_string();
            let is_sf = qname_str.contains(servfail_name);
            let answers = if is_sf {
                Vec::new()
            } else {
                vec![DnsRecord::new(q0.name.clone(), 60, RData::A(ip))]
            };
            let reply = DnsMessage {
                header: DnsHeader {
                    id: q.header.id,
                    qr: true,
                    opcode: Opcode::Query,
                    aa: false,
                    tc: false,
                    rd: true,
                    ra: true,
                    z: false,
                    ad: false,
                    cd: false,
                    rcode: if is_sf {
                        RCode::ServFail
                    } else {
                        RCode::NoError
                    },
                    qd_count: 1,
                    an_count: u16::try_from(answers.len()).unwrap_or(0),
                    ns_count: 0,
                    ar_count: 0,
                },
                questions: vec![q0],
                answers,
                authorities: Vec::new(),
                additionals: Vec::new(),
                edns: None,
            };
            if let Ok(wire) = encode_message(&reply, 1232) {
                let _ = sock.send_to(&wire, peer).await;
            }
        }
    });
    (addr, hits)
}

#[tokio::test]
async fn observability_metrics_coredns_compat_recent_errors_and_hot_reload() {
    let api = MockApi::start().await;
    api.seed(
        "/api/v1/services/default/kubernetes",
        json!({
            "metadata": { "name": "kubernetes", "namespace": "default" },
            "spec": {
                "type": "ClusterIP",
                "clusterIP": "10.43.0.1",
                "clusterIPs": ["10.43.0.1"],
                "ports": [{ "name": "https", "protocol": "TCP", "port": 443 }]
            }
        }),
    );

    let (up1, up1_hits) =
        spawn_udp_upstream(Ipv4Addr::new(198, 51, 100, 10), "broken.example").await;
    let (up2, up2_hits) =
        spawn_udp_upstream(Ipv4Addr::new(198, 51, 100, 20), "broken.example").await;

    let mut cfg = DnsConfig {
        mode: DnsMode::Kubernetes,
        listeners: DnsListenersConfig {
            udp: vec!["127.0.0.1:0".parse().unwrap()],
            udp_workers: 1,
            admin: Some("127.0.0.1:0".parse().unwrap()),
            ..DnsListenersConfig::default()
        },
        forward: DnsForwardConfig {
            enabled: true,
            upstreams: vec![format!("udp://{up1}")],
            min_ttl_secs: 60,
            max_ttl_secs: 60,
            negative_ttl_secs: 10,
            timeout_ms: 500,
            ..DnsForwardConfig::default()
        },
        observability: DnsObservabilityConfig {
            compat_coredns_metrics: true,
            slow_query_threshold_ms: 50,
            error_log_per_sec: 100,
            error_log_burst: 100,
            recent_errors_capacity: 64,
            debug_domains: Vec::new(),
            reload_interval_secs: 0,
        },
        kubernetes: Some(DnsKubernetesConfig {
            server_url: Some(api.base_url()),
            enable_external_dns: false,
            cluster_dns: Some(DnsClusterDnsConfig {
                enabled: true,
                watch_nodes: false,
                ..DnsClusterDnsConfig::default()
            }),
            ..DnsKubernetesConfig::default()
        }),
        ..DnsConfig::default()
    };
    cfg.rrl.enabled = false;
    cfg.prober.enabled = false;

    let handle = DnsRuntime::start(&cfg).await.unwrap();
    let udp_addr = handle.udp_addrs()[0];
    let admin_addr = handle.admin_addr().unwrap();

    // 1. Cluster DNS hit
    let r = udp_query(
        udp_addr,
        &make_query(1, "kubernetes.default.svc.cluster.local.", RecordType::A),
    )
    .await;
    assert_eq!(r.header.rcode, RCode::NoError);

    // 2. External forward cache miss -> warm hit
    let r = udp_query(
        udp_addr,
        &make_query(2, "cached.example.com.", RecordType::A),
    )
    .await;
    assert_eq!(
        r.answers[0].rdata,
        RData::A(Ipv4Addr::new(198, 51, 100, 10))
    );
    let r = udp_query(
        udp_addr,
        &make_query(3, "cached.example.com.", RecordType::A),
    )
    .await;
    assert_eq!(
        r.answers[0].rdata,
        RData::A(Ipv4Addr::new(198, 51, 100, 10))
    );
    assert_eq!(up1_hits.load(Ordering::Relaxed), 1);

    // 3. Upstream SERVFAIL -> recorded in /debug/recent-errors
    let r = udp_query(udp_addr, &make_query(4, "broken.example.", RecordType::A)).await;
    assert_eq!(r.header.rcode, RCode::ServFail);

    // 4. Verify /metrics (native + per-upstream + cache + k8s watch + process_* + coredns_*)
    let (status, metrics) = http_get(admin_addr, "/metrics").await;
    assert_eq!(status, StatusCode::OK);
    for needle in [
        "nozdormu_dns_queries_by_type_total{type=\"A\"}",
        "nozdormu_dns_responses_by_rcode_total{rcode=\"NOERROR\"}",
        "nozdormu_dns_request_duration_seconds_bucket{le=\"0.0005\"}",
        "nozdormu_dns_forward_cache_entries{type=\"positive\"} 1",
        "nozdormu_dns_forward_cache_hits_by_type_total{type=\"positive\"} 1",
        "nozdormu_dns_forward_cache_misses_total",
        "nozdormu_dns_upstream_requests_total{to=\"udp://",
        "nozdormu_dns_upstream_duration_seconds_bucket{to=\"udp://",
        "nozdormu_dns_k8s_resource_synced{kind=\"Service\"} 1",
        "nozdormu_dns_k8s_resource_items{kind=\"Service\"} 1",
        "nozdormu_dns_k8s_last_sync_timestamp_seconds",
        "process_open_fds",
        "process_resident_memory_bytes",
        "process_cpu_seconds_total",
        "coredns_build_info{version=\"nozdormu-0.1.1\"} 1",
        "coredns_panics_total 0",
        "coredns_dns_requests_total{server=\"dns://:53\",zone=\".\",proto=\"udp\"}",
        "coredns_dns_responses_total{server=\"dns://:53\",zone=\".\",rcode=\"NOERROR\"}",
        "coredns_dns_request_duration_seconds_bucket{server=\"dns://:53\",zone=\".\",le=\"0.001\"}",
        "coredns_cache_entries{server=\"dns://:53\",type=\"success\"} 1",
        "coredns_forward_requests_total{to=\"udp://",
    ] {
        assert!(
            metrics.contains(needle),
            "missing metric `{needle}` in:\n{metrics}"
        );
    }

    // 5. Verify GET /debug/recent-errors contains upstream_servfail for broken.example.
    let (status, dbg_json) = http_get(admin_addr, "/debug/recent-errors").await;
    assert_eq!(status, StatusCode::OK);
    let dbg: Value = serde_json::from_str(&dbg_json).unwrap();
    assert!(dbg["count"].as_u64().unwrap() >= 1, "got: {dbg_json}");
    let events = dbg["events"].as_array().unwrap();
    assert!(
        events
            .iter()
            .any(|e| e["qname"] == "broken.example." && e["rcode"] == "ServFail"),
        "expected broken.example. ServFail event in {dbg_json}"
    );

    // 6. Hot-reload: switch upstream to up2 + debug_domains, keep cached.example.com. warm!
    cfg.forward.upstreams = vec![format!("udp://{up2}")];
    cfg.observability.debug_domains = vec!["trace-me.example".to_owned()];
    handle.reload_from_config(&cfg).unwrap();

    // Warm entry still served from cache (still up1's IP, zero hit to up2)
    let r = udp_query(
        udp_addr,
        &make_query(5, "cached.example.com.", RecordType::A),
    )
    .await;
    assert_eq!(
        r.answers[0].rdata,
        RData::A(Ipv4Addr::new(198, 51, 100, 10))
    );
    assert_eq!(up2_hits.load(Ordering::Relaxed), 0);

    // Fresh query goes to up2 & triggers debug_domain event
    let r = udp_query(udp_addr, &make_query(6, "trace-me.example.", RecordType::A)).await;
    assert_eq!(
        r.answers[0].rdata,
        RData::A(Ipv4Addr::new(198, 51, 100, 20))
    );
    assert_eq!(up2_hits.load(Ordering::Relaxed), 1);

    // Invalid hot-reload is rejected and increments reload error counter
    let mut bad = cfg.clone();
    bad.forward.upstreams = vec!["invalid-target".to_owned()];
    assert!(handle.reload_from_config(&bad).is_err());

    let (_, metrics_after) = http_get(admin_addr, "/metrics").await;
    assert!(metrics_after.contains("nozdormu_dns_config_reloads_total 1"));
    assert!(metrics_after.contains("nozdormu_dns_config_reload_errors_total 1"));

    let (_, reloaded_dbg_json) = http_get(admin_addr, "/debug/recent-errors").await;
    let dbg2: Value = serde_json::from_str(&reloaded_dbg_json).unwrap();
    assert!(
        dbg2["events"]
            .as_array()
            .unwrap()
            .iter()
            .any(|e| e["qname"] == "trace-me.example." && e["reason"] == "debug_domain"),
        "expected debug_domain event in {reloaded_dbg_json}"
    );

    let _ = handle.shutdown().await;
}
