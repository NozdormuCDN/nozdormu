//! End-to-end test for `nozdormu-dns` `--mode kubernetes` (`ExternalDNS`, `RFC 9460`
//! `HTTPS`/`ALPN`, `GSLB` pool CRD, and live `ACME DNS-01` `TXT` records).

#![allow(clippy::expect_used, clippy::unwrap_used, clippy::too_many_lines)]

use std::collections::BTreeMap;
use std::convert::Infallible;
use std::net::{Ipv4Addr, SocketAddr};
use std::str::FromStr as _;
use std::sync::Arc;
use std::time::Duration;

use bytes::Bytes;
use http::{Method, Request, Response, StatusCode};
use http_body_util::combinators::BoxBody;
use http_body_util::{BodyExt as _, Full};
use hyper::body::{Frame, Incoming};
use hyper::server::conn::http1;
use hyper::service::service_fn;
use hyper_util::rt::TokioIo;
use nozdormu_dns::{DnsConfig, DnsKubernetesConfig, DnsListenersConfig, DnsMode, DnsRuntime};
use nozdormu_dns_wire::{
    DnsHeader, DnsMessage, DnsName, DnsQuestion, RData, RecordClass, RecordType, SvcbParam,
    decode_message, encode_message,
};
use parking_lot::Mutex;
use serde_json::{Value, json};
use tokio::net::{TcpListener, UdpSocket};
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

async fn udp_query(addr: SocketAddr, qname: &str, qtype: RecordType) -> DnsMessage {
    let sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let msg = DnsMessage {
        header: DnsHeader {
            id: 0x1234,
            rd: true,
            ..DnsHeader::default()
        },
        questions: vec![DnsQuestion {
            name: DnsName::from_str(qname).unwrap(),
            qtype,
            qclass: RecordClass::IN,
        }],
        answers: Vec::new(),
        authorities: Vec::new(),
        additionals: Vec::new(),
        edns: None,
    };
    let wire = encode_message(&msg, 4096).unwrap();
    sock.send_to(&wire, addr).await.unwrap();
    let mut buf = [0u8; 4096];
    let (n, _) = tokio::time::timeout(Duration::from_secs(2), sock.recv_from(&mut buf))
        .await
        .unwrap()
        .unwrap();
    decode_message(&buf[..n]).unwrap()
}

#[tokio::test]
async fn k8s_external_dns_https_svcb_gslb_acme_txt_and_live_watch_vip_update() {
    let api = MockApi::start().await;

    api.put_event(
        "ADDED",
        "/apis/dns.nozdormu.io/v1alpha1/namespaces/dns-sys/nozdormudnszones/example",
        json!({
            "metadata": { "name": "example", "namespace": "dns-sys" },
            "spec": {
                "origin": "example.com",
                "defaultTtl": 60,
                "enableHttpsSvcb": true,
                "acmeTxtChallenges": [
                    { "name": "_acme-challenge.app.example.com", "value": "acme-token-xyz", "ttl": 30 }
                ]
            }
        }),
    );
    api.put_event(
        "ADDED",
        "/apis/gateway.networking.k8s.io/v1/namespaces/app/gateways/main",
        json!({
            "metadata": { "name": "main", "namespace": "app" },
            "status": {
                "addresses": [{ "type": "IPAddress", "value": "203.0.113.10" }]
            }
        }),
    );
    api.put_event(
        "ADDED",
        "/apis/gateway.networking.k8s.io/v1/namespaces/app/httproutes/web",
        json!({
            "metadata": { "name": "web", "namespace": "app" },
            "spec": {
                "parentRefs": [{ "name": "main" }],
                "hostnames": ["app.example.com"]
            }
        }),
    );
    api.put_event(
        "ADDED",
        "/apis/dns.nozdormu.io/v1alpha1/namespaces/app/nozdormugslbpools/global",
        json!({
            "metadata": { "name": "global", "namespace": "app" },
            "spec": {
                "fqdn": "global.example.com",
                "ttlSecs": 30,
                "endpoints": [
                    { "id": "us", "ipv4": "198.51.100.10", "weight": 100 },
                    { "id": "eu", "ipv4": "198.51.100.20", "weight": 100 }
                ]
            }
        }),
    );

    let mut cfg = DnsConfig {
        mode: DnsMode::Kubernetes,
        listeners: DnsListenersConfig {
            udp: vec!["127.0.0.1:0".parse().unwrap()],
            udp_workers: 1,
            ..DnsListenersConfig::default()
        },
        kubernetes: Some(DnsKubernetesConfig {
            kubeconfig_path: None,
            server_url: Some(api.base_url()),
            in_cluster_host: None,
            in_cluster_port: None,
            default_zone_origin: Some("example.com".to_owned()),
            default_ttl: 60,
            enable_https_alpn_h3: true,
            enable_external_dns: true,
            cluster_dns: None,
        }),
        ..DnsConfig::default()
    };
    cfg.prober.enabled = false;

    let handle = DnsRuntime::start(&cfg).await.unwrap();
    let udp_addr = handle.udp_addrs()[0];

    // 1. A app.example.com -> 203.0.113.10
    let resp_a = udp_query(udp_addr, "app.example.com.", RecordType::A).await;
    assert!(
        resp_a
            .answers
            .iter()
            .any(|r| { matches!(r.rdata, RData::A(ip) if ip == Ipv4Addr::new(203, 0, 113, 10)) })
    );

    // 2. HTTPS app.example.com -> RFC 9460 SVCB advertising alpn=h3,h2
    let resp_https = udp_query(udp_addr, "app.example.com.", RecordType::HTTPS).await;
    assert!(resp_https.answers.iter().any(|r| match &r.rdata {
        RData::HTTPS(svcb) => svcb.params.iter().any(|p| match p {
            SvcbParam::Alpn(alpns) => {
                alpns.iter().any(|a| a == "h3") && alpns.iter().any(|a| a == "h2")
            }
            _ => false,
        }),
        _ => false,
    }));

    // 3. TXT _acme-challenge.app.example.com -> live DNS-01 token
    let resp_txt = udp_query(
        udp_addr,
        "_acme-challenge.app.example.com.",
        RecordType::TXT,
    )
    .await;
    assert!(resp_txt.answers.iter().any(|r| match &r.rdata {
        RData::TXT(chunks) => chunks.iter().any(|c| c == b"acme-token-xyz"),
        _ => false,
    }));

    // 4. GSLB pool resolves to one of the configured cluster VIPs.
    let resp_gslb = udp_query(udp_addr, "global.example.com.", RecordType::A).await;
    assert!(resp_gslb.answers.iter().any(|r| matches!(
        r.rdata,
        RData::A(ip) if ip == Ipv4Addr::new(198, 51, 100, 10) || ip == Ipv4Addr::new(198, 51, 100, 20)
    )));

    // 5. Watch mutation updating Gateway VIP -> UDP A query immediately returns 203.0.113.20!
    api.put_event(
        "MODIFIED",
        "/apis/gateway.networking.k8s.io/v1/namespaces/app/gateways/main",
        json!({
            "metadata": { "name": "main", "namespace": "app" },
            "status": {
                "addresses": [{ "type": "IPAddress", "value": "203.0.113.20" }]
            }
        }),
    );
    let mut updated = false;
    for _ in 0..40 {
        let r = udp_query(udp_addr, "app.example.com.", RecordType::A).await;
        if r.answers
            .iter()
            .any(|rr| matches!(rr.rdata, RData::A(ip) if ip == Ipv4Addr::new(203, 0, 113, 20)))
        {
            updated = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert!(
        updated,
        "Gateway status VIP update must propagate to live UDP DNS"
    );

    let _ = handle.shutdown().await;
}
