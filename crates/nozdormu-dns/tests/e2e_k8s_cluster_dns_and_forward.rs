//! End-to-end tests for `nozdormu-dns` Kubernetes Cluster DNS v1.1.0, `NodeHosts`, reverse
//! `PTR` with fallthrough, `ShardedForwardCache` + `Singleflight`, `UDP -> TCP` `TC=1` fallback,
//! encrypted `DoT` (`tls://`) forwarding, and `/readyz`.

#![allow(clippy::expect_used, clippy::unwrap_used, clippy::too_many_lines)]

use std::collections::BTreeMap;
use std::convert::Infallible;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::str::FromStr as _;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use bytes::Bytes;
use http::{Method, Request, Response, StatusCode};
use http_body_util::combinators::BoxBody;
use http_body_util::{BodyExt as _, Full};
use hyper::body::{Frame, Incoming};
use hyper::server::conn::http1;
use hyper::service::service_fn;
use hyper_util::rt::TokioIo;
use nozdormu_dns::{
    DnsClusterDnsConfig, DnsConfig, DnsForwardConfig, DnsKubernetesConfig, DnsListenersConfig,
    DnsMode, DnsPodsMode, DnsRrlConfig, DnsRuntime,
};
use nozdormu_dns_wire::{
    DnsHeader, DnsMessage, DnsName, DnsQuestion, DnsRecord, Opcode, RCode, RData, RecordClass,
    RecordType, decode_message, encode_message, encode_tcp_frame,
};
use parking_lot::Mutex;
use rcgen::{CertificateParams, KeyPair, PKCS_ECDSA_P256_SHA256};
use rustls::ServerConfig;
use rustls::pki_types::pem::PemObject as _;
use rustls::pki_types::{CertificateDer, PrivateKeyDer};
use serde_json::{Value, json};
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
use tokio::net::{TcpListener, TcpStream, UdpSocket};
use tokio::sync::{broadcast, mpsc};
use tokio_rustls::TlsAcceptor;

#[derive(Default)]
struct MockState {
    objects: BTreeMap<String, Value>,
    rv: u64,
}

struct MockApi {
    addr: SocketAddr,
    state: Arc<Mutex<MockState>>,
}

impl MockApi {
    async fn start() -> Self {
        let state = Arc::new(Mutex::new(MockState {
            rv: 1,
            ..Default::default()
        }));
        let (watch_tx, _) = broadcast::channel::<(String, String)>(128);
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let st_srv = Arc::clone(&state);
        tokio::spawn(async move {
            while let Ok((stream, _)) = listener.accept().await {
                let st = Arc::clone(&st_srv);
                let wtx = watch_tx.clone();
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

    fn seed(&self, item_path: &str, mut obj: Value) {
        let mut st = self.state.lock();
        st.rv += 1;
        obj["metadata"]["resourceVersion"] = json!(st.rv.to_string());
        st.objects.insert(item_path.to_owned(), obj);
    }

    fn base_url(&self) -> String {
        format!("http://{}", self.addr)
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

fn handle_mock(
    req: &Request<Incoming>,
    state: &Arc<Mutex<MockState>>,
    watch_tx: &broadcast::Sender<(String, String)>,
) -> Response<BoxBody<Bytes, Infallible>> {
    if req.method() != Method::GET {
        return json_resp(StatusCode::NOT_FOUND, &json!({}));
    }
    let path = req.uri().path().to_owned();
    let is_watch = req
        .uri()
        .query()
        .is_some_and(|q| q.split('&').any(|p| p == "watch=true"));
    if is_watch {
        let mut rx = watch_tx.subscribe();
        let (tx, mrx) = mpsc::channel(32);
        tokio::spawn(async move {
            while let Ok((col, line)) = rx.recv().await {
                if col == path && tx.send(Ok(Frame::data(Bytes::from(line)))).await.is_err() {
                    break;
                }
            }
        });
        return Response::builder()
            .status(StatusCode::OK)
            .header("content-type", "application/json")
            .body(ChanStream(mrx).boxed())
            .unwrap();
    }
    let (rv, items): (u64, Vec<Value>) = {
        let st = state.lock();
        let prefix = format!("{path}/");
        let list = st
            .objects
            .iter()
            .filter(|(k, _)| k.starts_with(&prefix))
            .map(|(_, v)| v.clone())
            .collect();
        (st.rv, list)
    };
    json_resp(
        StatusCode::OK,
        &json!({
            "metadata": { "resourceVersion": rv.to_string() },
            "items": items
        }),
    )
}

fn make_query(id: u16, name: &str, qtype: RecordType, rd: bool) -> DnsMessage {
    DnsMessage {
        header: DnsHeader {
            id,
            qr: false,
            opcode: Opcode::Query,
            aa: false,
            tc: false,
            rd,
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
        .expect("udp reply timeout")
        .unwrap();
    decode_message(&buf[..n]).unwrap()
}

async fn tcp_query(server: SocketAddr, msg: &DnsMessage) -> DnsMessage {
    let mut stream = TcpStream::connect(server).await.unwrap();
    let wire = encode_message(msg, 1232).unwrap();
    let framed = encode_tcp_frame(&wire).unwrap();
    stream.write_all(&framed).await.unwrap();
    let mut len_buf = [0u8; 2];
    tokio::time::timeout(Duration::from_secs(3), stream.read_exact(&mut len_buf))
        .await
        .expect("tcp len timeout")
        .unwrap();
    let mut payload = vec![0u8; usize::from(u16::from_be_bytes(len_buf))];
    stream.read_exact(&mut payload).await.unwrap();
    decode_message(&payload).unwrap()
}

fn build_upstream_reply(q: &DnsMessage, tc: bool) -> DnsMessage {
    let question = q.questions[0].clone();
    let qname = question.name.to_string().to_ascii_lowercase();
    let mut answers = Vec::new();
    let mut authorities = Vec::new();
    let mut rcode = RCode::NoError;

    if tc {
        // Return TC=1 with empty answers to trigger UDP->TCP retry.
    } else if qname.starts_with("ext.example.org") && question.qtype == RecordType::A {
        answers.push(DnsRecord::new(
            question.name.clone(),
            20,
            RData::A(Ipv4Addr::new(203, 0, 113, 77)),
        ));
    } else if qname.starts_with("slow.example.org") && question.qtype == RecordType::A {
        answers.push(DnsRecord::new(
            question.name.clone(),
            20,
            RData::A(Ipv4Addr::new(203, 0, 113, 88)),
        ));
    } else if qname.starts_with("big-tcp.example.org") && question.qtype == RecordType::A {
        answers.push(DnsRecord::new(
            question.name.clone(),
            20,
            RData::A(Ipv4Addr::new(203, 0, 113, 99)),
        ));
    } else if qname == "8.8.8.8.in-addr.arpa." && question.qtype == RecordType::PTR {
        answers.push(DnsRecord::new(
            question.name.clone(),
            20,
            RData::PTR(DnsName::from_str("dns.google.").unwrap()),
        ));
    } else {
        rcode = RCode::NxDomain;
        authorities.push(DnsRecord::new(
            DnsName::from_str("example.org.").unwrap(),
            15,
            RData::SOA {
                mname: DnsName::from_str("ns1.example.org.").unwrap(),
                rname: DnsName::from_str("admin.example.org.").unwrap(),
                serial: 1,
                refresh: 3600,
                retry: 600,
                expire: 86_400,
                minimum: 15,
            },
        ));
    }

    DnsMessage {
        header: DnsHeader {
            id: q.header.id,
            qr: true,
            opcode: Opcode::Query,
            aa: false,
            tc,
            rd: q.header.rd,
            ra: true,
            z: false,
            ad: false,
            cd: q.header.cd,
            rcode,
            qd_count: 1,
            an_count: u16::try_from(answers.len()).unwrap(),
            ns_count: u16::try_from(authorities.len()).unwrap(),
            ar_count: 0,
        },
        questions: vec![question],
        answers,
        authorities,
        additionals: Vec::new(),
        edns: None,
    }
}

async fn spawn_udp_tcp_upstream() -> (SocketAddr, Arc<AtomicUsize>, Arc<AtomicUsize>) {
    let udp = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
    let addr = udp.local_addr().unwrap();
    let tcp = TcpListener::bind(addr).await.unwrap();
    let udp_hits = Arc::new(AtomicUsize::new(0));
    let tcp_hits = Arc::new(AtomicUsize::new(0));

    let uh = Arc::clone(&udp_hits);
    let u = Arc::clone(&udp);
    tokio::spawn(async move {
        let mut buf = [0u8; 4096];
        while let Ok((n, peer)) = u.recv_from(&mut buf).await {
            let Ok(q) = decode_message(&buf[..n]) else {
                continue;
            };
            uh.fetch_add(1, Ordering::Relaxed);
            let qname = q.questions[0].name.to_string().to_ascii_lowercase();
            let tc = qname.starts_with("big-tcp.example.org");
            if qname.starts_with("slow.example.org") {
                tokio::time::sleep(Duration::from_millis(80)).await;
            }
            let reply = build_upstream_reply(&q, tc);
            let wire = encode_message(&reply, 1232).unwrap();
            let _ = u.send_to(&wire, peer).await;
        }
    });

    let th = Arc::clone(&tcp_hits);
    tokio::spawn(async move {
        while let Ok((mut stream, _)) = tcp.accept().await {
            let th = Arc::clone(&th);
            tokio::spawn(async move {
                let mut lb = [0u8; 2];
                while stream.read_exact(&mut lb).await.is_ok() {
                    let fl = usize::from(u16::from_be_bytes(lb));
                    let mut p = vec![0u8; fl];
                    if stream.read_exact(&mut p).await.is_err() {
                        break;
                    }
                    let Ok(q) = decode_message(&p) else {
                        break;
                    };
                    th.fetch_add(1, Ordering::Relaxed);
                    let reply = build_upstream_reply(&q, false);
                    let wire = encode_message(&reply, 4096).unwrap();
                    let framed = encode_tcp_frame(&wire).unwrap();
                    if stream.write_all(&framed).await.is_err() {
                        break;
                    }
                }
            });
        }
    });

    (addr, udp_hits, tcp_hits)
}

#[tokio::test]
async fn cluster_dns_v110_and_forward_cache_singleflight_and_tc_fallback() {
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
    api.seed(
        "/api/v1/services/dmit-ad/postgres",
        json!({
            "metadata": { "name": "postgres", "namespace": "dmit-ad" },
            "spec": {
                "type": "ClusterIP",
                "clusterIP": "None",
                "ports": [{ "name": "pg", "protocol": "TCP", "port": 5432 }]
            }
        }),
    );
    api.seed(
        "/apis/discovery.k8s.io/v1/endpointslices/dmit-ad/postgres-abc",
        json!({
            "metadata": {
                "name": "postgres-abc",
                "namespace": "dmit-ad",
                "labels": { "kubernetes.io/service-name": "postgres" }
            },
            "addressType": "IPv4",
            "endpoints": [
                { "addresses": ["10.42.2.248"], "hostname": "postgres-0", "conditions": { "ready": true } },
                { "addresses": ["10.42.2.249"], "hostname": "postgres-1", "conditions": { "ready": true } }
            ],
            "ports": [{ "name": "pg", "protocol": "TCP", "port": 5432 }]
        }),
    );
    api.seed(
        "/api/v1/services/dmit-ad/empty-hl",
        json!({
            "metadata": { "name": "empty-hl", "namespace": "dmit-ad" },
            "spec": { "type": "ClusterIP", "clusterIP": "None", "ports": [] }
        }),
    );
    api.seed(
        "/api/v1/services/default/ext-svc",
        json!({
            "metadata": { "name": "ext-svc", "namespace": "default" },
            "spec": { "type": "ExternalName", "externalName": "ext.example.org" }
        }),
    );
    api.seed(
        "/api/v1/nodes/k3s-server-1",
        json!({
            "metadata": { "name": "k3s-server-1" },
            "status": {
                "addresses": [
                    { "type": "InternalIP", "address": "192.0.2.41" },
                    { "type": "Hostname", "address": "k3s-server-1" }
                ]
            }
        }),
    );

    let (upstream_addr, udp_hits, tcp_hits) = spawn_udp_tcp_upstream().await;

    let cfg = DnsConfig {
        mode: DnsMode::Kubernetes,
        listeners: DnsListenersConfig {
            udp: vec!["127.0.0.1:0".parse().unwrap()],
            udp_workers: 1,
            tcp: vec!["127.0.0.1:0".parse().unwrap()],
            admin: Some("127.0.0.1:0".parse().unwrap()),
            ..Default::default()
        },
        rrl: DnsRrlConfig {
            enabled: false,
            ..Default::default()
        },
        forward: DnsForwardConfig {
            enabled: true,
            upstreams: vec![format!("udp://{upstream_addr}")],
            cache_max_entries: 1024,
            min_ttl_secs: 1,
            max_ttl_secs: 30,
            negative_ttl_secs: 30,
            timeout_ms: 2000,
            max_inflight: 64,
            ..Default::default()
        },
        kubernetes: Some(DnsKubernetesConfig {
            server_url: Some(api.base_url()),
            enable_external_dns: false,
            cluster_dns: Some(DnsClusterDnsConfig {
                enabled: true,
                cluster_domain: "cluster.local".to_owned(),
                ttl_secs: 5,
                pods_mode: DnsPodsMode::Insecure,
                watch_nodes: true,
                hosts_file: None,
                ns_ip: Some(Ipv4Addr::new(10, 43, 0, 10)),
            }),
            ..Default::default()
        }),
        ..Default::default()
    };

    let handle = DnsRuntime::start(&cfg).await.unwrap();
    let udp_addr = handle.udp_addrs()[0];
    let tcp_addr = handle.tcp_addrs()[0];
    let admin_addr = handle.admin_addr().unwrap();

    // /readyz -> 200 OK
    let mut http_conn = TcpStream::connect(admin_addr).await.unwrap();
    http_conn
        .write_all(b"GET /readyz HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
        .await
        .unwrap();
    let mut ready_buf = String::new();
    http_conn.read_to_string(&mut ready_buf).await.unwrap();
    assert!(ready_buf.starts_with("HTTP/1.1 200 OK"), "got: {ready_buf}");

    // 1. dns-version.cluster.local TXT "1.1.0"
    let r = udp_query(
        udp_addr,
        &make_query(1, "dns-version.cluster.local.", RecordType::TXT, true),
    )
    .await;
    assert_eq!(r.header.rcode, RCode::NoError);
    assert!(r.header.ra);
    assert_eq!(r.answers[0].rdata, RData::TXT(vec![b"1.1.0".to_vec()]));

    // 2. ClusterIP A & SRV
    let r = udp_query(
        udp_addr,
        &make_query(
            2,
            "kubernetes.default.svc.cluster.local.",
            RecordType::A,
            true,
        ),
    )
    .await;
    assert_eq!(r.header.rcode, RCode::NoError);
    assert_eq!(r.answers[0].rdata, RData::A(Ipv4Addr::new(10, 43, 0, 1)));

    let r = udp_query(
        udp_addr,
        &make_query(
            3,
            "_https._tcp.kubernetes.default.svc.cluster.local.",
            RecordType::SRV,
            true,
        ),
    )
    .await;
    assert_eq!(r.header.rcode, RCode::NoError);
    assert!(matches!(r.answers[0].rdata, RData::SRV { port: 443, .. }));
    assert_ne!(r.additionals.len(), 0);

    // 3. Headless StatefulSet pod hostname + multi-IP + empty-hl NODATA
    let r = udp_query(
        udp_addr,
        &make_query(
            4,
            "postgres-0.postgres.dmit-ad.svc.cluster.local.",
            RecordType::A,
            true,
        ),
    )
    .await;
    assert_eq!(r.answers[0].rdata, RData::A(Ipv4Addr::new(10, 42, 2, 248)));

    let r = udp_query(
        udp_addr,
        &make_query(
            5,
            "postgres.dmit-ad.svc.cluster.local.",
            RecordType::A,
            true,
        ),
    )
    .await;
    assert_eq!(r.answers.len(), 2);

    let r = udp_query(
        udp_addr,
        &make_query(
            6,
            "empty-hl.dmit-ad.svc.cluster.local.",
            RecordType::A,
            true,
        ),
    )
    .await;
    assert_eq!(r.header.rcode, RCode::NoError);
    assert_eq!(r.answers.len(), 0);
    assert_eq!(r.authorities.len(), 1);

    // 4. ndots:5 NXDOMAIN inside cluster.local (with RA=1 + SOA)
    let r = udp_query(
        udp_addr,
        &make_query(
            7,
            "github.com.dmit-ad.svc.cluster.local.",
            RecordType::A,
            true,
        ),
    )
    .await;
    assert_eq!(r.header.rcode, RCode::NxDomain);
    assert!(r.header.ra);
    assert_eq!(r.authorities.len(), 1);

    // 5. pods insecure
    let r = udp_query(
        udp_addr,
        &make_query(
            8,
            "10-42-5-74.dmit-ad.pod.cluster.local.",
            RecordType::A,
            true,
        ),
    )
    .await;
    assert_eq!(r.answers[0].rdata, RData::A(Ipv4Addr::new(10, 42, 5, 74)));

    // 6. Node hostname A hit & AAAA NODATA (no leak to external)
    let r = udp_query(
        udp_addr,
        &make_query(9, "k3s-server-1.", RecordType::A, true),
    )
    .await;
    assert_eq!(r.answers[0].rdata, RData::A(Ipv4Addr::new(192, 0, 2, 41)));

    let hits_before = udp_hits.load(Ordering::Relaxed);
    let r = udp_query(
        udp_addr,
        &make_query(10, "k3s-server-1.", RecordType::AAAA, true),
    )
    .await;
    assert_eq!(r.header.rcode, RCode::NoError);
    assert_eq!(r.answers.len(), 0);
    assert_eq!(udp_hits.load(Ordering::Relaxed), hits_before);

    // 7. Reverse PTR: cluster IP hit + external IP fallthrough
    let r = udp_query(
        udp_addr,
        &make_query(11, "1.0.43.10.in-addr.arpa.", RecordType::PTR, true),
    )
    .await;
    assert_eq!(r.header.rcode, RCode::NoError);
    assert_ne!(r.answers.len(), 0);

    let r = udp_query(
        udp_addr,
        &make_query(12, "8.8.8.8.in-addr.arpa.", RecordType::PTR, true),
    )
    .await;
    assert_eq!(r.header.rcode, RCode::NoError);
    assert_eq!(
        r.answers[0].rdata,
        RData::PTR(DnsName::from_str("dns.google.").unwrap())
    );

    // 8. ExternalName CNAME chasing through upstream forwarder
    let r = udp_query(
        udp_addr,
        &make_query(
            13,
            "ext-svc.default.svc.cluster.local.",
            RecordType::A,
            true,
        ),
    )
    .await;
    assert_eq!(r.header.rcode, RCode::NoError);
    assert!(r.answers.len() >= 2);
    assert!(matches!(r.answers[0].rdata, RData::CNAME(_)));
    assert_eq!(r.answers[1].rdata, RData::A(Ipv4Addr::new(203, 0, 113, 77)));

    // 9. Cache hit verification + TCP listener parity
    let hits_before_cache = udp_hits.load(Ordering::Relaxed);
    let r_cached = tcp_query(
        tcp_addr,
        &make_query(14, "ext.example.org.", RecordType::A, true),
    )
    .await;
    assert_eq!(
        r_cached.answers[0].rdata,
        RData::A(Ipv4Addr::new(203, 0, 113, 77))
    );
    assert_eq!(udp_hits.load(Ordering::Relaxed), hits_before_cache);

    // 10. Singleflight coalescing (10 concurrent slow queries -> 1 upstream hit)
    let slow_before = udp_hits.load(Ordering::Relaxed);
    let mut futs = Vec::new();
    for i in 0..10u16 {
        futs.push(tokio::spawn(async move {
            udp_query(
                udp_addr,
                &make_query(100 + i, "slow.example.org.", RecordType::A, true),
            )
            .await
        }));
    }
    for f in futs {
        let res = f.await.unwrap();
        assert_eq!(
            res.answers[0].rdata,
            RData::A(Ipv4Addr::new(203, 0, 113, 88))
        );
    }
    assert_eq!(udp_hits.load(Ordering::Relaxed) - slow_before, 1);

    // 11. TC=1 UDP -> TCP automatic fallback
    let tcp_before = tcp_hits.load(Ordering::Relaxed);
    let r_tc = udp_query(
        udp_addr,
        &make_query(20, "big-tcp.example.org.", RecordType::A, true),
    )
    .await;
    assert_eq!(
        r_tc.answers[0].rdata,
        RData::A(Ipv4Addr::new(203, 0, 113, 99))
    );
    assert_eq!(tcp_hits.load(Ordering::Relaxed) - tcp_before, 1);

    let report = handle.shutdown().await;
    assert!(report.clean);
}

#[tokio::test]
async fn dot_encrypted_upstream_forwarding_works() {
    // Generate self-signed cert for SAN IP 127.0.0.1 and DNS dot.upstream.local.
    let key = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256).unwrap();
    let params = CertificateParams::new(vec![
        "dot.upstream.local".to_owned(),
        "127.0.0.1".to_owned(),
    ])
    .unwrap();
    let cert = params.self_signed(&key).unwrap();
    let cert_pem = cert.pem();
    let key_pem = key.serialize_pem();

    let certs: Vec<CertificateDer<'static>> = CertificateDer::pem_slice_iter(cert_pem.as_bytes())
        .collect::<Result<Vec<_>, _>>()
        .unwrap();
    let priv_key = PrivateKeyDer::from_pem_slice(key_pem.as_bytes()).unwrap();
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let mut tls_cfg = ServerConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(certs, priv_key)
        .unwrap();
    tls_cfg.alpn_protocols = vec![b"dot".to_vec()];
    let acceptor = TlsAcceptor::from(Arc::new(tls_cfg));

    let dot_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let dot_addr = dot_listener.local_addr().unwrap();
    let dot_hits = Arc::new(AtomicUsize::new(0));
    let dh = Arc::clone(&dot_hits);

    tokio::spawn(async move {
        while let Ok((tcp, _)) = dot_listener.accept().await {
            let acceptor = acceptor.clone();
            let dh = Arc::clone(&dh);
            tokio::spawn(async move {
                let Ok(mut tls) = acceptor.accept(tcp).await else {
                    return;
                };
                let mut lb = [0u8; 2];
                while tls.read_exact(&mut lb).await.is_ok() {
                    let fl = usize::from(u16::from_be_bytes(lb));
                    let mut p = vec![0u8; fl];
                    if tls.read_exact(&mut p).await.is_err() {
                        break;
                    }
                    let Ok(q) = decode_message(&p) else {
                        break;
                    };
                    dh.fetch_add(1, Ordering::Relaxed);
                    let reply = build_upstream_reply(&q, false);
                    let wire = encode_message(&reply, 4096).unwrap();
                    let framed = encode_tcp_frame(&wire).unwrap();
                    if tls.write_all(&framed).await.is_err() {
                        break;
                    }
                }
            });
        }
    });

    let tmp_ca = tempfile::NamedTempFile::new().unwrap();
    std::fs::write(tmp_ca.path(), cert_pem.as_bytes()).unwrap();

    let cfg = DnsConfig {
        mode: DnsMode::Standalone,
        listeners: DnsListenersConfig {
            udp: vec!["127.0.0.1:0".parse().unwrap()],
            tcp: vec!["127.0.0.1:0".parse().unwrap()],
            ..Default::default()
        },
        rrl: DnsRrlConfig {
            enabled: false,
            ..Default::default()
        },
        forward: DnsForwardConfig {
            enabled: true,
            upstreams: vec![format!("tls://{dot_addr}#dot.upstream.local")],
            ca_cert_path: Some(tmp_ca.path().to_path_buf()),
            ..Default::default()
        },
        ..Default::default()
    };

    let handle = DnsRuntime::start(&cfg).await.unwrap();
    let udp_addr = handle.udp_addrs()[0];

    let r = udp_query(
        udp_addr,
        &make_query(55, "ext.example.org.", RecordType::A, true),
    )
    .await;
    assert_eq!(r.header.rcode, RCode::NoError);
    assert!(r.header.ra);
    assert_eq!(r.answers[0].rdata, RData::A(Ipv4Addr::new(203, 0, 113, 77)));
    assert_eq!(dot_hits.load(Ordering::Relaxed), 1);

    // Second query hits cache over encrypted DoT upstream (hits stays 1).
    let r2 = udp_query(
        udp_addr,
        &make_query(56, "ext.example.org.", RecordType::A, true),
    )
    .await;
    assert_eq!(
        r2.answers[0].rdata,
        RData::A(Ipv4Addr::new(203, 0, 113, 77))
    );
    assert_eq!(dot_hits.load(Ordering::Relaxed), 1);

    // Check IP literal check works seamlessly
    let _: IpAddr = dot_addr.ip();
    let report = handle.shutdown().await;
    assert!(report.clean);
}
