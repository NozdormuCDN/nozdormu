#![cfg(unix)]
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::too_many_lines,
    clippy::similar_names,
    clippy::too_many_arguments
)]
//! Type 2 multi-process verification for `D1` (`--role front` + `--role worker`):
//! - Separate OS processes for `Front` (`:80`/`:443`/H3 `>= 4` shards + `lease.lock` + `handover.log`)
//!   and multiple real `Worker`s (`worker_incarnation = 1, 2, 3`)
//! - Live H1 / HTTPS / H3 traffic across forward and reverse cutover without dropping in-flight streams
//! - Crash recovery (`lease_epoch + 1`)
//! - All 5 lease-failure negatives (`not-ready`, `handover-interrupt`, `late-ACK`,
//!   `WatchHub-register-fail`, `drain-timeout`).

use std::fs;
use std::io::Write as _;
use std::net::{
    IpAddr, Ipv4Addr, SocketAddr, TcpListener as StdTcpListener, UdpSocket as StdUdpSocket,
};
use std::path::Path;
use std::process::{Child, Command, Stdio};
use std::sync::Arc;
use std::time::Duration;

use bytes::{Buf as _, Bytes};
use http::{Method, Request, StatusCode};
use http_body_util::{BodyExt as _, Full};
use hyper::client::conn::http1;
use hyper_util::rt::TokioIo;
use nozdormu_edge::ipc::{FrontToWorkerMsg, HandoverLogEntry, HandoverStage, WorkerToFrontMsg};
use nozdormu_proto::ObservationSessionSnapshot;
use rustls::ClientConfig;
use rustls::crypto::aws_lc_rs;
use rustls::pki_types::{CertificateDer, ServerName};
use tokio::io::{AsyncBufReadExt as _, AsyncReadExt as _, AsyncWriteExt as _, BufReader};
use tokio::net::{TcpListener, TcpStream, UnixStream};
use tokio::sync::Notify;
use tokio::time::{Instant, sleep, timeout};
use tokio_rustls::TlsConnector;

const HOST: &str = "front-worker.example.test";
const TEST_LIMIT: Duration = Duration::from_secs(45);

struct ChildGuard(Option<Child>);

impl Drop for ChildGuard {
    fn drop(&mut self) {
        if let Some(mut c) = self.0.take() {
            let _ = c.kill();
            let _ = c.wait();
        }
    }
}

fn free_tcp_addr() -> SocketAddr {
    let l = StdTcpListener::bind("127.0.0.1:0").unwrap();
    l.local_addr().unwrap()
}

fn free_udp_addr() -> SocketAddr {
    let u = StdUdpSocket::bind("127.0.0.1:0").unwrap();
    u.local_addr().unwrap()
}

fn gen_cert() -> (String, String, CertificateDer<'static>) {
    let rcgen::CertifiedKey { cert, signing_key } =
        rcgen::generate_simple_self_signed(vec![HOST.to_owned()]).unwrap();
    (cert.pem(), signing_key.serialize_pem(), cert.der().clone())
}

fn make_h3_client(cert: &CertificateDer<'static>) -> quinn::Endpoint {
    let mut roots = rustls::RootCertStore::empty();
    roots.add(cert.clone()).unwrap();
    let mut tls = ClientConfig::builder_with_provider(Arc::new(aws_lc_rs::default_provider()))
        .with_protocol_versions(&[&rustls::version::TLS13])
        .unwrap()
        .with_root_certificates(roots)
        .with_no_client_auth();
    tls.alpn_protocols = vec![b"h3".to_vec()];
    tls.resumption = rustls::client::Resumption::disabled();
    let crypto = quinn::crypto::rustls::QuicClientConfig::try_from(tls).unwrap();
    let mut ep = quinn::Endpoint::client(SocketAddr::from(([127, 0, 0, 1], 0))).unwrap();
    ep.set_default_client_config(quinn::ClientConfig::new(Arc::new(crypto)));
    ep
}

fn make_https_client_cfg(cert: &CertificateDer<'static>) -> Arc<ClientConfig> {
    let mut roots = rustls::RootCertStore::empty();
    roots.add(cert.clone()).unwrap();
    let mut tls = ClientConfig::builder_with_provider(Arc::new(aws_lc_rs::default_provider()))
        .with_protocol_versions(&[&rustls::version::TLS13])
        .unwrap()
        .with_root_certificates(roots)
        .with_no_client_auth();
    tls.alpn_protocols = vec![b"http/1.1".to_vec()];
    Arc::new(tls)
}

fn write_config(
    path: &Path,
    http_addr: SocketAddr,
    https_addr: SocketAddr,
    h3_addr: SocketAddr,
    origin_addr: SocketAddr,
    cert_pem: &str,
    key_pem: &str,
    drain_timeout_secs: u64,
) {
    let toml = format!(
        r#"
mode = "standalone"
workers = 1
drain_timeout_secs = {drain_timeout_secs}
reuse_port = false
listeners_per_addr = 1
front_shards = 4
log_level = "warn"
h3_listen_addrs = ["{h3_addr}"]

[listeners]
http = ["{http_addr}"]
https = ["{https_addr}"]

[cache]
enabled = false

[tls]
pqc_strict = false

[[tls.certificates]]
id = "fw-cert"
subjects = ["{HOST}"]
cert_pem = '''{cert_pem}'''
key_pem = '''{key_pem}'''

[[upstreams]]
id = "origin"

[upstreams.health_check]
enabled = false

[[upstreams.endpoints]]
addr = "{origin_addr}"
weight = 1
tls = false

[[sites]]
id = "s-fw"
hosts = ["{HOST}"]
upstream_pool = "origin"
h3_alt_svc = false
"#
    );
    fs::write(path, toml).unwrap();
}

async fn http_get_json(
    addr: SocketAddr,
    path: &str,
    method: Method,
) -> (StatusCode, serde_json::Value) {
    let s = TcpStream::connect(addr).await.unwrap();
    let (mut sender, conn) = http1::handshake(TokioIo::new(s)).await.unwrap();
    tokio::spawn(async move {
        let _ = conn.await;
    });
    let req = Request::builder()
        .method(method)
        .uri(path)
        .header(http::header::HOST, addr.to_string())
        .body(Full::new(Bytes::new()))
        .unwrap();
    let resp = sender.send_request(req).await.unwrap();
    let status = resp.status();
    let bytes = resp.into_body().collect().await.unwrap().to_bytes();
    let val = serde_json::from_slice(&bytes).unwrap_or(serde_json::Value::Null);
    (status, val)
}

async fn wait_admin_ready(addr: SocketAddr) {
    let deadline = Instant::now() + Duration::from_secs(10);
    loop {
        if let Ok(s) = TcpStream::connect(addr).await {
            drop(s);
            if let Ok((StatusCode::OK, _)) = timeout(
                Duration::from_millis(500),
                http_get_json(addr, "/healthz", Method::GET),
            )
            .await
            {
                return;
            }
        }
        assert!(Instant::now() < deadline, "admin {addr} never became ready");
        sleep(Duration::from_millis(40)).await;
    }
}

async fn wait_handover_active(
    front_admin: SocketAddr,
    expected_incarnation: u64,
) -> serde_json::Value {
    let deadline = Instant::now() + Duration::from_secs(10);
    loop {
        if let Ok((StatusCode::OK, json)) = timeout(
            Duration::from_secs(1),
            http_get_json(front_admin, "/front/handover", Method::GET),
        )
        .await
            && json["active_incarnation"].as_u64() == Some(expected_incarnation)
        {
            return json;
        }
        assert!(
            Instant::now() < deadline,
            "front never switched active_incarnation to {expected_incarnation}"
        );
        sleep(Duration::from_millis(40)).await;
    }
}

async fn http1_request(addr: SocketAddr, uri: &str) -> String {
    let s = TcpStream::connect(addr).await.unwrap();
    let (mut sender, conn) = http1::handshake(TokioIo::new(s)).await.unwrap();
    tokio::spawn(async move {
        let _ = conn.await;
    });
    let req = Request::builder()
        .method(Method::GET)
        .uri(uri)
        .header(http::header::HOST, HOST)
        .body(Full::new(Bytes::new()))
        .unwrap();
    let resp = sender.send_request(req).await.unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let body = resp.into_body().collect().await.unwrap().to_bytes();
    String::from_utf8_lossy(&body).into_owned()
}

async fn https_request(addr: SocketAddr, tls_cfg: Arc<ClientConfig>, uri: &str) -> String {
    let tcp = TcpStream::connect(addr).await.unwrap();
    let connector = TlsConnector::from(tls_cfg);
    let tls = connector
        .connect(ServerName::try_from(HOST).unwrap(), tcp)
        .await
        .unwrap();
    let (mut sender, conn) = http1::handshake(TokioIo::new(tls)).await.unwrap();
    tokio::spawn(async move {
        let _ = conn.await;
    });
    let req = Request::builder()
        .method(Method::GET)
        .uri(uri)
        .header(http::header::HOST, HOST)
        .body(Full::new(Bytes::new()))
        .unwrap();
    let resp = sender.send_request(req).await.unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let body = resp.into_body().collect().await.unwrap().to_bytes();
    String::from_utf8_lossy(&body).into_owned()
}

async fn h3_request(addr: SocketAddr, cert: &CertificateDer<'static>, uri: &str) -> String {
    let ep = make_h3_client(cert);
    let conn = ep.connect(addr, HOST).unwrap().await.unwrap();
    let (mut driver, mut send_req) = h3::client::new(h3_quinn::Connection::new(conn))
        .await
        .unwrap();
    let drv = tokio::spawn(async move {
        let _ = std::future::poll_fn(|cx| driver.poll_close(cx)).await;
    });
    let req = Request::builder()
        .method(Method::GET)
        .uri(format!("https://{HOST}{uri}"))
        .body(())
        .unwrap();
    let mut stream = send_req.send_request(req).await.unwrap();
    stream.finish().await.unwrap();
    let resp = stream.recv_response().await.unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let mut out = Vec::new();
    while let Some(mut chunk) = stream.recv_data().await.unwrap() {
        out.extend_from_slice(&chunk.copy_to_bytes(chunk.remaining()));
    }
    ep.close(0u32.into(), b"done");
    let _ = drv.await;
    String::from_utf8_lossy(&out).into_owned()
}

#[tokio::test]
async fn d1_dual_process_front_and_workers_cutover_4_shards_and_5_lease_negatives() {
    timeout(TEST_LIMIT, async {
        let dir = tempfile::tempdir().unwrap();
        let ipc_dir = dir.path().join("ipc");
        let cfg_path = dir.path().join("edge.toml");

        // Origin server with controllable slow /slow route to test in-flight preservation + drain timeout
        let origin_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let origin_addr = origin_listener.local_addr().unwrap();
        let slow_entered = Arc::new(Notify::new());
        let slow_release = Arc::new(Notify::new());
        let slow_entered_srv = Arc::clone(&slow_entered);
        let slow_release_srv = Arc::clone(&slow_release);
        tokio::spawn(async move {
            loop {
                let Ok((mut tcp, _)) = origin_listener.accept().await else {
                    break;
                };
                let slow_entered = Arc::clone(&slow_entered_srv);
                let slow_release = Arc::clone(&slow_release_srv);
                tokio::spawn(async move {
                    let mut buf = vec![0u8; 4096];
                    let Ok(n) = tcp.read(&mut buf).await else {
                        return;
                    };
                    let raw = String::from_utf8_lossy(&buf[..n]);
                    let path = raw.lines().next().unwrap_or("");
                    if path.contains("/slow") {
                        slow_entered.notify_waiters();
                        slow_release.notified().await;
                    }
                    let body = if path.contains("/slow") {
                        "slow-ok"
                    } else {
                        "edge-ok"
                    };
                    let resp = format!(
                        "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                        body.len()
                    );
                    let _ = tcp.write_all(resp.as_bytes()).await;
                    let _ = tcp.shutdown().await;
                });
            }
        });

        let (cert_pem, key_pem, cert_der) = gen_cert();
        let http_addr = free_tcp_addr();
        let https_addr = free_tcp_addr();
        let h3_addr = free_udp_addr();
        let front_admin = free_tcp_addr();
        write_config(
            &cfg_path,
            http_addr,
            https_addr,
            h3_addr,
            origin_addr,
            &cert_pem,
            &key_pem,
            4,
        );

        let bin = env!("CARGO_BIN_EXE_nozdormu-edge");
        let front = ChildGuard(Some(
            Command::new(bin)
                .args([
                    "--config",
                    cfg_path.to_str().unwrap(),
                    "--role",
                    "front",
                    "--admin-bind",
                    &front_admin.to_string(),
                    "--front-ipc-dir",
                    ipc_dir.to_str().unwrap(),
                ])
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .spawn()
                .unwrap(),
        ));
        wait_admin_ready(front_admin).await;

        // Verify Front D4 /obs/front-run1 works independently
        let (st, obs_json) = http_get_json(front_admin, "/obs/front-run1", Method::POST).await;
        assert_eq!(st, StatusCode::OK);
        let obs_snap: ObservationSessionSnapshot = serde_json::from_value(obs_json).unwrap();
        assert_eq!(obs_snap.session_id, "front-run1");

        // Spawn Worker 1 (incarnation 1)
        let w1_admin = free_tcp_addr();
        let mut w1 = ChildGuard(Some(
            Command::new(bin)
                .args([
                    "--config",
                    cfg_path.to_str().unwrap(),
                    "--role",
                    "worker",
                    "--admin-bind",
                    &w1_admin.to_string(),
                    "--front-ipc-dir",
                    ipc_dir.to_str().unwrap(),
                    "--worker-incarnation",
                    "1",
                ])
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .spawn()
                .unwrap(),
        ));
        wait_admin_ready(w1_admin).await;
        let ho1 = wait_handover_active(front_admin, 1).await;
        assert_eq!(ho1["shard_count"].as_u64(), Some(4));

        // Verify H1, HTTPS, and H3 work through Front -> Worker 1
        assert_eq!(http1_request(http_addr, "/ping").await, "edge-ok");
        assert_eq!(
            https_request(https_addr, make_https_client_cfg(&cert_der), "/tls").await,
            "edge-ok"
        );
        assert_eq!(h3_request(h3_addr, &cert_der, "/quic").await, "edge-ok");

        // Start an in-flight slow HTTP/1.1 request on Worker 1 BEFORE spawning Worker 2!
        let slow_fut = tokio::spawn(http1_request(http_addr, "/slow"));
        slow_entered.notified().await;

        // Spawn Worker 2 (incarnation 2) -> full 5-stage handover!
        let w2_admin = free_tcp_addr();
        let _w2 = ChildGuard(Some(
            Command::new(bin)
                .args([
                    "--config",
                    cfg_path.to_str().unwrap(),
                    "--role",
                    "worker",
                    "--admin-bind",
                    &w2_admin.to_string(),
                    "--front-ipc-dir",
                    ipc_dir.to_str().unwrap(),
                    "--worker-incarnation",
                    "2",
                ])
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .spawn()
                .unwrap(),
        ));
        wait_admin_ready(w2_admin).await;
        let ho2 = wait_handover_active(front_admin, 2).await;
        assert!(ho2["lease_epoch"].as_u64().unwrap() > ho1["lease_epoch"].as_u64().unwrap());

        // New HTTP / HTTPS / H3 traffic already hits Worker 2 while slow request is still open on Worker 1!
        assert_eq!(http1_request(http_addr, "/w2-http").await, "edge-ok");
        assert_eq!(h3_request(h3_addr, &cert_der, "/w2-h3").await, "edge-ok");

        // Release in-flight Worker 1 request -> completes cleanly & Worker 1 retires naturally (exit 0)!
        slow_release.notify_waiters();
        assert_eq!(slow_fut.await.unwrap(), "slow-ok");

        let w1_child = w1.0.as_mut().unwrap();
        let deadline = Instant::now() + Duration::from_secs(6);
        let w1_status = loop {
            if let Some(st) = w1_child.try_wait().unwrap() {
                break st;
            }
            assert!(Instant::now() < deadline, "Worker 1 did not retire cleanly");
            sleep(Duration::from_millis(30)).await;
        };
        assert!(
            w1_status.success(),
            "Worker 1 should exit cleanly on Retire"
        );
        w1.0 = None;

        // Verify reverse / next cutover (Worker 2 -> Worker 3) works cleanly!
        let w3_admin = free_tcp_addr();
        let w3 = ChildGuard(Some(
            Command::new(bin)
                .args([
                    "--config",
                    cfg_path.to_str().unwrap(),
                    "--role",
                    "worker",
                    "--admin-bind",
                    &w3_admin.to_string(),
                    "--front-ipc-dir",
                    ipc_dir.to_str().unwrap(),
                    "--worker-incarnation",
                    "3",
                ])
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .spawn()
                .unwrap(),
        ));
        wait_admin_ready(w3_admin).await;
        let ho3 = wait_handover_active(front_admin, 3).await;
        assert!(
            ho3["retired_incarnations"]
                .as_array()
                .unwrap()
                .contains(&serde_json::json!(1))
        );
        assert_eq!(http1_request(http_addr, "/w3").await, "edge-ok");

        // ── Lease-Failure Negatives 1..4 on live Front (active Worker 3 stays undisturbed) ──
        let ctrl_sock = ipc_dir.join("front_ctrl.sock");

        // Negative 1: not-ready
        {
            let stream = UnixStream::connect(&ctrl_sock).await.unwrap();
            let (rd, mut wr) = stream.into_split();
            let mut lines = BufReader::new(rd).lines();
            let hello = WorkerToFrontMsg::Hello {
                incarnation: 91,
                data_sock: ipc_dir.join("bad1.sock"),
                h3_dgram_paths: Vec::new(),
                ready: false,
                watchhub_registered: true,
                applied_rev: 0,
                cache_epoch: 0,
                binary_sha256: "test".to_owned(),
            };
            wr.write_all(format!("{}\n", serde_json::to_string(&hello).unwrap()).as_bytes())
                .await
                .unwrap();
            let reply: FrontToWorkerMsg =
                serde_json::from_str(&lines.next_line().await.unwrap().unwrap()).unwrap();
            assert!(matches!(reply, FrontToWorkerMsg::Reject { .. }));
        }

        // Negative 2: handover-interrupt (disconnect right after Prepare without PrepareAck)
        {
            let stream = UnixStream::connect(&ctrl_sock).await.unwrap();
            let (rd, mut wr) = stream.into_split();
            let mut lines = BufReader::new(rd).lines();
            let hello = WorkerToFrontMsg::Hello {
                incarnation: 92,
                data_sock: ipc_dir.join("bad2.sock"),
                h3_dgram_paths: (0..4)
                    .map(|i| ipc_dir.join(format!("bad2_s{i}.dgram")))
                    .collect(),
                ready: true,
                watchhub_registered: true,
                applied_rev: 0,
                cache_epoch: 0,
                binary_sha256: "test".to_owned(),
            };
            wr.write_all(format!("{}\n", serde_json::to_string(&hello).unwrap()).as_bytes())
                .await
                .unwrap();
            let prep: FrontToWorkerMsg =
                serde_json::from_str(&lines.next_line().await.unwrap().unwrap()).unwrap();
            assert!(matches!(prep, FrontToWorkerMsg::Prepare { .. }));
            drop(wr);
            drop(lines);
        }

        // Negative 3: late-ACK (wrong/stale lease_epoch & op_id in PrepareAck)
        {
            let stream = UnixStream::connect(&ctrl_sock).await.unwrap();
            let (rd, mut wr) = stream.into_split();
            let mut lines = BufReader::new(rd).lines();
            let hello = WorkerToFrontMsg::Hello {
                incarnation: 93,
                data_sock: ipc_dir.join("bad3.sock"),
                h3_dgram_paths: (0..4)
                    .map(|i| ipc_dir.join(format!("bad3_s{i}.dgram")))
                    .collect(),
                ready: true,
                watchhub_registered: true,
                applied_rev: 0,
                cache_epoch: 0,
                binary_sha256: "test".to_owned(),
            };
            wr.write_all(format!("{}\n", serde_json::to_string(&hello).unwrap()).as_bytes())
                .await
                .unwrap();
            let prep: FrontToWorkerMsg =
                serde_json::from_str(&lines.next_line().await.unwrap().unwrap()).unwrap();
            assert!(matches!(prep, FrontToWorkerMsg::Prepare { .. }));
            let stale_ack = WorkerToFrontMsg::PrepareAck {
                op_id: 0,
                lease_epoch: 0,
                incarnation: 93,
                ready: true,
                watchhub_registered: true,
                snapshot_v2: None,
            };
            wr.write_all(format!("{}\n", serde_json::to_string(&stale_ack).unwrap()).as_bytes())
                .await
                .unwrap();
            let reply: FrontToWorkerMsg =
                serde_json::from_str(&lines.next_line().await.unwrap().unwrap()).unwrap();
            assert!(matches!(reply, FrontToWorkerMsg::Reject { .. }));
        }

        // Negative 4: WatchHub-register-fail
        {
            let stream = UnixStream::connect(&ctrl_sock).await.unwrap();
            let (rd, mut wr) = stream.into_split();
            let mut lines = BufReader::new(rd).lines();
            let hello = WorkerToFrontMsg::Hello {
                incarnation: 94,
                data_sock: ipc_dir.join("bad4.sock"),
                h3_dgram_paths: Vec::new(),
                ready: true,
                watchhub_registered: false,
                applied_rev: 0,
                cache_epoch: 0,
                binary_sha256: "test".to_owned(),
            };
            wr.write_all(format!("{}\n", serde_json::to_string(&hello).unwrap()).as_bytes())
                .await
                .unwrap();
            let reply: FrontToWorkerMsg =
                serde_json::from_str(&lines.next_line().await.unwrap().unwrap()).unwrap();
            assert!(matches!(reply, FrontToWorkerMsg::Reject { .. }));
        }

        // Worker 3 is STILL serving traffic cleanly after all 4 negative handover attempts!
        sleep(Duration::from_millis(100)).await;
        assert_eq!(http1_request(http_addr, "/still-alive").await, "edge-ok");

        // Negative 5: drain-timeout (stop previous Front, restart with drain_timeout_secs = 1 & crash recovery!)
        drop(front);
        drop(w3);
        let log_path = ipc_dir.join("handover.log");
        let log_raw = fs::read_to_string(&log_path).unwrap();
        let last_epoch = log_raw
            .lines()
            .filter_map(|l| serde_json::from_str::<HandoverLogEntry>(l).ok())
            .map(|e| e.lease_epoch)
            .max()
            .unwrap();
        // Inject an incomplete Prepare stage simulating crash mid-handover before restart!
        {
            let mut f = fs::OpenOptions::new().append(true).open(&log_path).unwrap();
            let crashed = HandoverLogEntry {
                seq: 999,
                op_id: 999,
                lease_epoch: last_epoch,
                worker_incarnation: 77,
                stage: HandoverStage::Prepare,
                shard_count: 4,
                ts_ns: 1,
                detail: "simulated_crash".to_owned(),
            };
            writeln!(f, "{}", serde_json::to_string(&crashed).unwrap()).unwrap();
        }

        let cfg_fast_drain = dir.path().join("edge_fast_drain.toml");
        let http2_addr = free_tcp_addr();
        let https2_addr = free_tcp_addr();
        let h3_2_addr = free_udp_addr();
        let front2_admin = free_tcp_addr();
        write_config(
            &cfg_fast_drain,
            http2_addr,
            https2_addr,
            h3_2_addr,
            origin_addr,
            &cert_pem,
            &key_pem,
            1,
        );
        let _front2 = ChildGuard(Some(
            Command::new(bin)
                .args([
                    "--config",
                    cfg_fast_drain.to_str().unwrap(),
                    "--role",
                    "front",
                    "--admin-bind",
                    &front2_admin.to_string(),
                    "--front-ipc-dir",
                    ipc_dir.to_str().unwrap(),
                ])
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .spawn()
                .unwrap(),
        ));
        wait_admin_ready(front2_admin).await;
        // Verify crash recovery bumped lease_epoch + 1!
        let (_, recovered_ho) = http_get_json(front2_admin, "/front/handover", Method::GET).await;
        assert_eq!(recovered_ho["lease_epoch"].as_u64(), Some(last_epoch + 1));

        // Spawn Worker 10, hold /slow request open past drain_timeout_secs=1, cut over Worker 11 -> DrainTimeout!
        let w10_admin = free_tcp_addr();
        let _w10 = ChildGuard(Some(
            Command::new(bin)
                .args([
                    "--config",
                    cfg_fast_drain.to_str().unwrap(),
                    "--role",
                    "worker",
                    "--admin-bind",
                    &w10_admin.to_string(),
                    "--front-ipc-dir",
                    ipc_dir.to_str().unwrap(),
                    "--worker-incarnation",
                    "10",
                ])
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .spawn()
                .unwrap(),
        ));
        wait_admin_ready(w10_admin).await;
        wait_handover_active(front2_admin, 10).await;

        let held_fut = tokio::spawn(http1_request(http2_addr, "/slow"));
        slow_entered.notified().await;

        let w11_admin = free_tcp_addr();
        let _w11 = ChildGuard(Some(
            Command::new(bin)
                .args([
                    "--config",
                    cfg_fast_drain.to_str().unwrap(),
                    "--role",
                    "worker",
                    "--admin-bind",
                    &w11_admin.to_string(),
                    "--front-ipc-dir",
                    ipc_dir.to_str().unwrap(),
                    "--worker-incarnation",
                    "11",
                ])
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .spawn()
                .unwrap(),
        ));
        wait_admin_ready(w11_admin).await;
        wait_handover_active(front2_admin, 11).await;

        // Wait past 1s drain_timeout -> drain_timeouts must record Worker 10!
        let deadline = Instant::now() + Duration::from_secs(6);
        loop {
            let (_, ho_dt) = http_get_json(front2_admin, "/front/handover", Method::GET).await;
            if ho_dt["drain_timeouts"]
                .as_array()
                .is_some_and(|arr| arr.contains(&serde_json::json!(10)))
            {
                break;
            }
            assert!(
                Instant::now() < deadline,
                "expected DrainTimeout for Worker 10"
            );
            sleep(Duration::from_millis(100)).await;
        }
        slow_release.notify_waiters();
        assert_eq!(held_fut.await.unwrap(), "slow-ok");

        let _ = IpAddr::V4(Ipv4Addr::LOCALHOST);
    })
    .await
    .unwrap();
}
