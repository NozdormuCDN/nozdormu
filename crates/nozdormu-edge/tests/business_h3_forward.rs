//! Spawn the standalone CLI binary and complete two same-connection H3 streams.
#![cfg(unix)]
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::too_many_lines)]

use std::fs;
use std::net::{SocketAddr, UdpSocket};
use std::process::{Child, Command, Stdio};
use std::sync::Arc;
use std::time::Duration;

use bytes::{Buf as _, Bytes};
use http::Request;
use rustls::crypto::aws_lc_rs;
use rustls::pki_types::CertificateDer;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio::sync::Notify;
use tokio::time::{Instant, sleep, timeout};

const HOST: &str = "h3.example.com";
const LIMIT: Duration = Duration::from_secs(20);

struct ChildGuard(Option<Child>);

impl Drop for ChildGuard {
    fn drop(&mut self) {
        if let Some(mut child) = self.0.take() {
            let _ = child.kill();
            let _ = child.wait();
        }
    }
}

fn identity() -> (String, String, CertificateDer<'static>) {
    let rcgen::CertifiedKey { cert, signing_key } =
        rcgen::generate_simple_self_signed(vec![HOST.to_owned()]).unwrap();
    (cert.pem(), signing_key.serialize_pem(), cert.der().clone())
}

fn free_udp_port() -> u16 {
    let socket = UdpSocket::bind("127.0.0.1:0").unwrap();
    socket.local_addr().unwrap().port()
}

fn make_client(cert: &CertificateDer<'static>) -> quinn::Endpoint {
    let mut roots = rustls::RootCertStore::empty();
    roots.add(cert.clone()).unwrap();
    let mut tls =
        rustls::ClientConfig::builder_with_provider(Arc::new(aws_lc_rs::default_provider()))
            .with_protocol_versions(&[&rustls::version::TLS13])
            .unwrap()
            .with_root_certificates(roots)
            .with_no_client_auth();
    tls.alpn_protocols = vec![b"h3".to_vec()];
    tls.resumption = rustls::client::Resumption::disabled();
    let crypto = quinn::crypto::rustls::QuicClientConfig::try_from(tls).unwrap();
    let mut client = quinn::Endpoint::client(SocketAddr::from(([127, 0, 0, 1], 0))).unwrap();
    client.set_default_client_config(quinn::ClientConfig::new(Arc::new(crypto)));
    client
}

async fn connect_ready(
    cert: &CertificateDer<'static>,
    addr: SocketAddr,
    log_path: &std::path::Path,
) -> (quinn::Endpoint, quinn::Connection) {
    let deadline = Instant::now() + Duration::from_secs(12);
    loop {
        let client = make_client(cert);
        if let Ok(connecting) = client.connect(addr, HOST)
            && let Ok(Ok(connection)) = timeout(Duration::from_millis(400), connecting).await
        {
            return (client, connection);
        }
        if Instant::now() >= deadline {
            let log = fs::read_to_string(log_path).unwrap_or_default();
            panic!("edge h3 listener did not become ready; log:\n{log}");
        }
        sleep(Duration::from_millis(50)).await;
    }
}

async fn read_body(
    stream: &mut h3::client::RequestStream<h3_quinn::BidiStream<Bytes>, Bytes>,
) -> Vec<u8> {
    let mut body = Vec::new();
    while let Some(mut chunk) = stream.recv_data().await.unwrap() {
        body.extend_from_slice(&chunk.copy_to_bytes(chunk.remaining()));
    }
    body
}

#[tokio::test]
async fn standalone_bin_completes_same_connection_h3_streams() {
    timeout(LIMIT, async {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let origin_addr = listener.local_addr().unwrap();
        let first_seen = Arc::new(Notify::new());
        let release = Arc::new(Notify::new());
        let origin_task = tokio::spawn({
            let first_seen = Arc::clone(&first_seen);
            let release = Arc::clone(&release);
            async move {
                for _ in 0..2 {
                    let (mut tcp, _) = listener.accept().await.unwrap();
                    let first_seen = Arc::clone(&first_seen);
                    let release = Arc::clone(&release);
                    tokio::spawn(async move {
                        let mut buf = vec![0u8; 4096];
                        let n = tcp.read(&mut buf).await.unwrap();
                        let raw = String::from_utf8_lossy(&buf[..n]);
                        let first_line = raw.lines().next().unwrap_or("");
                        if first_line.starts_with("GET /first ") {
                            first_seen.notify_one();
                            release.notified().await;
                        }
                        tcp.write_all(
                            b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok",
                        )
                        .await
                        .unwrap();
                        let _ = tcp.shutdown().await;
                    });
                }
            }
        });

        let (cert_pem, key_pem, cert_der) = identity();
        let h3_port = free_udp_port();
        let h3_addr = SocketAddr::from(([127, 0, 0, 1], h3_port));
        let toml = format!(
            r#"
mode = "standalone"
workers = 1
drain_timeout_secs = 3
reuse_port = false
listeners_per_addr = 1
log_level = "warn"
h3_listen_addrs = ["{h3_addr}"]

[cache]
enabled = false

[tls]
pqc_strict = false

[[tls.certificates]]
id = "h3-cert"
subjects = ["{HOST}"]
cert_pem = '''{cert_pem}'''
key_pem = '''{key_pem}'''

[[upstreams]]
id = "origin"
pqc_strict = false

[upstreams.health_check]
enabled = false

[[upstreams.endpoints]]
addr = "{origin_addr}"
weight = 1
tls = false

[[sites]]
id = "site-h3"
hosts = ["{HOST}"]
upstream_pool = "origin"
h3_alt_svc = true
"#
        );
        let tmp = tempfile::tempdir().unwrap();
        let cfg_path = tmp.path().join("edge.toml");
        fs::write(&cfg_path, toml).unwrap();
        let cfg_str = cfg_path.to_str().unwrap();
        let bin = env!("CARGO_BIN_EXE_nozdormu-edge");
        let check = Command::new(bin)
            .args(["--config", cfg_str, "--check"])
            .output()
            .unwrap();
        assert!(
            check.status.success(),
            "config check failed: {}",
            String::from_utf8_lossy(&check.stderr)
        );

        let log_path = tmp.path().join("edge.log");
        let log = fs::File::create(&log_path).unwrap();
        let child = Command::new(bin)
            .args(["--config", cfg_str, "--mode", "standalone"])
            .stdout(Stdio::from(log.try_clone().unwrap()))
            .stderr(Stdio::from(log))
            .spawn()
            .unwrap();
        let _guard = ChildGuard(Some(child));

        let (client, conn) = connect_ready(&cert_der, h3_addr, &log_path).await;
        let (mut driver, mut sender) = h3::client::new(h3_quinn::Connection::new(conn.clone()))
            .await
            .unwrap();
        let driver_task = tokio::spawn(async move {
            let _ = std::future::poll_fn(|cx| driver.poll_close(cx)).await;
        });

        let mut first = sender
            .send_request(
                Request::get("https://h3.example.com/first")
                    .body(())
                    .unwrap(),
            )
            .await
            .unwrap();
        first.finish().await.unwrap();
        first_seen.notified().await;

        let mut second = sender
            .send_request(
                Request::get("https://h3.example.com/second")
                    .body(())
                    .unwrap(),
            )
            .await
            .unwrap();
        second.finish().await.unwrap();
        let second_response = second.recv_response().await.unwrap();
        assert_eq!(second_response.status(), 200);
        assert_eq!(read_body(&mut second).await, b"ok");

        release.notify_one();
        let first_response = first.recv_response().await.unwrap();
        assert_eq!(first_response.status(), 200);
        assert_eq!(read_body(&mut first).await, b"ok");

        assert_eq!(client.stats().outgoing_handshakes, 1);
        assert_eq!(conn.stats().frame_rx.reset_stream, 0);
        assert_eq!(conn.stats().frame_tx.reset_stream, 0);
        assert!(conn.close_reason().is_none());
        drop(first);
        drop(second);
        drop(sender);
        let _ = driver_task.await;
        client.wait_idle().await;
        origin_task.await.unwrap();
    })
    .await
    .expect("business H3 timeout");
}
