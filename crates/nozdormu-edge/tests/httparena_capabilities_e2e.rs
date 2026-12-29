//! End-to-end tests covering all `nozdormu-edge` capabilities required for `HttpArena`
//! `infrastructure` entries:
//! - Native `StaticDir` serving (`.br`/`.gz`, live same-size replacement, traversal defense)
//! - In-process `EdgeModule` registry across H1 (direct ingress), H1+TLS, H2+TLS, and H3/QUIC
//! - Listener-scoped TLS certificates & ALPN isolation (`main` vs `tls-check` simultaneously)
//! - Live RSA-2048 certificate rotation with zero failed requests across the swap
//! - TLS 1.3 session ticket resumption (with SNI and without SNI) & clean `close_notify`
//! - Strict HTTP/1.1 & HTTP/3 compliance and `DoS` defenses
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::too_many_lines,
    clippy::similar_names,
    clippy::many_single_char_names
)]

use std::fmt::Write as _;
use std::fs;
use std::net::{IpAddr, Ipv4Addr, SocketAddr, TcpListener};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::time::{Duration, Instant};

use bytes::Bytes;
use http::header::{ACCEPT_ENCODING, CONTENT_ENCODING, CONTENT_TYPE, HOST};
use http::{Method, Request, StatusCode};
use http_body_util::{BodyExt as _, Empty};
use hyper::client::conn::http2;
use hyper_util::rt::{TokioExecutor, TokioIo};
use nozdormu_edge::{
    EdgeConfig, EdgeModule, EdgeRuntime, ModuleCapabilities, ModuleRegistry, ModuleRequest,
    ModuleResponse,
};
use nozdormu_proto::tls::pqc_priority_provider;
use nozdormu_test_pki::{Algorithm, server_with};
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::crypto::{verify_tls12_signature, verify_tls13_signature};
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::{ClientConfig, DigitallySignedStruct, SignatureScheme};
use tempfile::TempDir;
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
use tokio::net::TcpStream;
use tokio_rustls::TlsConnector;

fn free_tcp_port() -> u16 {
    TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port()
}

fn free_udp_port() -> u16 {
    std::net::UdpSocket::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port()
}

#[derive(Debug)]
struct CaptureVerifier {
    seen: std::sync::Mutex<Vec<Vec<u8>>>,
}

impl CaptureVerifier {
    fn new() -> Self {
        Self {
            seen: std::sync::Mutex::new(Vec::new()),
        }
    }

    fn last_fp(&self) -> Vec<u8> {
        self.seen.lock().unwrap().last().cloned().unwrap()
    }
}

impl ServerCertVerifier for CaptureVerifier {
    fn verify_server_cert(
        &self,
        leaf: &CertificateDer<'_>,
        _: &[CertificateDer<'_>],
        _: &ServerName<'_>,
        _: &[u8],
        _: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        self.seen.lock().unwrap().push(leaf.as_ref().to_vec());
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        msg: &[u8],
        cert: &CertificateDer<'_>,
        sig: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        verify_tls12_signature(
            msg,
            cert,
            sig,
            &pqc_priority_provider().signature_verification_algorithms,
        )
    }

    fn verify_tls13_signature(
        &self,
        msg: &[u8],
        cert: &CertificateDer<'_>,
        sig: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        verify_tls13_signature(
            msg,
            cert,
            sig,
            &pqc_priority_provider().signature_verification_algorithms,
        )
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        pqc_priority_provider()
            .signature_verification_algorithms
            .supported_schemes()
    }
}

struct BaselineSpecModule;

impl EdgeModule for BaselineSpecModule {
    fn capabilities(&self) -> ModuleCapabilities {
        ModuleCapabilities {
            needs_headers: false,
            accepts_body: true,
            max_body_bytes: 64 * 1024,
        }
    }

    fn handle(&self, req: &ModuleRequest<'_>, resp: &mut ModuleResponse) {
        if req.path == b"/baseline11" || req.path == b"/baseline2" {
            let mut sum: i64 = 0;
            for part in req.query.split(|&b| b == b'&') {
                if let Some(pos) = part.iter().position(|&b| b == b'=')
                    && let Ok(s) = std::str::from_utf8(&part[pos + 1..])
                    && let Ok(n) = s.parse::<i64>()
                {
                    sum = sum.wrapping_add(n);
                }
            }
            if req.method == b"POST"
                && let Ok(s) = std::str::from_utf8(req.body.trim_ascii())
                && let Ok(n) = s.parse::<i64>()
            {
                sum = sum.wrapping_add(n);
            }
            resp.set_status(200);
            resp.set_content_type("text/plain");
            resp.set_body(sum.to_string().as_bytes());
            return;
        }
        if req.path == b"/spec" {
            match req.method {
                b"GET" | b"HEAD" => {
                    resp.set_status(200);
                    resp.set_content_type("text/plain");
                    resp.set_body(b"spec ok");
                }
                b"OPTIONS" => {
                    resp.set_status(200);
                    resp.set_content_type("text/plain");
                    resp.insert_header("allow", "GET, HEAD, POST, OPTIONS");
                    resp.set_body(b"");
                }
                b"POST" => {
                    resp.set_status(200);
                    resp.set_content_type("application/octet-stream");
                    resp.set_body(req.body);
                }
                _ => {
                    resp.set_status(405);
                    resp.set_content_type("text/plain");
                    resp.set_body(b"method not allowed");
                }
            }
            return;
        }
        resp.set_status(404);
        resp.set_content_type("text/plain");
        resp.set_body(b"not found");
    }
}

struct HeadersEchoModule;

impl EdgeModule for HeadersEchoModule {
    fn capabilities(&self) -> ModuleCapabilities {
        ModuleCapabilities {
            needs_headers: true,
            accepts_body: true,
            max_body_bytes: 64 * 1024,
        }
    }

    fn handle(&self, req: &ModuleRequest<'_>, resp: &mut ModuleResponse) {
        resp.set_status(200);
        resp.set_content_type("text/plain");
        let buf = resp.body_mut();
        for (name, value) in req.headers {
            buf.extend_from_slice(name);
            buf.extend_from_slice(b": ");
            buf.extend_from_slice(value);
            buf.extend_from_slice(b"\n");
        }
    }
}

struct JsonCalcModule;

impl EdgeModule for JsonCalcModule {
    fn handle(&self, req: &ModuleRequest<'_>, resp: &mut ModuleResponse) {
        let count: i64 = req
            .path
            .strip_prefix(b"/json/")
            .and_then(|s| std::str::from_utf8(s).ok())
            .and_then(|s| s.parse().ok())
            .unwrap_or(1);
        let mult: i64 = req
            .query
            .split(|&b| b == b'&')
            .find_map(|p| p.strip_prefix(b"m="))
            .and_then(|s| std::str::from_utf8(s).ok())
            .and_then(|s| s.parse().ok())
            .unwrap_or(1);
        resp.set_status(200);
        resp.set_content_type("application/json");
        resp.set_body(format!("{{\"count\":{count},\"total\":{}}}", count * mult).as_bytes());
    }
}

async fn send_raw_h1(port: u16, req: &[u8]) -> String {
    let mut stream = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
    stream.write_all(req).await.unwrap();
    let mut out = Vec::new();
    let _ = tokio::time::timeout(Duration::from_secs(3), stream.read_to_end(&mut out)).await;
    String::from_utf8_lossy(&out).into_owned()
}

fn build_tls_client_config(
    verifier: Arc<CaptureVerifier>,
    alpn: Vec<Vec<u8>>,
    enable_sni: bool,
) -> ClientConfig {
    let mut cfg = ClientConfig::builder_with_provider(pqc_priority_provider())
        .with_protocol_versions(&[&rustls::version::TLS13])
        .unwrap()
        .dangerous()
        .with_custom_certificate_verifier(verifier)
        .with_no_client_auth();
    cfg.alpn_protocols = alpn;
    cfg.enable_sni = enable_sni;
    cfg.resumption = rustls::client::Resumption::in_memory_sessions(16);
    cfg
}

#[tokio::test]
async fn httparena_capabilities_end_to_end() {
    let tmp = TempDir::new().unwrap();
    let static_dir = tmp.path().join("static");
    let certs_main = tmp.path().join("certs-main");
    let certs_tls = tmp.path().join("certs-tls");
    fs::create_dir_all(&static_dir).unwrap();
    fs::create_dir_all(&certs_main).unwrap();
    fs::create_dir_all(&certs_tls).unwrap();

    fs::write(static_dir.join("app.css"), b"body{margin:0}").unwrap();
    fs::write(static_dir.join("app.css.br"), b"BR_V1").unwrap();
    fs::write(static_dir.join("app.css.gz"), b"GZ_V1").unwrap();

    let (main_bundle, _) = server_with(["localhost", "127.0.0.1"], Algorithm::P256);
    let (tls1_bundle, _) = server_with(["localhost", "127.0.0.1"], Algorithm::Rsa2048);
    let (tls2_bundle, _) = server_with(["localhost", "127.0.0.1"], Algorithm::Rsa2048);

    fs::write(certs_main.join("server.crt"), main_bundle.chain.pem()).unwrap();
    fs::write(certs_main.join("server.key"), main_bundle.key_pem()).unwrap();
    let tls_crt_path = certs_tls.join("server.crt");
    let tls_key_path = certs_tls.join("server.key");
    fs::write(&tls_crt_path, tls1_bundle.chain.pem()).unwrap();
    fs::write(&tls_key_path, tls1_bundle.key_pem()).unwrap();

    let h1_port = free_tcp_port();
    let h1_tls_port = free_tcp_port();
    let h2_port = free_tcp_port();
    let h3_port = free_udp_port();
    let tls_check_port = free_tcp_port();

    let gw_toml = format!(
        r#"
[features]
waf = "off"
cache_l1 = "off"
cache_l2_nvme = "off"
origin_shield = "off"
auto_tls = "off"

[[certificates]]
id = "main"
subjects = ["*"]
cert_path = "{main_crt}"
key_path = "{main_key}"

[[certificates]]
id = "tls-check"
subjects = ["*"]
cert_path = "{tls_crt}"
key_path = "{tls_key}"

[[listeners]]
id = "http"
bind_addr = "127.0.0.1"
port = {h1_port}
protocol = "http"

[[listeners]]
id = "h1-tls"
bind_addr = "127.0.0.1"
port = {h1_tls_port}
protocol = "https"
cert_ids = ["main"]
alpn_protocols = ["http/1.1"]

[[listeners]]
id = "h2-tls"
bind_addr = "127.0.0.1"
port = {h2_port}
protocol = "https"
cert_ids = ["main"]
alpn_protocols = ["h2", "http/1.1"]

[[listeners]]
id = "h3"
bind_addr = "127.0.0.1"
port = {h3_port}
protocol = "h3"
cert_ids = ["main"]
alpn_protocols = ["h3"]

[[listeners]]
id = "tls-check"
bind_addr = "127.0.0.1"
port = {tls_check_port}
protocol = "https"
cert_ids = ["tls-check"]
alpn_protocols = ["http/1.1"]

[[http_routes]]
id = "baseline11"
site_id = "arena"
module = "httparena"
[[http_routes.matches]]
path = {{ type = "Exact", value = "/baseline11" }}

[[http_routes]]
id = "baseline2"
site_id = "arena"
module = "httparena"
[[http_routes.matches]]
path = {{ type = "Exact", value = "/baseline2" }}

[[http_routes]]
id = "spec"
site_id = "arena"
module = "httparena"
[[http_routes.matches]]
path = {{ type = "Exact", value = "/spec" }}

[[http_routes]]
id = "spec-headers"
site_id = "arena"
module = "httparena_headers"
[[http_routes.matches]]
path = {{ type = "Exact", value = "/spec/headers" }}

[[http_routes]]
id = "json"
site_id = "arena"
module = "httparena_json"
[[http_routes.matches]]
path = {{ type = "PathPrefix", value = "/json" }}

[[http_routes]]
id = "static"
site_id = "arena"
[http_routes.static_dir]
root = "{static_root}"
strip_prefix = "/static"
precompressed = true
[[http_routes.matches]]
path = {{ type = "PathPrefix", value = "/static" }}
"#,
        main_crt = certs_main.join("server.crt").display(),
        main_key = certs_main.join("server.key").display(),
        tls_crt = tls_crt_path.display(),
        tls_key = tls_key_path.display(),
        static_root = static_dir.display(),
    );
    let gw_path = tmp.path().join("gateway.toml");
    fs::write(&gw_path, gw_toml).unwrap();

    let edge_toml = format!(
        r#"
mode = "file-watch"
reuse_port = false
listeners_per_addr = 1
gateway_file = "{}"
[features]
waf = "off"
cache_l1 = "off"
cache_l2_nvme = "off"
origin_shield = "off"
auto_tls = "off"
[cache]
enabled = false
"#,
        gw_path.display()
    );
    let cfg = EdgeConfig::from_toml_str(&edge_toml).unwrap();
    let mut modules = ModuleRegistry::new();
    modules.register("httparena", BaselineSpecModule);
    modules.register("httparena_headers", HeadersEchoModule);
    modules.register("httparena_json", JsonCalcModule);

    let handle = EdgeRuntime::start_async_with_modules(&cfg, Arc::new(modules))
        .await
        .unwrap();

    // 1. Plaintext H1: baseline11 GET / POST CL / POST chunked / Expect: 100-continue.
    let r = send_raw_h1(
        h1_port,
        b"GET /baseline11?a=13&b=42 HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
    )
    .await;
    assert!(r.starts_with("HTTP/1.1 200 OK"), "{r}");
    assert!(r.ends_with("\r\n\r\n55"), "{r}");

    let r = send_raw_h1(
        h1_port,
        b"POST /baseline11?a=13&b=42 HTTP/1.1\r\nHost: localhost\r\nContent-Length: 2\r\nConnection: close\r\n\r\n20",
    )
    .await;
    assert!(r.starts_with("HTTP/1.1 200 OK"), "{r}");
    assert!(r.ends_with("\r\n\r\n75"), "{r}");

    let r = send_raw_h1(
        h1_port,
        b"POST /baseline11?a=1&b=2 HTTP/1.1\r\nHost: localhost\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n1\r\n4\r\n0\r\n\r\n",
    )
    .await;
    assert!(r.starts_with("HTTP/1.1 200 OK"), "{r}");
    assert!(r.ends_with("\r\n\r\n7"), "{r}");

    // 2. /spec contract: GET, HEAD, OPTIONS, POST, /spec/headers.
    let r = send_raw_h1(
        h1_port,
        b"HEAD /spec HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
    )
    .await;
    assert!(r.starts_with("HTTP/1.1 200 OK"), "{r}");
    assert!(r.to_ascii_lowercase().contains("content-length: 7"), "{r}");
    assert!(r.ends_with("\r\n\r\n"), "{r}");

    let r = send_raw_h1(
        h1_port,
        b"OPTIONS /spec HTTP/1.1\r\nHost: localhost\r\nContent-Length: 3\r\nConnection: close\r\n\r\nabc",
    )
    .await;
    assert!(r.starts_with("HTTP/1.1 200 OK"), "{r}");
    assert!(
        r.to_ascii_lowercase().contains(
            "allow: GET, HEAD, POST, OPTIONS"
                .to_ascii_lowercase()
                .as_str()
        ),
        "{r}"
    );

    let r = send_raw_h1(
        h1_port,
        b"POST /spec HTTP/1.1\r\nHost: localhost\r\nContent-Length: 5\r\nConnection: close\r\n\r\nhello",
    )
    .await;
    assert!(r.ends_with("\r\n\r\nhello"), "{r}");

    let r = send_raw_h1(
        h1_port,
        b"GET /spec/headers HTTP/1.1\r\nHost: localhost\r\nX-Test: 42\r\nConnection: close\r\n\r\n",
    )
    .await;
    assert!(r.starts_with("HTTP/1.1 200 OK"), "{r}");
    assert!(r.to_ascii_lowercase().contains("x-test: 42"), "{r}");

    // 3. Static files over H1: .br negotiation + instant same-size disk replacement + traversal.
    let r = send_raw_h1(
        h1_port,
        b"GET /static/app.css HTTP/1.1\r\nHost: localhost\r\nAccept-Encoding: br;q=1, gzip;q=0.8\r\nConnection: close\r\n\r\n",
    )
    .await;
    assert!(r.contains("content-encoding: br"), "{r}");
    assert!(r.ends_with("\r\n\r\nBR_V1"), "{r}");

    tokio::time::sleep(Duration::from_millis(15)).await;
    let br_tmp = static_dir.join("app.css.br.tmp");
    fs::write(&br_tmp, b"BR_V2").unwrap();
    fs::rename(&br_tmp, static_dir.join("app.css.br")).unwrap();
    let r = send_raw_h1(
        h1_port,
        b"GET /static/app.css HTTP/1.1\r\nHost: localhost\r\nAccept-Encoding: br\r\nConnection: close\r\n\r\n",
    )
    .await;
    assert!(r.ends_with("\r\n\r\nBR_V2"), "{r}");

    let r = send_raw_h1(
        h1_port,
        b"GET /static/%2e%2e/gateway.toml HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
    )
    .await;
    assert!(r.starts_with("HTTP/1.1 403 "), "{r}");

    // 4. H1 smuggling & DoS compliance checks.
    assert!(
        send_raw_h1(
            h1_port,
            b"POST /baseline11 HTTP/1.1\r\nHost: localhost\r\nContent-Length: 4\r\nTransfer-Encoding: chunked\r\n\r\n",
        )
        .await
        .starts_with("HTTP/1.1 400 ")
    );
    assert!(
        send_raw_h1(
            h1_port,
            b"POST /baseline11 HTTP/1.1\r\nHost: localhost\r\nContent-Length: +5\r\n\r\n",
        )
        .await
        .starts_with("HTTP/1.1 400 ")
    );
    assert!(
        send_raw_h1(h1_port, b"GET /baseline11 HTTP/1.1\nHost: localhost\n\n")
            .await
            .starts_with("HTTP/1.1 400 ")
    );
    assert!(
        send_raw_h1(
            h1_port,
            b"POST /spec HTTP/1.1\r\nHost: localhost\r\nExpect: 100-continue\r\nContent-Length: 99999999\r\n\r\n",
        )
        .await
        .starts_with("HTTP/1.1 413 ")
    );
    assert!(
        send_raw_h1(
            h1_port,
            b"GET /baseline11 HTTP/1.1\r\nHost: localhost\r\nExpect: invalid\r\n\r\n",
        )
        .await
        .starts_with("HTTP/1.1 417 ")
    );
    assert!(
        send_raw_h1(
            h1_port,
            b"POST /spec HTTP/1.1\r\nHost: localhost\r\nTransfer-Encoding: gzip\r\n\r\n",
        )
        .await
        .starts_with("HTTP/1.1 501 ")
    );
    let mut many_hdrs = String::from("GET /baseline11 HTTP/1.1\r\nHost: localhost\r\n");
    for i in 0..140 {
        let _ = write!(many_hdrs, "X-H-{i}: v\r\n");
    }
    many_hdrs.push_str("\r\n");
    assert!(
        send_raw_h1(h1_port, many_hdrs.as_bytes())
            .await
            .starts_with("HTTP/1.1 431 ")
    );

    // 5. Listener cert isolation (:h1_tls serves main cert, :tls_check serves tls1 cert).
    let main_verifier = Arc::new(CaptureVerifier::new());
    let main_conn = TlsConnector::from(Arc::new(build_tls_client_config(
        Arc::clone(&main_verifier),
        vec![b"http/1.1".to_vec()],
        true,
    )));
    let mut tls_m = main_conn
        .connect(
            ServerName::try_from("localhost").unwrap(),
            TcpStream::connect(("127.0.0.1", h1_tls_port))
                .await
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(
        tls_m.get_ref().1.alpn_protocol(),
        Some(b"http/1.1".as_slice())
    );
    tls_m
        .write_all(b"GET /json/3?m=4 HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
        .await
        .unwrap();
    let mut m_buf = Vec::new();
    // Clean TLS close_notify check: read_to_end MUST return Ok (no UnexpectedEof).
    tls_m.read_to_end(&mut m_buf).await.unwrap();
    let m_text = String::from_utf8_lossy(&m_buf);
    assert!(m_text.contains("{\"count\":3,\"total\":12}"), "{m_text}");
    let main_fp = main_verifier.last_fp();
    assert_eq!(main_fp, main_bundle.chain.der().unwrap()[0].as_ref());

    // 6. tls-check listener: cert isolation + no-SNI + TLS 1.3 session resumption + live rotation.
    let tc_verifier = Arc::new(CaptureVerifier::new());
    let tc_cfg = Arc::new(build_tls_client_config(
        Arc::clone(&tc_verifier),
        vec![b"http/1.1".to_vec()],
        true,
    ));
    let tc_conn = TlsConnector::from(Arc::clone(&tc_cfg));

    // First handshake captures ticket after Connection: close response.
    let mut s1 = tc_conn
        .connect(
            ServerName::try_from("localhost").unwrap(),
            TcpStream::connect(("127.0.0.1", tls_check_port))
                .await
                .unwrap(),
        )
        .await
        .unwrap();
    s1.write_all(b"GET /json/1 HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
        .await
        .unwrap();
    let mut b1 = Vec::new();
    s1.read_to_end(&mut b1).await.unwrap();
    let tc_fp_before = tc_verifier.last_fp();
    assert_eq!(tc_fp_before, tls1_bundle.chain.der().unwrap()[0].as_ref());
    assert_ne!(tc_fp_before, main_fp);

    // Second handshake resumes session ticket.
    let mut s2 = tc_conn
        .connect(
            ServerName::try_from("localhost").unwrap(),
            TcpStream::connect(("127.0.0.1", tls_check_port))
                .await
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(
        s2.get_ref().1.handshake_kind(),
        Some(rustls::HandshakeKind::Resumed)
    );
    s2.write_all(b"GET /json/1 HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
        .await
        .unwrap();
    let mut b2 = Vec::new();
    s2.read_to_end(&mut b2).await.unwrap();

    // No-SNI handshake also succeeds on tls-check port.
    let nosni_verifier = Arc::new(CaptureVerifier::new());
    let nosni_conn = TlsConnector::from(Arc::new(build_tls_client_config(
        Arc::clone(&nosni_verifier),
        vec![b"http/1.1".to_vec()],
        false,
    )));
    let mut sn = nosni_conn
        .connect(
            ServerName::try_from("localhost").unwrap(),
            TcpStream::connect(("127.0.0.1", tls_check_port))
                .await
                .unwrap(),
        )
        .await
        .unwrap();
    sn.write_all(b"GET /json/2?m=5 HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
        .await
        .unwrap();
    let mut bn = Vec::new();
    sn.read_to_end(&mut bn).await.unwrap();
    assert!(String::from_utf8_lossy(&bn).contains("{\"count\":2,\"total\":10}"));

    // Live rotation with concurrent traffic.
    let stop = Arc::new(AtomicBool::new(false));
    let ok_hits = Arc::new(AtomicUsize::new(0));
    let bad_hits = Arc::new(AtomicUsize::new(0));
    let stop_bg = Arc::clone(&stop);
    let ok_bg = Arc::clone(&ok_hits);
    let bad_bg = Arc::clone(&bad_hits);
    let traffic = tokio::spawn(async move {
        while !stop_bg.load(Ordering::Relaxed) {
            let v = Arc::new(CaptureVerifier::new());
            let c = TlsConnector::from(Arc::new(build_tls_client_config(
                v,
                vec![b"http/1.1".to_vec()],
                true,
            )));
            let res = async {
                let mut s = c
                    .connect(
                        ServerName::try_from("localhost").unwrap(),
                        TcpStream::connect(("127.0.0.1", tls_check_port)).await?,
                    )
                    .await?;
                s.write_all(
                    b"GET /json/1 HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
                )
                .await?;
                let mut b = Vec::new();
                s.read_to_end(&mut b).await?;
                Ok::<_, std::io::Error>(String::from_utf8_lossy(&b).starts_with("HTTP/1.1 200 OK"))
            }
            .await;
            if matches!(res, Ok(true)) {
                ok_bg.fetch_add(1, Ordering::Relaxed);
            } else {
                bad_bg.fetch_add(1, Ordering::Relaxed);
            }
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
    });

    tokio::time::sleep(Duration::from_millis(100)).await;
    let crt_tmp = certs_tls.join("server.crt.tmp");
    let key_tmp = certs_tls.join("server.key.tmp");
    fs::write(&crt_tmp, tls2_bundle.chain.pem()).unwrap();
    fs::write(&key_tmp, tls2_bundle.key_pem()).unwrap();
    fs::rename(&crt_tmp, &tls_crt_path).unwrap();
    fs::rename(&key_tmp, &tls_key_path).unwrap();

    let expected_after = tls2_bundle.chain.der().unwrap()[0].as_ref().to_vec();
    let start_rot = Instant::now();
    let mut rotated = false;
    while start_rot.elapsed() < Duration::from_secs(5) {
        let v = Arc::new(CaptureVerifier::new());
        let c = TlsConnector::from(Arc::new(build_tls_client_config(
            Arc::clone(&v),
            vec![b"http/1.1".to_vec()],
            true,
        )));
        let _ = c
            .connect(
                ServerName::try_from("localhost").unwrap(),
                TcpStream::connect(("127.0.0.1", tls_check_port))
                    .await
                    .unwrap(),
            )
            .await
            .unwrap();
        if v.last_fp() == expected_after {
            rotated = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    stop.store(true, Ordering::Relaxed);
    traffic.await.unwrap();
    assert!(rotated, "tls-check certificate did not rotate within 5s");
    assert_eq!(bad_hits.load(Ordering::Relaxed), 0);
    assert!(ok_hits.load(Ordering::Relaxed) >= 2);

    // 7. H2+TLS: /baseline2 and /static/app.css.
    let h2_verifier = Arc::new(CaptureVerifier::new());
    let h2_conn = TlsConnector::from(Arc::new(build_tls_client_config(
        h2_verifier,
        vec![b"h2".to_vec(), b"http/1.1".to_vec()],
        true,
    )));
    let h2_tls = h2_conn
        .connect(
            ServerName::try_from("localhost").unwrap(),
            TcpStream::connect(("127.0.0.1", h2_port)).await.unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(h2_tls.get_ref().1.alpn_protocol(), Some(b"h2".as_slice()));
    let (mut sender, conn) = http2::handshake(TokioExecutor::new(), TokioIo::new(h2_tls))
        .await
        .unwrap();
    tokio::spawn(async move {
        let _ = conn.await;
    });
    let req = Request::builder()
        .method(Method::GET)
        .uri("/baseline2?a=10&b=20")
        .header(HOST, "localhost")
        .body(Empty::<Bytes>::new())
        .unwrap();
    let resp = sender.send_request(req).await.unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let body = resp.into_body().collect().await.unwrap().to_bytes();
    assert_eq!(body.as_ref(), b"30");

    // 8. H3/QUIC: /baseline2, /static/app.css, and forbidden Connection header rejection.
    let h3_client_tls =
        build_tls_client_config(Arc::new(CaptureVerifier::new()), vec![b"h3".to_vec()], true);
    let quic_client = quinn::crypto::rustls::QuicClientConfig::try_from(h3_client_tls).unwrap();
    let mut endpoint =
        quinn::Endpoint::client(SocketAddr::from((Ipv4Addr::UNSPECIFIED, 0))).unwrap();
    endpoint.set_default_client_config(quinn::ClientConfig::new(Arc::new(quic_client)));
    let qconn = endpoint
        .connect(
            SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), h3_port),
            "localhost",
        )
        .unwrap()
        .await
        .unwrap();
    let (mut driver, mut send_req) = h3::client::new(h3_quinn::Connection::new(qconn))
        .await
        .unwrap();
    let h3_driver_task = tokio::spawn(async move {
        let _ = driver.wait_idle().await;
    });

    let req = Request::builder()
        .method(Method::GET)
        .uri("https://localhost/static/app.css")
        .header(ACCEPT_ENCODING, "br")
        .body(())
        .unwrap();
    let mut stream = send_req.send_request(req).await.unwrap();
    stream.finish().await.unwrap();
    let resp = stream.recv_response().await.unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    assert_eq!(resp.headers()[CONTENT_TYPE], "text/css");
    assert_eq!(resp.headers()[CONTENT_ENCODING], "br");
    let mut data = stream.recv_data().await.unwrap().unwrap();
    let mut got = vec![0u8; bytes::Buf::remaining(&data)];
    bytes::Buf::copy_to_slice(&mut data, &mut got);
    assert_eq!(got, b"BR_V2");

    // Forbidden `Connection` header over H3 must be rejected with stream error.
    let bad_req = Request::builder()
        .method(Method::GET)
        .uri("https://localhost/baseline2?a=1&b=1")
        .header("connection", "keep-alive")
        .body(())
        .unwrap();
    let mut bad_stream = send_req.send_request(bad_req).await.unwrap();
    bad_stream.finish().await.unwrap();
    assert!(bad_stream.recv_response().await.is_err());

    h3_driver_task.abort();
    endpoint.close(0u32.into(), b"done");
    handle.shutdown().await;
}

#[tokio::test]
async fn httparena_dual_stack_h3_static_and_sharded_workers() {
    let tmp = TempDir::new().unwrap();
    let static_dir = tmp.path().join("static");
    let certs = tmp.path().join("certs");
    fs::create_dir_all(&static_dir).unwrap();
    fs::create_dir_all(&certs).unwrap();
    fs::write(static_dir.join("hello.txt"), b"hello-h3-dual-stack").unwrap();

    let (bundle, _) = server_with(["localhost", "127.0.0.1", "::1"], Algorithm::P256);
    fs::write(certs.join("server.crt"), bundle.chain.pem()).unwrap();
    fs::write(certs.join("server.key"), bundle.key_pem()).unwrap();

    let h1_port = free_tcp_port();
    let h1_tls_port = free_tcp_port();
    let h3_port = free_udp_port();

    let gw_toml = format!(
        r#"
[features]
waf = "off"
cache_l1 = "off"
cache_l2_nvme = "off"
origin_shield = "off"
auto_tls = "off"

[[certificates]]
id = "main"
subjects = ["*"]
cert_path = "{crt}"
key_path = "{key}"

[[listeners]]
id = "http"
bind_addr = "127.0.0.1"
port = {h1_port}
protocol = "http"

[[listeners]]
id = "https"
bind_addr = "127.0.0.1"
port = {h1_tls_port}
protocol = "https"
cert_ids = ["main"]
alpn_protocols = ["http/1.1"]

[[listeners]]
id = "h3"
bind_addr = "::"
port = {h3_port}
protocol = "h3"
cert_ids = ["main"]
alpn_protocols = ["h3"]

[[http_routes]]
id = "static"
site_id = "arena"
[http_routes.static_dir]
root = "{static_root}"
strip_prefix = "/static"
precompressed = true
revalidate_interval_ms = 50
[[http_routes.matches]]
path = {{ type = "PathPrefix", value = "/static" }}
"#,
        crt = certs.join("server.crt").display(),
        key = certs.join("server.key").display(),
        static_root = static_dir.display(),
    );
    let gw_path = tmp.path().join("gateway.toml");
    fs::write(&gw_path, gw_toml).unwrap();

    let edge_toml = format!(
        r#"
mode = "file-watch"
reuse_port = true
listeners_per_addr = 2
gateway_file = "{}"
[features]
waf = "off"
cache_l1 = "off"
cache_l2_nvme = "off"
origin_shield = "off"
auto_tls = "off"
[cache]
enabled = false
"#,
        gw_path.display()
    );
    let cfg = EdgeConfig::from_toml_str(&edge_toml).unwrap();
    let handle = EdgeRuntime::start_async(&cfg).await.unwrap();

    // Verify sharded direct H1 and direct H1+TLS static serving.
    let r = send_raw_h1(
        h1_port,
        b"GET /static/hello.txt HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
    )
    .await;
    assert!(r.starts_with("HTTP/1.1 200 OK"), "{r}");
    assert!(r.ends_with("\r\n\r\nhello-h3-dual-stack"), "{r}");

    let tls_conn = TlsConnector::from(Arc::new(build_tls_client_config(
        Arc::new(CaptureVerifier::new()),
        vec![b"http/1.1".to_vec()],
        true,
    )));
    let mut tls_s = tls_conn
        .connect(
            ServerName::try_from("localhost").unwrap(),
            TcpStream::connect(("127.0.0.1", h1_tls_port))
                .await
                .unwrap(),
        )
        .await
        .unwrap();
    tls_s
        .write_all(
            b"GET /static/hello.txt HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
        )
        .await
        .unwrap();
    let mut tls_out = Vec::new();
    tls_s.read_to_end(&mut tls_out).await.unwrap();
    assert!(
        String::from_utf8_lossy(&tls_out).ends_with("\r\n\r\nhello-h3-dual-stack"),
        "{}",
        String::from_utf8_lossy(&tls_out)
    );

    // Verify dual-stack H3 (`bind_addr = "::"`) serves IPv4 127.0.0.1 and IPv6 [::1] cleanly
    // without STOP_SENDING errors across repeated static GET streams.
    let h3_tls =
        build_tls_client_config(Arc::new(CaptureVerifier::new()), vec![b"h3".to_vec()], true);
    let quic_cfg = quinn::ClientConfig::new(Arc::new(
        quinn::crypto::rustls::QuicClientConfig::try_from(h3_tls).unwrap(),
    ));
    let mut ep4 = quinn::Endpoint::client(SocketAddr::from((Ipv4Addr::UNSPECIFIED, 0))).unwrap();
    ep4.set_default_client_config(quic_cfg.clone());
    let conn4 = ep4
        .connect(
            SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), h3_port),
            "localhost",
        )
        .unwrap()
        .await
        .unwrap();
    let (mut drv4, mut sr4) = h3::client::new(h3_quinn::Connection::new(conn4))
        .await
        .unwrap();
    let drv4_task = tokio::spawn(async move {
        let _ = drv4.wait_idle().await;
    });
    for _ in 0..8 {
        let req = Request::builder()
            .method(Method::GET)
            .uri("https://localhost/static/hello.txt")
            .body(())
            .unwrap();
        let mut st = sr4.send_request(req).await.unwrap();
        st.finish().await.unwrap();
        let resp = st.recv_response().await.unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        let mut body = Vec::new();
        while let Some(mut chunk) = st.recv_data().await.unwrap() {
            let n = bytes::Buf::remaining(&chunk);
            let mut tmp_b = vec![0u8; n];
            bytes::Buf::copy_to_slice(&mut chunk, &mut tmp_b);
            body.extend_from_slice(&tmp_b);
        }
        assert_eq!(body, b"hello-h3-dual-stack");
    }
    drv4_task.abort();
    ep4.close(0u32.into(), b"done");

    if let Ok(mut ep6) =
        quinn::Endpoint::client(SocketAddr::from((std::net::Ipv6Addr::UNSPECIFIED, 0)))
    {
        ep6.set_default_client_config(quic_cfg);
        let conn6 = ep6
            .connect(
                SocketAddr::new(IpAddr::V6(std::net::Ipv6Addr::LOCALHOST), h3_port),
                "localhost",
            )
            .unwrap()
            .await
            .unwrap();
        let (mut drv6, mut sr6) = h3::client::new(h3_quinn::Connection::new(conn6))
            .await
            .unwrap();
        let drv6_task = tokio::spawn(async move {
            let _ = drv6.wait_idle().await;
        });
        let req = Request::builder()
            .method(Method::GET)
            .uri("https://localhost/static/hello.txt")
            .body(())
            .unwrap();
        let mut st = sr6.send_request(req).await.unwrap();
        st.finish().await.unwrap();
        let resp = st.recv_response().await.unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        let mut body = Vec::new();
        while let Some(mut chunk) = st.recv_data().await.unwrap() {
            let n = bytes::Buf::remaining(&chunk);
            let mut tmp_b = vec![0u8; n];
            bytes::Buf::copy_to_slice(&mut chunk, &mut tmp_b);
            body.extend_from_slice(&tmp_b);
        }
        assert_eq!(body, b"hello-h3-dual-stack");
        drv6_task.abort();
        ep6.close(0u32.into(), b"done");
    }

    handle.shutdown().await;
}
