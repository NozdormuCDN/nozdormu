//! Standalone HTTP/3 (QUIC + `h3` + `aws-lc-rs`) live endpoint verification probe.
//!
//! Usage:
//!   `h3_client_probe` --addr `192.0.2.46:443` --host `app.example.com` --path `/` [--insecure]

#![allow(clippy::too_many_lines)]

use std::io::{self, Write as _};
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Instant;

use bytes::Buf as _;
use http::{Request, Uri};
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::{DigitallySignedStruct, SignatureScheme};

#[derive(Debug)]
struct SkipVerify;

impl ServerCertVerifier for SkipVerify {
    fn verify_server_cert(
        &self,
        _: &CertificateDer<'_>,
        _: &[CertificateDer<'_>],
        _: &ServerName<'_>,
        _: &[u8],
        _: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        Ok(ServerCertVerified::assertion())
    }
    fn verify_tls12_signature(
        &self,
        _: &[u8],
        _: &CertificateDer<'_>,
        _: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        Ok(HandshakeSignatureValid::assertion())
    }
    fn verify_tls13_signature(
        &self,
        _: &[u8],
        _: &CertificateDer<'_>,
        _: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        Ok(HandshakeSignatureValid::assertion())
    }
    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        rustls::crypto::aws_lc_rs::default_provider()
            .signature_verification_algorithms
            .supported_schemes()
    }
}

#[tokio::main(flavor = "current_thread")]
async fn main() {
    let args: Vec<String> = std::env::args().collect();
    let mut addr: Option<SocketAddr> = None;
    let mut host = "localhost".to_owned();
    let mut path = "/".to_owned();
    let mut insecure = false;
    let mut expect_status: u16 = 200;

    let mut i = 1;
    while i < args.len() {
        match args[i].as_str() {
            "--addr" if i + 1 < args.len() => {
                addr = args[i + 1].parse().ok();
                i += 2;
            }
            "--host" if i + 1 < args.len() => {
                host.clone_from(&args[i + 1]);
                i += 2;
            }
            "--path" if i + 1 < args.len() => {
                path.clone_from(&args[i + 1]);
                i += 2;
            }
            "--expect-status" if i + 1 < args.len() => {
                expect_status = args[i + 1].parse().unwrap_or(200);
                i += 2;
            }
            "--insecure" => {
                insecure = true;
                i += 1;
            }
            _ => i += 1,
        }
    }

    let Some(target) = addr else {
        let _ = writeln!(io::stderr(), "error: --addr <ip:port> is required");
        std::process::exit(2);
    };
    if !insecure {
        let _ = writeln!(
            io::stderr(),
            "error: pass --insecure for self-signed probe targets"
        );
        std::process::exit(2);
    }

    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let mut tls = rustls::ClientConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])
        .unwrap_or_else(|e| {
            let _ = writeln!(io::stderr(), "tls error: {e}");
            std::process::exit(1);
        })
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(SkipVerify))
        .with_no_client_auth();
    tls.alpn_protocols = vec![b"h3".to_vec()];

    let quic_crypto = match quinn::crypto::rustls::QuicClientConfig::try_from(tls) {
        Ok(c) => c,
        Err(e) => {
            let _ = writeln!(io::stderr(), "quic crypto error: {e}");
            std::process::exit(1);
        }
    };
    let mut endpoint = match quinn::Endpoint::client(SocketAddr::from(([0, 0, 0, 0], 0))) {
        Ok(ep) => ep,
        Err(e) => {
            let _ = writeln!(io::stderr(), "udp bind error: {e}");
            std::process::exit(1);
        }
    };
    endpoint.set_default_client_config(quinn::ClientConfig::new(Arc::new(quic_crypto)));

    let start = Instant::now();
    let connecting = match endpoint.connect(target, &host) {
        Ok(c) => c,
        Err(e) => {
            let _ = writeln!(io::stderr(), "connect error: {e}");
            std::process::exit(1);
        }
    };
    let conn = match tokio::time::timeout(std::time::Duration::from_secs(10), connecting).await {
        Ok(Ok(c)) => c,
        Ok(Err(e)) => {
            let _ = writeln!(io::stderr(), "handshake error: {e}");
            std::process::exit(1);
        }
        Err(_) => {
            let _ = writeln!(io::stderr(), "handshake timeout");
            std::process::exit(1);
        }
    };
    let rtt_ms = conn.rtt().as_secs_f64() * 1000.0;
    let (mut driver, mut send_req) = match h3::client::new(h3_quinn::Connection::new(conn)).await {
        Ok(pair) => pair,
        Err(e) => {
            let _ = writeln!(io::stderr(), "h3 init error: {e}");
            std::process::exit(1);
        }
    };
    let drv_task = tokio::spawn(async move {
        let _ = std::future::poll_fn(|cx| driver.poll_close(cx)).await;
    });

    let uri: Uri = match format!("https://{host}{path}").parse() {
        Ok(u) => u,
        Err(e) => {
            let _ = writeln!(io::stderr(), "uri error: {e}");
            std::process::exit(1);
        }
    };
    let req = match Request::builder().method("GET").uri(uri).body(()) {
        Ok(r) => r,
        Err(e) => {
            let _ = writeln!(io::stderr(), "req build error: {e}");
            std::process::exit(1);
        }
    };
    let mut stream = match send_req.send_request(req).await {
        Ok(s) => s,
        Err(e) => {
            let _ = writeln!(io::stderr(), "send_request error: {e}");
            std::process::exit(1);
        }
    };
    let _ = stream.finish().await;
    let resp = match stream.recv_response().await {
        Ok(r) => r,
        Err(e) => {
            let _ = writeln!(io::stderr(), "recv_response error: {e}");
            std::process::exit(1);
        }
    };
    let status = resp.status().as_u16();
    let version = resp.version();
    let mut body_bytes = Vec::new();
    loop {
        match stream.recv_data().await {
            Ok(Some(mut chunk)) => {
                while chunk.has_remaining() {
                    let s = chunk.chunk();
                    body_bytes.extend_from_slice(s);
                    let n = s.len();
                    chunk.advance(n);
                }
            }
            Ok(None) => break,
            Err(e) => {
                let _ = writeln!(io::stderr(), "recv_data error: {e}");
                std::process::exit(1);
            }
        }
    }
    let elapsed_ms = start.elapsed().as_secs_f64() * 1000.0;
    let preview = String::from_utf8_lossy(&body_bytes[..body_bytes.len().min(200)]);
    let _ = writeln!(
        io::stdout(),
        "proto={version:?} status={status} bytes={} rtt_ms={rtt_ms:.2} total_ms={elapsed_ms:.2} body_preview={preview:?}",
        body_bytes.len()
    );
    drop(send_req);
    endpoint.close(0u32.into(), b"done");
    let _ = tokio::time::timeout(std::time::Duration::from_secs(2), endpoint.wait_idle()).await;
    drv_task.abort();
    if status != expect_status {
        std::process::exit(1);
    }
}
