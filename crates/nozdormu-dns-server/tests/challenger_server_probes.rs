#![forbid(unsafe_code)]
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::too_many_lines,
    clippy::cast_possible_truncation,
    clippy::assert_is_empty,
    clippy::items_after_statements,
    clippy::similar_names
)]
//! Gate 2 Orthogonal Challenger adversarial probes for `nozdormu-dns-server`.

use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::pin::Pin;
use std::str::FromStr as _;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::task::{Context, Poll};
use std::thread;
use std::time::{Duration, Instant};

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use bytes::Bytes;
use http::header::CONTENT_TYPE;
use http::{Method, Request, StatusCode};
use http_body_util::{BodyExt as _, Full};
use hyper::body::{Body, Frame};
use hyper::client::conn::{http1, http2};
use hyper_util::rt::{TokioExecutor, TokioIo};
use nozdormu_dns_geo::GeoEngine;
use nozdormu_dns_gslb::AuthoritativeEngine;
use nozdormu_dns_server::{
    DnsServer, DnsServerConfig, RrlConfig, RrlDecision, ShardedRrlLimiter, TlsIdentityConfig,
};
use nozdormu_dns_wire::{
    DnsMessage, DnsName, DnsQuestion, RCode, RData, RecordType, decode_message, encode_message,
};
use nozdormu_proto::tls::pqc_strict_provider;
use nozdormu_proto::{
    DnsClusterSnapshot, DnsRecordConfig, DnsRecordData, DnsRecordId, DnsZoneConfig, DnsZoneId,
    Revision, TenantId,
};
use rcgen::{CertificateParams, KeyPair, PKCS_ECDSA_P256_SHA256};
use rustls::crypto::aws_lc_rs::{self, kx_group};
use rustls::pki_types::pem::PemObject as _;
use rustls::pki_types::{CertificateDer, ServerName};
use rustls::{ClientConfig, RootCertStore};
use tokio::net::{TcpStream, UdpSocket};
use tokio_rustls::TlsConnector;

fn build_engine() -> Arc<AuthoritativeEngine> {
    let zid = DnsZoneId::new("z1");
    let tid = TenantId::new("t1");
    let snapshot = DnsClusterSnapshot {
        revision: Revision(7),
        zones: vec![DnsZoneConfig {
            id: zid.clone(),
            tenant_id: tid.clone(),
            origin: "example.com".to_owned(),
            primary_ns: "ns1.example.com".to_owned(),
            admin_mbox: "hostmaster.example.com".to_owned(),
            soa_serial: 2_026_121_501,
            refresh_secs: 3600,
            retry_secs: 600,
            expire_secs: 86_400,
            minimum_ttl_secs: 300,
            ns_records: vec!["ns1.example.com".to_owned()],
            dnssec_enabled: false,
            enabled: true,
        }],
        records: vec![DnsRecordConfig {
            id: DnsRecordId::new("r-flood"),
            zone_id: zid,
            tenant_id: tid,
            name: "flood".to_owned(),
            ttl: 60,
            geo_view: None,
            asn_filter: Vec::new(),
            enabled: true,
            data: DnsRecordData::A(Ipv4Addr::new(192, 0, 2, 1)),
        }],
        gslb_pools: Vec::new(),
        dnssec_keys: Vec::new(),
        geo_overrides: Vec::new(),
        health: None,
    };
    Arc::new(
        AuthoritativeEngine::from_snapshot(Arc::new(GeoEngine::new()), snapshot).expect("snapshot"),
    )
}

fn generate_ecdsa_cert() -> (String, String) {
    let key_pair = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256).expect("keypair");
    let params = CertificateParams::new(vec!["localhost".to_owned(), "127.0.0.1".to_owned()])
        .expect("params");
    let cert = params.self_signed(&key_pair).expect("self-signed");
    (cert.pem(), key_pair.serialize_pem())
}

fn make_tls_client(
    cert_pem: &str,
    provider: Arc<rustls::crypto::CryptoProvider>,
    alpn: Vec<Vec<u8>>,
    versions: &[&'static rustls::SupportedProtocolVersion],
) -> Arc<ClientConfig> {
    let mut roots = RootCertStore::empty();
    for item in CertificateDer::pem_slice_iter(cert_pem.as_bytes()) {
        roots.add(item.expect("cert der")).expect("add root");
    }
    let mut cfg = ClientConfig::builder_with_provider(provider)
        .with_protocol_versions(versions)
        .expect("tls versions")
        .with_root_certificates(roots)
        .with_no_client_auth();
    cfg.alpn_protocols = alpn;
    Arc::new(cfg)
}

fn classical_x25519_provider() -> Arc<rustls::crypto::CryptoProvider> {
    let mut p = aws_lc_rs::default_provider();
    p.kx_groups = vec![kx_group::X25519];
    Arc::new(p)
}

fn make_query(id: u16, qname: &str) -> DnsMessage {
    DnsMessage::new_query(
        id,
        DnsQuestion::new(DnsName::from_str(qname).expect("qname"), RecordType::A),
    )
}

#[test]
fn probe_concurrent_sharded_rrl_limiter_atomic_accounting() {
    let limiter = Arc::new(ShardedRrlLimiter::new(RrlConfig {
        enabled: true,
        responses_per_sec: 0,
        burst: 10,
        slip_ratio: 2,
        ipv4_prefix_len: 24,
        ipv6_prefix_len: 56,
        max_entries_per_shard: 256,
    }));
    let qname = DnsName::from_str("flood.example.com.").expect("name");
    let fixed_now = Instant::now();
    let allowed = Arc::new(AtomicU64::new(0));
    let slipped = Arc::new(AtomicU64::new(0));
    let dropped = Arc::new(AtomicU64::new(0));

    let mut threads = Vec::new();
    for t in 0..16u8 {
        let lim = Arc::clone(&limiter);
        let qn = qname.clone();
        let al = Arc::clone(&allowed);
        let sl = Arc::clone(&slipped);
        let dr = Arc::clone(&dropped);
        threads.push(thread::spawn(move || {
            // Different last octets inside the same /24 subnet share the exact same RRL bucket!
            let ip = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 10 + t));
            for _ in 0..250 {
                match lim.check_at(ip, &qn, RecordType::A, fixed_now) {
                    RrlDecision::Allow => {
                        al.fetch_add(1, Ordering::Relaxed);
                    }
                    RrlDecision::Slip => {
                        sl.fetch_add(1, Ordering::Relaxed);
                    }
                    RrlDecision::Drop => {
                        dr.fetch_add(1, Ordering::Relaxed);
                    }
                }
            }
        }));
    }
    for h in threads {
        h.join().expect("thread join");
    }

    let al = allowed.load(Ordering::Relaxed);
    let sl = slipped.load(Ordering::Relaxed);
    let dr = dropped.load(Ordering::Relaxed);
    assert_eq!(al, 10);
    assert_eq!(al + sl + dr, 16 * 250);
    assert_eq!(sl, limiter.slipped_total());
    assert_eq!(dr, limiter.dropped_total());
    assert_eq!(sl, 1995);
    assert_eq!(dr, 1995);
}

#[tokio::test]
async fn probe_concurrent_udp_rrl_flood_slip_drop_and_metrics_consistency() {
    let engine = build_engine();
    let cfg = DnsServerConfig {
        udp_addrs: vec![SocketAddr::from(([127, 0, 0, 1], 0))],
        udp_workers: 2,
        admin_addr: Some(SocketAddr::from(([127, 0, 0, 1], 0))),
        rrl: RrlConfig {
            enabled: true,
            responses_per_sec: 0,
            burst: 4,
            slip_ratio: 2,
            ipv4_prefix_len: 24,
            ipv6_prefix_len: 56,
            max_entries_per_shard: 256,
        },
        ..DnsServerConfig::default()
    };

    let handle = DnsServer::new(Arc::clone(&engine), cfg)
        .start()
        .await
        .expect("start server");
    let udp_addr = handle.udp_addrs()[0];
    let admin_addr = handle.admin_addr().expect("admin addr");

    // 8 concurrent UDP flood tasks sending 15 queries each (120 total) for same (subnet, qname, qtype)
    let ok_answers = Arc::new(AtomicU64::new(0));
    let slip_answers = Arc::new(AtomicU64::new(0));
    let mut join_handles = Vec::new();
    for worker in 0..8u16 {
        let ok_cnt = Arc::clone(&ok_answers);
        let slip_cnt = Arc::clone(&slip_answers);
        join_handles.push(tokio::spawn(async move {
            let sock = UdpSocket::bind("127.0.0.1:0").await.expect("bind");
            for seq in 0..15u16 {
                let id = 0x1000 + worker * 100 + seq;
                let wire = encode_message(&make_query(id, "flood.example.com."), 512).expect("enc");
                sock.send_to(&wire, udp_addr).await.expect("send");
                // Slight spacing so loopback UDP socket queue does not silently overflow before server recv
                tokio::time::sleep(Duration::from_millis(2)).await;
                let mut buf = [0u8; 1024];
                if let Ok(Ok((len, _))) =
                    tokio::time::timeout(Duration::from_millis(25), sock.recv_from(&mut buf)).await
                {
                    let resp = decode_message(&buf[..len]).expect("decode");
                    assert_eq!(resp.header.id, id);
                    assert!(resp.header.qr);
                    assert_eq!(resp.header.rcode, RCode::NoError);
                    if resp.header.tc {
                        assert!(resp.answers.is_empty());
                        assert!(resp.authorities.is_empty());
                        assert!(resp.additionals.is_empty());
                        assert!(resp.edns.is_none());
                        slip_cnt.fetch_add(1, Ordering::Relaxed);
                    } else {
                        assert_eq!(resp.answers.len(), 1);
                        ok_cnt.fetch_add(1, Ordering::Relaxed);
                    }
                }
            }
        }));
    }

    for jh in join_handles {
        jh.await.expect("worker join");
    }

    let srv_snap = handle.metrics().snapshot();
    let eng_snap = engine.metrics().snapshot();
    let rrl_slipped = handle.rrl().slipped_total();
    let rrl_dropped = handle.rrl().dropped_total();

    assert_eq!(eng_snap.queries_total, 4);
    assert!(rrl_slipped > 0);
    assert!(rrl_dropped > 0);
    assert!(rrl_slipped.abs_diff(rrl_dropped) <= 1);
    assert_eq!(
        srv_snap.udp_queries_total,
        eng_snap.queries_total + rrl_slipped + rrl_dropped,
        "server UDP query counter must strictly equal engine Allow + RRL Slip + RRL Drop"
    );

    // Check `/metrics` reflects the exact same RRL & engine counters
    let admin_tcp = TcpStream::connect(admin_addr).await.expect("admin tcp");
    let (mut sender, conn) = http1::Builder::new()
        .handshake(TokioIo::new(admin_tcp))
        .await
        .expect("http1");
    tokio::spawn(async move {
        let _ = conn.await;
    });
    let req = Request::builder()
        .method(Method::GET)
        .uri("http://localhost/metrics")
        .body(Full::new(Bytes::new()))
        .expect("req");
    let resp = sender.send_request(req).await.expect("metrics");
    let text = String::from_utf8(
        resp.into_body()
            .collect()
            .await
            .expect("body")
            .to_bytes()
            .to_vec(),
    )
    .expect("utf8");
    assert!(text.contains(&format!("nozdormu_dns_rrl_slipped_total {rrl_slipped}")));
    assert!(text.contains(&format!("nozdormu_dns_rrl_dropped_total {rrl_dropped}")));
    assert!(text.contains(&format!(
        "nozdormu_dns_protocol_queries_total{{protocol=\"udp\"}} {}",
        srv_snap.udp_queries_total
    )));

    drop(sender);
    let report = handle.shutdown_and_drain(Duration::from_secs(2)).await;
    assert!(report.clean);
}

#[tokio::test]
async fn probe_protocol_security_pqc_strict_doh_limits_and_malformed_udp() {
    let engine = build_engine();
    let (cert_pem, key_pem) = generate_ecdsa_cert();

    let cfg = DnsServerConfig {
        udp_addrs: vec![SocketAddr::from(([127, 0, 0, 1], 0))],
        dot_addrs: vec![SocketAddr::from(([127, 0, 0, 1], 0))],
        doh_addrs: vec![SocketAddr::from(([127, 0, 0, 1], 0))],
        tls_identities: vec![TlsIdentityConfig::from_pem(&cert_pem, &key_pem)],
        pqc_strict: true,
        rrl: RrlConfig {
            enabled: false,
            ..RrlConfig::default()
        },
        ..DnsServerConfig::default()
    };

    let handle = DnsServer::new(Arc::clone(&engine), cfg)
        .start()
        .await
        .expect("start server");
    let udp_addr = handle.udp_addrs()[0];
    let dot_addr = handle.dot_addrs()[0];
    let doh_addr = handle.doh_addrs()[0];
    let sni = ServerName::try_from("localhost").expect("sni");

    // 1. pqc_strict=true rejects classical X25519 AND TLS 1.2 on both DoT and DoH
    for (addr, alpn) in [(dot_addr, b"dot".to_vec()), (doh_addr, b"h2".to_vec())] {
        let cls_x25519 = make_tls_client(
            &cert_pem,
            classical_x25519_provider(),
            vec![alpn.clone()],
            &[&rustls::version::TLS13],
        );
        let tcp = TcpStream::connect(addr).await.expect("connect");
        assert!(
            TlsConnector::from(cls_x25519)
                .connect(sni.clone(), tcp)
                .await
                .is_err(),
            "classical X25519 must be rejected under pqc_strict=true"
        );

        let tls12_only = make_tls_client(
            &cert_pem,
            aws_lc_rs::default_provider().into(),
            vec![alpn],
            &[&rustls::version::TLS12],
        );
        let tcp12 = TcpStream::connect(addr).await.expect("connect");
        assert!(
            TlsConnector::from(tls12_only)
                .connect(sni.clone(), tcp12)
                .await
                .is_err(),
            "TLS 1.2 must be rejected under pqc_strict=true"
        );
    }

    // 2. DoH HTTP/2 security boundaries
    let pqc_cfg = make_tls_client(
        &cert_pem,
        pqc_strict_provider(),
        vec![b"h2".to_vec()],
        &[&rustls::version::TLS13],
    );
    let tcp_doh = TcpStream::connect(doh_addr).await.expect("connect doh");
    let tls_doh = TlsConnector::from(pqc_cfg)
        .connect(sni, tcp_doh)
        .await
        .expect("pqc doh handshake");
    let (mut sender, conn) = http2::Builder::new(TokioExecutor::new())
        .handshake(TokioIo::new(tls_doh))
        .await
        .expect("h2 handshake");
    tokio::spawn(async move {
        let _ = conn.await;
    });

    // 2a. Wrong Content-Type -> 415
    let wrong_ct = Request::builder()
        .method(Method::POST)
        .uri("https://localhost/dns-query")
        .header(CONTENT_TYPE, "application/json")
        .body(Full::new(Bytes::from_static(b"{}")))
        .expect("req");
    assert_eq!(
        sender.send_request(wrong_ct).await.expect("send").status(),
        StatusCode::UNSUPPORTED_MEDIA_TYPE
    );

    // Missing Content-Type -> 415
    let missing_ct = Request::builder()
        .method(Method::POST)
        .uri("https://localhost/dns-query")
        .body(Full::new(Bytes::from_static(b"abc")))
        .expect("req");
    assert_eq!(
        sender
            .send_request(missing_ct)
            .await
            .expect("send")
            .status(),
        StatusCode::UNSUPPORTED_MEDIA_TYPE
    );

    // 2b. POST > 64 KiB WITH Content-Length -> 413
    let over_cl = Request::builder()
        .method(Method::POST)
        .uri("https://localhost/dns-query")
        .header(CONTENT_TYPE, "application/dns-message")
        .body(Full::new(Bytes::from(vec![0u8; 65_537])))
        .expect("req");
    assert_eq!(
        sender.send_request(over_cl).await.expect("send").status(),
        StatusCode::PAYLOAD_TOO_LARGE
    );

    // 2c. POST > 64 KiB STREAMING WITHOUT Content-Length -> 413 (tests read_bounded_body)
    struct ChunkedBody {
        chunks: Vec<Bytes>,
    }
    impl Body for ChunkedBody {
        type Data = Bytes;
        type Error = std::convert::Infallible;
        fn poll_frame(
            mut self: Pin<&mut Self>,
            _cx: &mut Context<'_>,
        ) -> Poll<Option<Result<Frame<Self::Data>, Self::Error>>> {
            if self.chunks.is_empty() {
                Poll::Ready(None)
            } else {
                let chunk = self.chunks.remove(0);
                Poll::Ready(Some(Ok(Frame::data(chunk))))
            }
        }
    }

    let tcp_doh2 = TcpStream::connect(doh_addr).await.expect("connect doh2");
    let pqc_cfg2 = make_tls_client(
        &cert_pem,
        pqc_strict_provider(),
        vec![b"h2".to_vec()],
        &[&rustls::version::TLS13],
    );
    let tls_doh2 = TlsConnector::from(pqc_cfg2)
        .connect(ServerName::try_from("localhost").expect("sni"), tcp_doh2)
        .await
        .expect("pqc doh2");
    let (mut sender2, conn2) = http2::Builder::new(TokioExecutor::new())
        .handshake(TokioIo::new(tls_doh2))
        .await
        .expect("h2 2");
    tokio::spawn(async move {
        let _ = conn2.await;
    });
    let stream_req = Request::builder()
        .method(Method::POST)
        .uri("https://localhost/dns-query")
        .header(CONTENT_TYPE, "application/dns-message")
        .body(ChunkedBody {
            chunks: vec![
                Bytes::from(vec![0u8; 32_768]),
                Bytes::from(vec![0u8; 32_769]),
            ],
        })
        .expect("stream req");
    assert_eq!(
        sender2
            .send_request(stream_req)
            .await
            .expect("send stream")
            .status(),
        StatusCode::PAYLOAD_TOO_LARGE
    );
    drop(sender2);

    // Exact 65_536 bytes is within limit (not 413; fails DNS decode with 400)
    let exact_64k = Request::builder()
        .method(Method::POST)
        .uri("https://localhost/dns-query")
        .header(CONTENT_TYPE, "application/dns-message")
        .body(Full::new(Bytes::from(vec![0u8; 65_536])))
        .expect("req");
    assert_eq!(
        sender.send_request(exact_64k).await.expect("send").status(),
        StatusCode::BAD_REQUEST
    );

    // 2d. Invalid Base64url cases -> 400
    for bad_uri in [
        "https://localhost/dns-query",
        "https://localhost/dns-query?dns=",
        "https://localhost/dns-query?dns=not!base64url",
        "https://localhost/dns-query?dns=AA==", // padded base64 rejected by URL_SAFE_NO_PAD
    ] {
        let req = Request::builder()
            .method(Method::GET)
            .uri(bad_uri)
            .body(Full::new(Bytes::new()))
            .expect("req");
        assert_eq!(
            sender.send_request(req).await.expect("send").status(),
            StatusCode::BAD_REQUEST,
            "{bad_uri} must return 400"
        );
    }

    // Valid Base64url of a DNS response (QR=1) -> 400
    let mut qr1 = make_query(0x1111, "flood.example.com.");
    qr1.header.qr = true;
    let qr1_b64 = URL_SAFE_NO_PAD.encode(encode_message(&qr1, 512).expect("enc"));
    let qr1_req = Request::builder()
        .method(Method::GET)
        .uri(format!("https://localhost/dns-query?dns={qr1_b64}"))
        .body(Full::new(Bytes::new()))
        .expect("req");
    assert_eq!(
        sender.send_request(qr1_req).await.expect("send").status(),
        StatusCode::BAD_REQUEST
    );

    // PUT -> 405
    let put_req = Request::builder()
        .method(Method::PUT)
        .uri("https://localhost/dns-query")
        .body(Full::new(Bytes::new()))
        .expect("req");
    assert_eq!(
        sender.send_request(put_req).await.expect("send").status(),
        StatusCode::METHOD_NOT_ALLOWED
    );

    // 3. Malformed UDP packets do not panic the server and valid queries continue working
    let udp_client = UdpSocket::bind("127.0.0.1:0").await.expect("bind udp");
    let malformed_packets: Vec<Vec<u8>> = vec![
        vec![],
        vec![0xFF],
        vec![0u8; 11],
        vec![0x12, 0x34, 0x01, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0], // header QD=1 with no question
        vec![
            0x12, 0x34, 0x01, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0, 0xC0, 0x0C,
        ], // compression self-loop
        vec![0x12, 0x34, 0x81, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0, 0x01], // QR=1 malformed
        vec![
            0xDE, 0xAD, 0xBE, 0xEF, 0xFF, 0xFF, 0xFF, 0xFF, 0x00, 0x00, 0x00, 0x00,
        ],
    ];
    for pkt in &malformed_packets {
        udp_client
            .send_to(pkt, udp_addr)
            .await
            .expect("send malformed");
    }
    tokio::time::sleep(Duration::from_millis(30)).await;

    // Server still responds cleanly to a valid UDP query
    let valid_q = encode_message(&make_query(0x7777, "flood.example.com."), 512).expect("enc");
    udp_client
        .send_to(&valid_q, udp_addr)
        .await
        .expect("send valid");
    let mut recv_buf = [0u8; 1024];
    let mut got_valid = false;
    for _ in 0..8 {
        let Ok(Ok((len, _))) = tokio::time::timeout(
            Duration::from_millis(200),
            udp_client.recv_from(&mut recv_buf),
        )
        .await
        else {
            break;
        };
        let msg = decode_message(&recv_buf[..len]).expect("server reply must decode");
        if msg.header.id == 0x7777 {
            assert_eq!(msg.header.rcode, RCode::NoError);
            assert_eq!(msg.answers[0].rdata, RData::A(Ipv4Addr::new(192, 0, 2, 1)));
            got_valid = true;
            break;
        }
    }
    assert!(
        got_valid,
        "server must remain healthy after malformed UDP packets"
    );
    assert!(handle.metrics().snapshot().malformed_packets_total >= 5);

    drop(sender);
    let report = handle.shutdown_and_drain(Duration::from_secs(2)).await;
    assert!(report.clean);
}
