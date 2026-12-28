#![forbid(unsafe_code)]
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::too_many_lines,
    clippy::too_many_arguments,
    clippy::assert_is_empty
)]
//! Comprehensive integration tests for `nozdormu-dns-server`:
//! - `UDP` `SO_REUSEPORT` (`:0` port sharing across workers), `512B`/`1232B` `EDNS0` `max_bytes`,
//!   and malformed packet `FormErr`
//! - 64-shard `RRL` `TC=1` Slip truncation and silent dropping
//! - `TCP` pipelined multi-request framing, `65535B` payloads, and `max_tcp_connections` enforcement
//! - `PQC` `DoT` (`853`) (`X25519MLKEM768`, `pqc_strict` classical rejection, live `ArcSwap` cert reload)
//! - `PQC` `DoH` (`443` `/dns-query`, `RFC 8484` `POST` + `GET ?dns=...` over `HTTP/2` + `pqc_strict`)
//! - Admin `HTTP` `/metrics` (`Prometheus`) and `/healthz` (`JSON`)
//! - Graceful drain (`shutdown_and_drain`) completing in-flight connections before closing.

use std::net::{Ipv4Addr, SocketAddr};
use std::str::FromStr as _;
use std::sync::Arc;
use std::time::Duration;

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use bytes::Bytes;
use http::header::{CACHE_CONTROL, CONTENT_TYPE};
use http::{Method, Request, StatusCode};
use http_body_util::{BodyExt as _, Full};
use hyper::client::conn::{http1, http2};
use hyper_util::rt::{TokioExecutor, TokioIo};
use nozdormu_dns_geo::GeoEngine;
use nozdormu_dns_gslb::AuthoritativeEngine;
use nozdormu_dns_server::{DnsServer, DnsServerConfig, RrlConfig, TlsIdentityConfig};
use nozdormu_dns_wire::{
    DnsMessage, DnsName, DnsQuestion, Edns0Opt, RCode, RData, RecordType, decode_message,
    encode_message, encode_tcp_frame, try_decode_tcp_frame,
};
use nozdormu_proto::tls::pqc_strict_provider;
use nozdormu_proto::{
    DnsClusterSnapshot, DnsRecordConfig, DnsRecordData, DnsRecordId, DnsZoneConfig, DnsZoneId,
    Revision, TenantId,
};
use rcgen::{CertificateParams, KeyPair, PKCS_ECDSA_P256_SHA256, PKCS_ML_DSA_65};
use rustls::crypto::aws_lc_rs::{self, kx_group};
use rustls::pki_types::pem::PemObject as _;
use rustls::pki_types::{CertificateDer, ServerName};
use rustls::{ClientConfig, RootCertStore};
use tempfile::TempDir;
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
use tokio::net::{TcpStream, UdpSocket};
use tokio_rustls::TlsConnector;

fn build_test_engine() -> Arc<AuthoritativeEngine> {
    let zone_id = DnsZoneId::new("zone-example");
    let tenant_id = TenantId::new("tenant-test");

    let zone = DnsZoneConfig {
        id: zone_id.clone(),
        tenant_id: tenant_id.clone(),
        origin: "example.com".to_owned(),
        primary_ns: "ns1.example.com".to_owned(),
        admin_mbox: "hostmaster.example.com".to_owned(),
        soa_serial: 2_026_121_501,
        refresh_secs: 3600,
        retry_secs: 600,
        expire_secs: 86_400,
        minimum_ttl_secs: 300,
        ns_records: vec!["ns1.example.com".to_owned(), "ns2.example.com".to_owned()],
        dnssec_enabled: false,
        enabled: true,
    };

    let mut records = vec![DnsRecordConfig {
        id: DnsRecordId::new("rec-www-a"),
        zone_id: zone_id.clone(),
        tenant_id: tenant_id.clone(),
        name: "www".to_owned(),
        ttl: 300,
        geo_view: None,
        asn_filter: Vec::new(),
        enabled: true,
        data: DnsRecordData::A(Ipv4Addr::new(192, 0, 2, 10)),
    }];

    // ~850 bytes total wire response for `big.example.com. TXT` (> 512B, < 1232B).
    for idx in 0..8 {
        records.push(DnsRecordConfig {
            id: DnsRecordId::new(format!("rec-big-txt-{idx}")),
            zone_id: zone_id.clone(),
            tenant_id: tenant_id.clone(),
            name: "big".to_owned(),
            ttl: 120,
            geo_view: None,
            asn_filter: Vec::new(),
            enabled: true,
            data: DnsRecordData::TXT(vec![format!("chunk-{idx}-{}", "a".repeat(85))]),
        });
    }

    // ~1700 bytes total wire response for `huge.example.com. TXT` (> 1232B).
    for idx in 0..16 {
        records.push(DnsRecordConfig {
            id: DnsRecordId::new(format!("rec-huge-txt-{idx}")),
            zone_id: zone_id.clone(),
            tenant_id: tenant_id.clone(),
            name: "huge".to_owned(),
            ttl: 120,
            geo_view: None,
            asn_filter: Vec::new(),
            enabled: true,
            data: DnsRecordData::TXT(vec![format!("huge-{idx}-{}", "b".repeat(90))]),
        });
    }

    let snapshot = DnsClusterSnapshot {
        revision: Revision(42),
        zones: vec![zone],
        records,
        gslb_pools: Vec::new(),
        dnssec_keys: Vec::new(),
        geo_overrides: Vec::new(),
        health: None,
    };

    let geo = Arc::new(GeoEngine::new());
    Arc::new(AuthoritativeEngine::from_snapshot(geo, snapshot).expect("valid test snapshot"))
}

struct GeneratedCert {
    cert_pem: String,
    key_pem: String,
    cert_der: Vec<u8>,
}

fn generate_self_signed(alg: &'static rcgen::SignatureAlgorithm, sans: &[&str]) -> GeneratedCert {
    let key_pair = KeyPair::generate_for(alg).expect("generate keypair");
    let params = CertificateParams::new(sans.iter().map(|s| (*s).to_owned()).collect::<Vec<_>>())
        .expect("cert params");
    let cert = params.self_signed(&key_pair).expect("self-sign cert");
    GeneratedCert {
        cert_pem: cert.pem(),
        key_pem: key_pair.serialize_pem(),
        cert_der: cert.der().to_vec(),
    }
}

fn build_client_tls_config(
    cert_pem: &str,
    provider: Arc<rustls::crypto::CryptoProvider>,
    alpn: Vec<Vec<u8>>,
) -> Arc<ClientConfig> {
    let mut roots = RootCertStore::empty();
    for cert in CertificateDer::pem_slice_iter(cert_pem.as_bytes()) {
        let der = cert.expect("parse cert pem");
        roots.add(der).expect("add root cert");
    }
    let mut cfg = ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .expect("tls versions")
        .with_root_certificates(roots)
        .with_no_client_auth();
    cfg.alpn_protocols = alpn;
    Arc::new(cfg)
}

fn classical_x25519_provider() -> Arc<rustls::crypto::CryptoProvider> {
    let mut provider = aws_lc_rs::default_provider();
    provider.kx_groups = vec![kx_group::X25519];
    Arc::new(provider)
}

fn make_query(id: u16, qname: &str, qtype: RecordType, udp_size: Option<u16>) -> DnsMessage {
    let mut msg = DnsMessage::new_query(
        id,
        DnsQuestion::new(DnsName::from_str(qname).expect("valid qname"), qtype),
    );
    if let Some(size) = udp_size {
        msg.edns = Some(Edns0Opt {
            udp_payload_size: size,
            extended_rcode: 0,
            version: 0,
            do_bit: false,
            options: Vec::new(),
        });
    }
    msg
}

async fn udp_exchange(addr: SocketAddr, wire_query: &[u8]) -> Vec<u8> {
    let sock = UdpSocket::bind("127.0.0.1:0")
        .await
        .expect("bind udp client");
    sock.send_to(wire_query, addr).await.expect("udp send");
    let mut buf = vec![0u8; 4096];
    let (len, _) = tokio::time::timeout(Duration::from_secs(2), sock.recv_from(&mut buf))
        .await
        .expect("udp recv timeout")
        .expect("udp recv");
    buf.truncate(len);
    buf
}

#[tokio::test]
async fn udp_reuseport_workers_edns_max_bytes_and_malformed_formerr() {
    let engine = build_test_engine();
    let cfg = DnsServerConfig {
        udp_addrs: vec![SocketAddr::from(([127, 0, 0, 1], 0))],
        udp_workers: 4,
        rrl: RrlConfig {
            enabled: false,
            ..RrlConfig::default()
        },
        ..DnsServerConfig::default()
    };

    let handle = DnsServer::new(Arc::clone(&engine), cfg)
        .start()
        .await
        .expect("start udp server");
    let udp_addr = handle.udp_addrs()[0];
    assert_ne!(udp_addr.port(), 0);

    // 1. Standard A query without OPT.
    let q_a = make_query(0x1001, "www.example.com.", RecordType::A, None);
    let resp_a_wire = udp_exchange(udp_addr, &encode_message(&q_a, 512).expect("encode")).await;
    let resp_a = decode_message(&resp_a_wire).expect("decode A resp");
    assert_eq!(resp_a.header.id, 0x1001);
    assert_eq!(resp_a.header.rcode, RCode::NoError);
    assert!(!resp_a.header.tc);
    assert_eq!(resp_a.answers.len(), 1);
    assert_eq!(
        resp_a.answers[0].rdata,
        RData::A(Ipv4Addr::new(192, 0, 2, 10))
    );

    // 2. Without OPT: >512B answer truncates to <=512B with TC=1.
    let q_big_no_opt = make_query(0x1002, "big.example.com.", RecordType::TXT, None);
    let resp_big_no_opt_wire = udp_exchange(
        udp_addr,
        &encode_message(&q_big_no_opt, 512).expect("encode"),
    )
    .await;
    assert!(resp_big_no_opt_wire.len() <= 512);
    let resp_big_no_opt = decode_message(&resp_big_no_opt_wire).expect("decode");
    assert!(resp_big_no_opt.header.tc);

    // 3. With OPT (4096): clamped to 1232B, so ~850B `big.example.com.` fits with TC=0.
    let q_big_opt = make_query(0x1003, "big.example.com.", RecordType::TXT, Some(4096));
    let resp_big_opt_wire =
        udp_exchange(udp_addr, &encode_message(&q_big_opt, 1232).expect("encode")).await;
    assert!(resp_big_opt_wire.len() > 512);
    assert!(resp_big_opt_wire.len() <= 1232);
    let resp_big_opt = decode_message(&resp_big_opt_wire).expect("decode");
    assert!(!resp_big_opt.header.tc);
    assert_eq!(resp_big_opt.answers.len(), 8);

    // 4. With OPT (4096) on `huge.example.com.` (~1700B): upper clamped to 1232B with TC=1.
    let q_huge_opt = make_query(0x1004, "huge.example.com.", RecordType::TXT, Some(4096));
    let resp_huge_opt_wire = udp_exchange(
        udp_addr,
        &encode_message(&q_huge_opt, 1232).expect("encode"),
    )
    .await;
    assert!(resp_huge_opt_wire.len() <= 1232);
    let resp_huge_opt = decode_message(&resp_huge_opt_wire).expect("decode");
    assert!(resp_huge_opt.header.tc);

    // 5. Malformed packet with parseable 12-byte query header yields FormErr without panic.
    let malformed = [
        0xAB, 0xCD, // id
        0x01, 0x00, // QR=0, RD=1
        0x00, 0x01, // QD=1
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, // AN/NS/AR=0
        0x03, b'w', b'w', // truncated label
    ];
    let formerr_wire = udp_exchange(udp_addr, &malformed).await;
    let formerr = decode_message(&formerr_wire).expect("decode FormErr");
    assert_eq!(formerr.header.id, 0xABCD);
    assert!(formerr.header.qr);
    assert_eq!(formerr.header.rcode, RCode::FormErr);
    assert!(handle.metrics().snapshot().malformed_packets_total >= 1);
    assert!(handle.metrics().snapshot().formerr_responses_total >= 1);

    let report = handle.shutdown_and_drain(Duration::from_secs(2)).await;
    assert!(report.clean);
}

#[tokio::test]
async fn udp_rrl_triggers_slip_tc1_and_silent_drop() {
    let engine = build_test_engine();
    let cfg = DnsServerConfig {
        udp_addrs: vec![SocketAddr::from(([127, 0, 0, 1], 0))],
        udp_workers: 1,
        rrl: RrlConfig {
            enabled: true,
            responses_per_sec: 0,
            burst: 2,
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
        .expect("start rrl server");
    let udp_addr = handle.udp_addrs()[0];

    let client = UdpSocket::bind("127.0.0.1:0").await.expect("bind client");
    let mut allowed = 0u32;
    let mut slipped = 0u32;
    let mut dropped = 0u32;

    for idx in 0..6u16 {
        let q = make_query(0x2000 + idx, "www.example.com.", RecordType::A, None);
        let wire = encode_message(&q, 512).expect("encode");
        client.send_to(&wire, udp_addr).await.expect("send");
        let mut buf = [0u8; 2048];
        match tokio::time::timeout(Duration::from_millis(80), client.recv_from(&mut buf)).await {
            Ok(Ok((len, _))) => {
                let resp = decode_message(&buf[..len]).expect("decode resp");
                assert_eq!(resp.header.id, 0x2000 + idx);
                assert!(resp.header.qr);
                assert!(resp.header.rd);
                assert_eq!(resp.header.rcode, RCode::NoError);
                assert_eq!(resp.questions.len(), 1);
                if resp.header.tc {
                    assert_eq!(resp.answers.len(), 0);
                    assert_eq!(resp.authorities.len(), 0);
                    assert_eq!(resp.additionals.len(), 0);
                    assert!(resp.edns.is_none());
                    slipped += 1;
                } else {
                    assert_eq!(resp.answers.len(), 1);
                    allowed += 1;
                }
            }
            Ok(Err(err)) => panic!("unexpected udp recv error: {err}"),
            Err(_) => {
                dropped += 1;
            }
        }
    }

    assert_eq!(allowed, 2);
    assert_eq!(slipped, 2);
    assert_eq!(dropped, 2);
    assert_eq!(handle.rrl().slipped_total(), 2);
    assert_eq!(handle.rrl().dropped_total(), 2);

    let report = handle.shutdown_and_drain(Duration::from_secs(2)).await;
    assert!(report.clean);
}

#[tokio::test]
async fn tcp_pipelined_queries_and_connection_limit() {
    let engine = build_test_engine();
    let cfg = DnsServerConfig {
        tcp_addrs: vec![SocketAddr::from(([127, 0, 0, 1], 0))],
        max_tcp_connections: 1,
        tcp_idle_timeout: Duration::from_secs(5),
        ..DnsServerConfig::default()
    };

    let handle = DnsServer::new(Arc::clone(&engine), cfg)
        .start()
        .await
        .expect("start tcp server");
    let tcp_addr = handle.tcp_addrs()[0];

    let mut conn1 = TcpStream::connect(tcp_addr).await.expect("connect tcp 1");

    // Verify `max_tcp_connections = 1`: a second concurrent TCP connection is dropped.
    let mut conn2 = TcpStream::connect(tcp_addr).await.expect("connect tcp 2");
    let mut probe_buf = [0u8; 16];
    let second_res = tokio::time::timeout(Duration::from_millis(200), conn2.read(&mut probe_buf))
        .await
        .expect("conn2 should close quickly when over limit")
        .expect("conn2 read");
    assert_eq!(second_res, 0);
    drop(conn2);

    // Send 4 pipelined queries (including >1232B `huge.example.com.`) in a single write.
    let mut pipelined = Vec::new();
    let queries = [
        make_query(0x3001, "www.example.com.", RecordType::A, None),
        make_query(0x3002, "big.example.com.", RecordType::TXT, None),
        make_query(0x3003, "huge.example.com.", RecordType::TXT, None),
        make_query(0x3004, "missing.example.com.", RecordType::A, None),
    ];
    for q in &queries {
        let wire = encode_message(q, 65_535).expect("encode");
        pipelined.extend_from_slice(&encode_tcp_frame(&wire).expect("frame"));
    }
    conn1.write_all(&pipelined).await.expect("write pipeline");
    conn1.shutdown().await.expect("half close");

    let mut raw_resp = Vec::new();
    conn1.read_to_end(&mut raw_resp).await.expect("read all");

    let mut offset = 0usize;
    let mut decoded = Vec::new();
    while offset < raw_resp.len() {
        let (msg, consumed) = try_decode_tcp_frame(&raw_resp[offset..])
            .expect("decode tcp frame")
            .expect("complete frame");
        offset += consumed;
        decoded.push(msg);
    }

    assert_eq!(decoded.len(), 4);
    assert_eq!(decoded[0].header.id, 0x3001);
    assert_eq!(decoded[0].answers.len(), 1);
    assert_eq!(decoded[1].header.id, 0x3002);
    assert!(!decoded[1].header.tc);
    assert_eq!(decoded[1].answers.len(), 8);
    assert_eq!(decoded[2].header.id, 0x3003);
    assert!(!decoded[2].header.tc);
    assert_eq!(decoded[2].answers.len(), 16);
    assert_eq!(decoded[3].header.id, 0x3004);
    assert_eq!(decoded[3].header.rcode, RCode::NxDomain);

    let report = handle.shutdown_and_drain(Duration::from_secs(2)).await;
    assert!(report.clean);
}

#[tokio::test]
async fn pqc_dot_strict_enforcement_and_live_cert_hot_reload() {
    let engine = build_test_engine();
    let dir = TempDir::new().expect("tempdir");

    let cert_a = generate_self_signed(&PKCS_ML_DSA_65, &["localhost", "127.0.0.1"]);
    let cert_b = generate_self_signed(&PKCS_ECDSA_P256_SHA256, &["localhost", "127.0.0.1"]);

    let cert_a_path = dir.path().join("dot_a.pem");
    let key_a_path = dir.path().join("dot_a.key");
    std::fs::write(&cert_a_path, &cert_a.cert_pem).expect("write cert a");
    std::fs::write(&key_a_path, &cert_a.key_pem).expect("write key a");

    let cfg = DnsServerConfig {
        dot_addrs: vec![SocketAddr::from(([127, 0, 0, 1], 0))],
        tls_identities: vec![TlsIdentityConfig::from_files(&cert_a_path, &key_a_path)],
        pqc_strict: true,
        ..DnsServerConfig::default()
    };

    let handle = DnsServer::new(Arc::clone(&engine), cfg)
        .start()
        .await
        .expect("start pqc_strict dot server");
    let dot_addr = handle.dot_addrs()[0];

    // 1. PQC client (`X25519MLKEM768` + `ML-DSA-65` root) succeeds.
    let pqc_cfg = build_client_tls_config(
        &cert_a.cert_pem,
        pqc_strict_provider(),
        vec![b"dot".to_vec()],
    );
    let connector = TlsConnector::from(pqc_cfg);
    let tcp = TcpStream::connect(dot_addr).await.expect("tcp connect dot");
    let sni = ServerName::try_from("localhost").expect("sni");
    let mut tls_stream = connector
        .connect(sni.clone(), tcp)
        .await
        .expect("pqc dot handshake");

    {
        let (_, session) = tls_stream.get_ref();
        assert_eq!(session.alpn_protocol(), Some(b"dot".as_slice()));
        let kx_name = session
            .negotiated_key_exchange_group()
            .expect("kx group")
            .name();
        assert_eq!(format!("{kx_name:?}"), "X25519MLKEM768");
        let peer_certs = session.peer_certificates().expect("peer certs");
        assert_eq!(peer_certs[0].as_ref(), cert_a.cert_der.as_slice());
    }

    let query = make_query(0x4001, "www.example.com.", RecordType::A, None);
    let framed = encode_tcp_frame(&encode_message(&query, 65_535).expect("encode")).expect("frame");
    tls_stream.write_all(&framed).await.expect("write dot");
    tls_stream.shutdown().await.expect("shutdown dot");
    let mut raw = Vec::new();
    tls_stream.read_to_end(&mut raw).await.expect("read dot");
    let (resp, _) = try_decode_tcp_frame(&raw)
        .expect("decode frame")
        .expect("complete");
    assert_eq!(resp.header.id, 0x4001);
    assert_eq!(resp.answers.len(), 1);

    // 2. Pure classical X25519 client is rejected under `pqc_strict = true`.
    let classical_cfg = build_client_tls_config(
        &cert_a.cert_pem,
        classical_x25519_provider(),
        vec![b"dot".to_vec()],
    );
    let classical_conn = TlsConnector::from(classical_cfg);
    let tcp_cls = TcpStream::connect(dot_addr).await.expect("tcp connect");
    let cls_err = classical_conn.connect(sni.clone(), tcp_cls).await;
    assert!(
        cls_err.is_err(),
        "classical X25519 client must be rejected when pqc_strict=true"
    );

    let resolver = handle.tls_resolver().unwrap();
    let chain = zilliax::Chain::from_pem(cert_b.cert_pem.clone()).unwrap();
    let wrong_protocol = zilliax::probe::ServingListeners {
        https: vec![dot_addr],
        ..Default::default()
    };
    assert!(
        resolver
            .deploy(
                &chain,
                &cert_b.key_pem,
                chain.info().unwrap(),
                &wrong_protocol
            )
            .await
            .is_err()
    );
    std::fs::write(&cert_a_path, &cert_b.cert_pem).unwrap();
    tokio::time::sleep(Duration::from_millis(2300)).await;
    assert_eq!(handle.metrics().snapshot().tls_cert_reloads_total, 0);
    let tcp = TcpStream::connect(dot_addr).await.unwrap();
    let old = connector.connect(sni.clone(), tcp).await.unwrap();
    assert_eq!(
        old.get_ref().1.peer_certificates().unwrap()[0].as_ref(),
        cert_a.cert_der.as_slice()
    );
    drop(old);
    std::fs::write(&key_a_path, &cert_b.key_pem).unwrap();
    tokio::time::timeout(Duration::from_secs(5), async {
        while handle.metrics().snapshot().tls_cert_reloads_total == 0 {
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    })
    .await
    .unwrap();
    assert_eq!(handle.metrics().snapshot().tls_cert_reloads_total, 1);

    let pqc_cfg_b = build_client_tls_config(
        &cert_b.cert_pem,
        pqc_strict_provider(),
        vec![b"dot".to_vec()],
    );
    let connector_b = TlsConnector::from(pqc_cfg_b);
    let tcp_b = TcpStream::connect(dot_addr).await.expect("tcp connect b");
    let tls_b = connector_b
        .connect(sni, tcp_b)
        .await
        .expect("handshake after reload");
    let peer_b = tls_b.get_ref().1.peer_certificates().expect("peer certs b");
    assert_eq!(peer_b[0].as_ref(), cert_b.cert_der.as_slice());

    let report = handle.shutdown_and_drain(Duration::from_secs(2)).await;
    assert!(report.clean);
}

#[tokio::test]
async fn pqc_doh_rfc8484_post_get_h2_pqc_strict_and_admin_endpoints() {
    let engine = build_test_engine();
    let cert = generate_self_signed(&PKCS_ECDSA_P256_SHA256, &["localhost", "127.0.0.1"]);

    let cfg = DnsServerConfig {
        udp_addrs: vec![SocketAddr::from(([127, 0, 0, 1], 0))],
        tcp_addrs: vec![SocketAddr::from(([127, 0, 0, 1], 0))],
        dot_addrs: vec![SocketAddr::from(([127, 0, 0, 1], 0))],
        doh_addrs: vec![SocketAddr::from(([127, 0, 0, 1], 0))],
        admin_addr: Some(SocketAddr::from(([127, 0, 0, 1], 0))),
        tls_identities: vec![TlsIdentityConfig::from_pem(&cert.cert_pem, &cert.key_pem)],
        pqc_strict: true,
        ..DnsServerConfig::default()
    };

    let handle = DnsServer::new(Arc::clone(&engine), cfg)
        .start()
        .await
        .expect("start full server");
    let doh_addr = handle.doh_addrs()[0];
    let admin_addr = handle.admin_addr().expect("admin addr");

    // Connect DoH client over PQC TLS 1.3 + HTTP/2 ALPN.
    let doh_client_cfg =
        build_client_tls_config(&cert.cert_pem, pqc_strict_provider(), vec![b"h2".to_vec()]);
    let connector = TlsConnector::from(doh_client_cfg);
    let tcp = TcpStream::connect(doh_addr).await.expect("connect doh");
    let sni = ServerName::try_from("localhost").expect("sni");
    let tls_stream = connector
        .connect(sni.clone(), tcp)
        .await
        .expect("doh tls handshake");
    assert_eq!(
        tls_stream.get_ref().1.alpn_protocol(),
        Some(b"h2".as_slice())
    );
    assert_eq!(
        format!(
            "{:?}",
            tls_stream
                .get_ref()
                .1
                .negotiated_key_exchange_group()
                .expect("kx")
                .name()
        ),
        "X25519MLKEM768"
    );

    let (mut sender, conn) = http2::Builder::new(TokioExecutor::new())
        .handshake(TokioIo::new(tls_stream))
        .await
        .expect("h2 handshake");
    tokio::spawn(async move {
        let _ = conn.await;
    });

    // 1. POST /dns-query
    let q_post = make_query(0x5001, "www.example.com.", RecordType::A, None);
    let q_post_wire = encode_message(&q_post, 65_535).expect("encode");
    let post_req = Request::builder()
        .method(Method::POST)
        .uri("https://localhost/dns-query")
        .header(CONTENT_TYPE, "application/dns-message")
        .body(Full::new(Bytes::from(q_post_wire)))
        .expect("req");
    let post_resp = sender.send_request(post_req).await.expect("send post");
    assert_eq!(post_resp.status(), StatusCode::OK);
    assert_eq!(
        post_resp
            .headers()
            .get(CONTENT_TYPE)
            .and_then(|v| v.to_str().ok()),
        Some("application/dns-message")
    );
    assert_eq!(
        post_resp
            .headers()
            .get(CACHE_CONTROL)
            .and_then(|v| v.to_str().ok()),
        Some("max-age=300")
    );
    let post_body = post_resp
        .into_body()
        .collect()
        .await
        .expect("collect")
        .to_bytes();
    let post_dns = decode_message(&post_body).expect("decode post dns");
    assert_eq!(post_dns.header.id, 0x5001);
    assert_eq!(post_dns.answers.len(), 1);

    // 2. GET /dns-query?dns=<base64url_nopad>
    let q_get = make_query(0x5002, "www.example.com.", RecordType::A, None);
    let q_get_b64 = URL_SAFE_NO_PAD.encode(encode_message(&q_get, 65_535).expect("encode"));
    let get_req = Request::builder()
        .method(Method::GET)
        .uri(format!("https://localhost/dns-query?dns={q_get_b64}"))
        .body(Full::new(Bytes::new()))
        .expect("req");
    let get_resp = sender.send_request(get_req).await.expect("send get");
    assert_eq!(get_resp.status(), StatusCode::OK);
    let get_body = get_resp
        .into_body()
        .collect()
        .await
        .expect("collect")
        .to_bytes();
    let get_dns = decode_message(&get_body).expect("decode get dns");
    assert_eq!(get_dns.header.id, 0x5002);
    assert_eq!(get_dns.answers.len(), 1);

    // 3. RFC 8484 error status checks (415, 404, 400, 413).
    let bad_ct = Request::builder()
        .method(Method::POST)
        .uri("https://localhost/dns-query")
        .header(CONTENT_TYPE, "text/plain")
        .body(Full::new(Bytes::from_static(b"hello")))
        .expect("req");
    assert_eq!(
        sender.send_request(bad_ct).await.expect("send").status(),
        StatusCode::UNSUPPORTED_MEDIA_TYPE
    );

    let wrong_path = Request::builder()
        .method(Method::GET)
        .uri("https://localhost/other")
        .body(Full::new(Bytes::new()))
        .expect("req");
    assert_eq!(
        sender
            .send_request(wrong_path)
            .await
            .expect("send")
            .status(),
        StatusCode::NOT_FOUND
    );

    let bad_b64 = Request::builder()
        .method(Method::GET)
        .uri("https://localhost/dns-query?dns=%%%")
        .body(Full::new(Bytes::new()))
        .expect("req");
    assert_eq!(
        sender.send_request(bad_b64).await.expect("send").status(),
        StatusCode::BAD_REQUEST
    );

    let oversized = Request::builder()
        .method(Method::POST)
        .uri("https://localhost/dns-query")
        .header(CONTENT_TYPE, "application/dns-message")
        .body(Full::new(Bytes::from(vec![0u8; 65_537])))
        .expect("req");
    assert_eq!(
        sender.send_request(oversized).await.expect("send").status(),
        StatusCode::PAYLOAD_TOO_LARGE
    );

    // 4. Classical X25519 client rejected by `pqc_strict = true` DoH listener.
    let cls_cfg = build_client_tls_config(
        &cert.cert_pem,
        classical_x25519_provider(),
        vec![b"h2".to_vec()],
    );
    let cls_conn = TlsConnector::from(cls_cfg);
    let tcp_cls = TcpStream::connect(doh_addr).await.expect("tcp connect");
    assert!(cls_conn.connect(sni, tcp_cls).await.is_err());

    // 5. Admin HTTP `/healthz` and `/metrics`.
    let admin_tcp = TcpStream::connect(admin_addr).await.expect("connect admin");
    let (mut admin_sender, admin_conn) = http1::Builder::new()
        .handshake(TokioIo::new(admin_tcp))
        .await
        .expect("admin http1");
    tokio::spawn(async move {
        let _ = admin_conn.await;
    });

    let health_req = Request::builder()
        .method(Method::GET)
        .uri("http://localhost/healthz")
        .body(Full::new(Bytes::new()))
        .expect("req");
    let health_resp = admin_sender
        .send_request(health_req)
        .await
        .expect("healthz");
    assert_eq!(health_resp.status(), StatusCode::OK);
    let health_bytes = health_resp
        .into_body()
        .collect()
        .await
        .expect("collect")
        .to_bytes();
    let health_json: serde_json::Value =
        serde_json::from_slice(&health_bytes).expect("parse healthz json");
    assert_eq!(health_json["status"], "ok");
    assert_eq!(health_json["revision"], 42);
    assert_eq!(health_json["zones_count"], 1);
    assert_eq!(health_json["protocols"]["udp"], true);
    assert_eq!(health_json["protocols"]["tcp"], true);
    assert_eq!(health_json["protocols"]["dot"], true);
    assert_eq!(health_json["protocols"]["doh"], true);

    let metrics_req = Request::builder()
        .method(Method::GET)
        .uri("http://localhost/metrics")
        .body(Full::new(Bytes::new()))
        .expect("req");
    let metrics_resp = admin_sender
        .send_request(metrics_req)
        .await
        .expect("metrics");
    assert_eq!(metrics_resp.status(), StatusCode::OK);
    let metrics_text = String::from_utf8(
        metrics_resp
            .into_body()
            .collect()
            .await
            .expect("collect")
            .to_bytes()
            .to_vec(),
    )
    .expect("utf8");

    for expected in [
        "nozdormu_dns_queries_total 2",
        "nozdormu_dns_protocol_queries_total{protocol=\"doh\"} 2",
        "nozdormu_dns_nxdomain_total",
        "nozdormu_dns_nodata_total",
        "nozdormu_dns_rrsig_cache_hits_total",
        "nozdormu_dns_rrsig_cache_misses_total",
        "nozdormu_dns_gslb_backup_fallback_total",
        "nozdormu_dns_gslb_fail_open_total",
        "nozdormu_dns_acme_challenge_hits_total",
        "nozdormu_dns_rrl_slipped_total",
        "nozdormu_dns_rrl_dropped_total",
        "nozdormu_dns_revision 42",
        "nozdormu_dns_zones_count 1",
    ] {
        assert!(
            metrics_text.contains(expected),
            "metrics output missing `{expected}`:\n{metrics_text}"
        );
    }

    drop(sender);
    drop(admin_sender);
    let report = handle.shutdown_and_drain(Duration::from_secs(2)).await;
    assert!(report.clean);
}

#[tokio::test]
async fn graceful_drain_completes_inflight_tcp_frame_and_refuses_new_connections() {
    let engine = build_test_engine();
    let cfg = DnsServerConfig {
        tcp_addrs: vec![SocketAddr::from(([127, 0, 0, 1], 0))],
        tcp_idle_timeout: Duration::from_secs(5),
        ..DnsServerConfig::default()
    };

    let handle = DnsServer::new(Arc::clone(&engine), cfg)
        .start()
        .await
        .expect("start tcp server");
    let tcp_addr = handle.tcp_addrs()[0];

    let mut conn = TcpStream::connect(tcp_addr).await.expect("connect");
    let q = make_query(0x6001, "www.example.com.", RecordType::A, None);
    let wire = encode_message(&q, 65_535).expect("encode");
    let framed = encode_tcp_frame(&wire).expect("frame");

    // Send only the first half of the framed query to keep an in-flight frame open.
    let split_at = framed.len() / 2;
    conn.write_all(&framed[..split_at])
        .await
        .expect("write half frame");
    tokio::time::sleep(Duration::from_millis(30)).await;
    assert_eq!(handle.active_connections(), 1);

    // Initiate graceful drain in the background.
    let drain_task =
        tokio::spawn(async move { handle.shutdown_and_drain(Duration::from_secs(3)).await });

    // Give the accept loop a moment to stop and drop its listener.
    tokio::time::sleep(Duration::from_millis(40)).await;
    let new_conn = TcpStream::connect(tcp_addr).await;
    assert!(
        new_conn.is_err(),
        "new connections must be refused once shutdown_and_drain starts"
    );

    // Finish transmitting the in-flight frame on the existing connection and read the response.
    conn.write_all(&framed[split_at..])
        .await
        .expect("write remaining frame");
    conn.shutdown().await.expect("half close");

    let mut resp_bytes = Vec::new();
    conn.read_to_end(&mut resp_bytes).await.expect("read resp");
    let (resp, _) = try_decode_tcp_frame(&resp_bytes)
        .expect("decode")
        .expect("complete frame");
    assert_eq!(resp.header.id, 0x6001);
    assert_eq!(resp.answers.len(), 1);
    drop(conn);

    let report = drain_task.await.expect("drain task");
    assert!(report.clean);
    assert_eq!(report.remaining_connections, 0);
}

#[tokio::test]
async fn udp_pipelined_batch_0x20_case_water_torture_rrl_and_rfc9018_cookies() {
    use nozdormu_dns_server::DnsCookieConfig;
    use nozdormu_dns_wire::{DnsCookie, EdnsOption};

    let engine = build_test_engine();
    let cfg = DnsServerConfig {
        udp_addrs: vec![SocketAddr::from(([127, 0, 0, 1], 0))],
        udp_workers: 2,
        rrl: RrlConfig {
            enabled: true,
            responses_per_sec: 0,
            burst: 4,
            slip_ratio: 2,
            ipv4_prefix_len: 24,
            ipv6_prefix_len: 56,
            max_entries_per_shard: 128,
        },
        cookies: DnsCookieConfig {
            enabled: true,
            bypass_rrl_on_valid_cookie: true,
            enforce_badcookie: false,
            secret: Some([0x5Au8; 16]),
            previous_secret: None,
        },
        ..DnsServerConfig::default()
    };

    let handle = DnsServer::new(Arc::clone(&engine), cfg)
        .start()
        .await
        .expect("start server");
    let udp_addr = handle.udp_addrs()[0];
    let client = UdpSocket::bind("127.0.0.1:0").await.expect("bind client");

    // 1. Handshake an RFC 9018 Server Cookie using 0x20 mixed-case QNAME.
    let client_cookie_bytes = [0xCA, 0xFE, 0xBA, 0xBE, 0x01, 0x02, 0x03, 0x04];
    let mut init_q = DnsMessage::new_query(
        0x7001,
        DnsQuestion::new(
            DnsName::from_str("WwW.ExAmPlE.CoM.").expect("name"),
            RecordType::A,
        ),
    );
    init_q.edns = Some(Edns0Opt {
        udp_payload_size: 1232,
        extended_rcode: 0,
        version: 0,
        do_bit: false,
        options: vec![EdnsOption::Cookie(DnsCookie::new_client(
            client_cookie_bytes,
        ))],
    });
    let init_resp_wire = udp_exchange(udp_addr, &encode_message(&init_q, 1232).expect("enc")).await;
    let init_resp = decode_message(&init_resp_wire).expect("decode");
    assert_eq!(init_resp.header.rcode, RCode::NoError);
    assert_eq!(
        init_resp.questions[0].name.as_wire(),
        b"\x03WwW\x07ExAmPlE\x03CoM\x00"
    );
    let valid_cookie = *init_resp
        .cookie()
        .expect("server must echo RFC 9018 cookie");
    assert_eq!(valid_cookie.server().map(<[u8]>::len), Some(16));

    // 2. Pipelined burst of 48 queries WITH valid Server Cookie completely bypasses RRL (burst=4)!
    for seq in 0..48u16 {
        let mut q = DnsMessage::new_query(
            0x7100 + seq,
            DnsQuestion::new(
                DnsName::from_str("wWw.eXaMpLe.cOm.").expect("name"),
                RecordType::A,
            ),
        );
        q.edns = Some(Edns0Opt {
            udp_payload_size: 1232,
            extended_rcode: 0,
            version: 0,
            do_bit: false,
            options: vec![EdnsOption::Cookie(valid_cookie)],
        });
        client
            .send_to(&encode_message(&q, 1232).expect("enc"), udp_addr)
            .await
            .expect("send");
    }
    let mut recv_buf = [0u8; 2048];
    for _ in 0..48 {
        let (len, _) =
            tokio::time::timeout(Duration::from_secs(2), client.recv_from(&mut recv_buf))
                .await
                .expect("timeout")
                .expect("recv");
        let resp = decode_message(&recv_buf[..len]).expect("decode");
        assert_eq!(resp.header.rcode, RCode::NoError);
        assert!(!resp.header.tc, "verified DNS Cookie must bypass RRL Slip");
        assert_eq!(resp.answers.len(), 1);
        assert_eq!(
            resp.questions[0].name.as_wire(),
            b"\x03wWw\x07eXaMpLe\x03cOm\x00"
        );
    }

    // 3. Random-subdomain NXDOMAIN water-torture WITHOUT cookie aggregates onto Zone-Origin bucket!
    let mut nx_allowed = 0u32;
    let mut nx_slipped = 0u32;
    let mut nx_dropped = 0u32;
    for seq in 0..10u16 {
        let q = make_query(
            0x7200 + seq,
            &format!("rand-{seq}-torture.example.com."),
            RecordType::A,
            None,
        );
        client
            .send_to(&encode_message(&q, 512).expect("enc"), udp_addr)
            .await
            .expect("send");
        match tokio::time::timeout(Duration::from_millis(60), client.recv_from(&mut recv_buf)).await
        {
            Ok(Ok((len, _))) => {
                let resp = decode_message(&recv_buf[..len]).expect("decode");
                if resp.header.tc {
                    nx_slipped += 1;
                } else {
                    assert_eq!(resp.header.rcode, RCode::NxDomain);
                    nx_allowed += 1;
                }
            }
            Ok(Err(e)) => panic!("recv err: {e}"),
            Err(_) => nx_dropped += 1,
        }
    }
    assert_eq!(
        nx_allowed, 4,
        "unique random subdomains must share the 4-token zone NXDOMAIN bucket"
    );
    assert_eq!(nx_slipped, 3);
    assert_eq!(nx_dropped, 3);

    let report = handle.shutdown_and_drain(Duration::from_secs(2)).await;
    assert!(report.clean);
}

#[test]
fn dns_tls_admits_only_covered_names_and_unambiguous_keys() {
    use nozdormu_dns_server::HotReloadableCertResolver;
    let material = || {
        let pair = generate_self_signed(&PKCS_ECDSA_P256_SHA256, &["*.example.net", "127.0.0.1"]);
        TlsIdentityConfig::from_pem(pair.cert_pem, pair.key_pem)
    };
    let valid = material().with_subjects(vec!["a.example.net".into(), "127.0.0.1".into()]);
    let resolver = HotReloadableCertResolver::new(std::slice::from_ref(&valid), false).unwrap();
    for host in ["a.b.example.net", "wrong.com", "127.0.0.2", ""] {
        assert!(
            resolver
                .reload_identities(&[material().with_subjects(vec![host.into()])])
                .is_err()
        );
    }
    assert!(
        resolver
            .reload_identities(&[
                valid,
                material().with_subjects(vec!["A.EXAMPLE.NET.".into()])
            ])
            .is_err()
    );
}
