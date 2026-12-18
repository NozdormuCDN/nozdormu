#![forbid(unsafe_code)]
#![allow(clippy::unwrap_used, clippy::expect_used)]
//! Type 2 test verifying `D4` `observation_session_id` high-water observers on `nozdormu-dns-server`.

use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::str::FromStr as _;
use std::sync::Arc;
use std::time::Duration;

use bytes::Bytes;
use http::{Method, Request, StatusCode};
use http_body_util::{BodyExt as _, Full};
use hyper::client::conn::http1;
use hyper_util::rt::TokioIo;
use nozdormu_dns_geo::GeoEngine;
use nozdormu_dns_gslb::AuthoritativeEngine;
use nozdormu_dns_server::{DnsServer, DnsServerConfig};
use nozdormu_dns_wire::{
    DnsMessage, DnsName, DnsQuestion, RecordType, encode_message, encode_tcp_frame,
};
use nozdormu_proto::ObservationSessionSnapshot;
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
use tokio::net::TcpStream;

#[tokio::test]
async fn d4_dns_server_observation_session_tracks_peaks_read_only() {
    let engine = Arc::new(AuthoritativeEngine::new(Arc::new(GeoEngine::new())));
    let cfg = DnsServerConfig {
        udp_addrs: vec![SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0)],
        tcp_addrs: vec![SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0)],
        admin_addr: Some(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0)),
        ..DnsServerConfig::default()
    };
    let handle = DnsServer::new(engine, cfg).start().await.unwrap();
    let admin = handle.admin_addr().unwrap();
    let tcp_addr = handle.tcp_addrs()[0];

    let stream = TcpStream::connect(admin).await.unwrap();
    let (mut sender, conn) = http1::handshake(TokioIo::new(stream)).await.unwrap();
    tokio::spawn(async move {
        let _ = conn.await;
    });

    let post_req = Request::builder()
        .method(Method::POST)
        .uri("/obs/dns-sess-1")
        .body(Full::new(Bytes::new()))
        .unwrap();
    let resp = sender.send_request(post_req).await.unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let body = resp.into_body().collect().await.unwrap().to_bytes();
    let s0: ObservationSessionSnapshot = serde_json::from_slice(&body).unwrap();
    assert_eq!(s0.session_id, "dns-sess-1");
    assert_eq!(s0.pid, std::process::id());
    assert_ne!(s0.boot_id, "");
    assert_eq!(
        s0.metrics
            .iter()
            .find(|m| m.name == "active_connections")
            .unwrap()
            .baseline_val,
        0
    );

    // Trigger a transient TCP DNS connection + query spike BETWEEN /obs/ polls, then close TCP
    {
        let mut dns_tcp = TcpStream::connect(tcp_addr).await.unwrap();
        let query = DnsMessage::new_query(
            1234,
            DnsQuestion::new(
                DnsName::from_str("www.example.com.").unwrap(),
                RecordType::A,
            ),
        );
        let wire = encode_message(&query, 1232).unwrap();
        let framed = encode_tcp_frame(&wire).unwrap();
        dns_tcp.write_all(&framed).await.unwrap();
        let mut len_buf = [0u8; 2];
        dns_tcp.read_exact(&mut len_buf).await.unwrap();
        let resp_len = usize::from(u16::from_be_bytes(len_buf));
        let mut resp_buf = vec![0u8; resp_len];
        dns_tcp.read_exact(&mut resp_buf).await.unwrap();
    }
    for _ in 0..40 {
        if handle.metrics().total_active_connections() == 0 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    assert_eq!(handle.metrics().total_active_connections(), 0);

    let get_req = Request::builder()
        .method(Method::GET)
        .uri("/obs/dns-sess-1")
        .body(Full::new(Bytes::new()))
        .unwrap();
    let resp2 = sender.send_request(get_req).await.unwrap();
    assert_eq!(resp2.status(), StatusCode::OK);
    let body2 = resp2.into_body().collect().await.unwrap().to_bytes();
    let s1: ObservationSessionSnapshot = serde_json::from_slice(&body2).unwrap();
    assert!(s1.sample_ns >= s0.start_ns);
    let conn_m = s1
        .metrics
        .iter()
        .find(|m| m.name == "active_connections")
        .unwrap();
    assert_eq!(conn_m.baseline_val, 0);
    assert_eq!(conn_m.current_val, 0);
    assert!(conn_m.peak_val >= 1);
    let q_m = s1
        .metrics
        .iter()
        .find(|m| m.name == "queries_total")
        .unwrap();
    assert!(q_m.peak_val > q_m.baseline_val);

    let del_req = Request::builder()
        .method(Method::DELETE)
        .uri("/obs/dns-sess-1")
        .body(Full::new(Bytes::new()))
        .unwrap();
    let resp3 = sender.send_request(del_req).await.unwrap();
    assert_eq!(resp3.status(), StatusCode::OK);

    let _report = handle.shutdown_and_drain(Duration::from_secs(2)).await;
}
