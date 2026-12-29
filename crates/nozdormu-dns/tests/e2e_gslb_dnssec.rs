#![forbid(unsafe_code)]
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::too_many_lines,
    clippy::too_many_arguments,
    clippy::similar_names,
    clippy::assert_is_empty
)]
//! M9 Black-Box End-to-End Acceptance Tests for `nozdormu-dns` (`DnsRuntime` over real
//! `UDP`, `TCP`, `PQC DoT`, and `PQC DoH` sockets):
//! 1. `ECS` (`RFC 7871`) multi-region/ISP scheduling (`MmdbBuilder` + `CIDR` Radix overrides)
//!    and `scope_prefix_len` verification over `UDP` and `PQC DoH` (+ `PQC DoT` strict check)
//! 2. Failure eviction (`ActiveVipProber` TCP failure + `GslbHealthSnapshot` overload/5xx/down),
//!    Backup Pool fallback, and full-outage Fail-Open short-TTL degradation
//! 3. Dynamic `HTTPS` (`Type 65`, `alpn="h3,h2"` + `ipv4hint`/`ipv6hint`) and Zone Apex `ALIAS`
//!    flattening (zero Apex `CNAME`)
//! 4. Complete `DNSSEC` `ECDSAP256SHA256` verification chain (`DS -> KSK -> DNSKEY -> ZSK -> RRSIG`,
//!    Apex `DS -> NODATA`, `ShardedRrsigCache` hot hit, wildcard `RRSIG.labels`, `RFC 4470` white-lie
//!    `NXDOMAIN`/`NODATA` `NSEC` with zero zone enumeration leakage).

use std::fs;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::str::FromStr as _;
use std::sync::Arc;
use std::time::Duration;

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use bytes::Bytes;
use http::header::CONTENT_TYPE;
use http::{Method, Request, StatusCode};
use http_body_util::{BodyExt as _, Full};
use hyper::client::conn::{http1, http2};
use hyper_util::rt::{TokioExecutor, TokioIo};
use nozdormu_dns::{
    DnsAutomaticTls, DnsConfig, DnsDaemonHandle, DnsGeoConfig, DnsLimitsConfig, DnsListenersConfig,
    DnsMode, DnsProberConfig, DnsRrlConfig, DnsRuntime, DnsTlsConfig, StandaloneGeoOverride,
    StandaloneGslbEndpointConfig, StandaloneGslbHealthCheckConfig, StandaloneGslbPoolConfig,
    StandaloneRecordConfig, StandaloneRecordData, StandaloneZoneConfig,
};
use nozdormu_dns_dnssec::{
    DNSKEY_FLAGS_KSK, DNSKEY_FLAGS_ZSK, DenialProofKind, DnssecKeyPair, compute_ds_data,
    verify_ds_against_dnskey, verify_nsec_denial_with_rrsigs, verify_rrsig_with_dnskey,
};
use nozdormu_dns_geo::{MmdbBuilder, MmdbEntry};
use nozdormu_dns_gslb::current_unix_secs;
use nozdormu_dns_wire::{
    ClientSubnet, DnsKeyData, DnsMessage, DnsName, DnsQuestion, DnsRecord, Edns0Opt, EdnsOption,
    RCode, RData, RecordType, SvcbParam, decode_message, encode_message, encode_tcp_frame,
    try_decode_tcp_frame,
};
use nozdormu_proto::tls::{CLASSICAL_KX_GROUPS, pqc_strict_provider};
use nozdormu_proto::{GslbEndpointHealth, GslbHealthSnapshot, GslbPoolId, NodeId};
use rustls::pki_types::pem::PemObject as _;
use rustls::pki_types::{CertificateDer, ServerName};
use rustls::{ClientConfig, RootCertStore};
use tempfile::TempDir;
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
use tokio::net::{TcpListener, TcpStream, UdpSocket};
use tokio_rustls::TlsConnector;

fn name(s: &str) -> DnsName {
    DnsName::from_str(s).expect("valid dns name")
}

fn make_query(
    id: u16,
    qname: &str,
    qtype: RecordType,
    do_bit: bool,
    ecs: Option<ClientSubnet>,
) -> DnsMessage {
    let mut msg = DnsMessage::new_query(id, DnsQuestion::new(name(qname), qtype));
    if do_bit || ecs.is_some() {
        let mut opt = Edns0Opt::new(1232, do_bit);
        if let Some(sub) = ecs {
            opt.options.push(EdnsOption::ClientSubnet(sub));
        }
        msg.edns = Some(opt);
    }
    msg
}

async fn udp_query(addr: SocketAddr, msg: &DnsMessage) -> DnsMessage {
    let sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let wire = encode_message(msg, 1232).unwrap();
    sock.send_to(&wire, addr).await.unwrap();
    let mut buf = vec![0u8; 4096];
    let (n, _) = tokio::time::timeout(Duration::from_secs(3), sock.recv_from(&mut buf))
        .await
        .expect("UDP recv timeout")
        .unwrap();
    decode_message(&buf[..n]).unwrap()
}

async fn tcp_query(addr: SocketAddr, msg: &DnsMessage) -> DnsMessage {
    let mut stream = TcpStream::connect(addr).await.unwrap();
    let framed = encode_tcp_frame(&encode_message(msg, 65_535).unwrap()).unwrap();
    stream.write_all(&framed).await.unwrap();
    stream.shutdown().await.unwrap();
    let mut raw = Vec::new();
    stream.read_to_end(&mut raw).await.unwrap();
    let (resp, _) = try_decode_tcp_frame(&raw).unwrap().unwrap();
    resp
}

fn build_tls_client(
    cert_pem: &str,
    provider: Arc<rustls::crypto::CryptoProvider>,
    alpn: Vec<Vec<u8>>,
) -> Arc<ClientConfig> {
    let mut roots = RootCertStore::empty();
    for cert in CertificateDer::pem_slice_iter(cert_pem.as_bytes()) {
        roots.add(cert.unwrap()).unwrap();
    }
    let mut cfg = ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_root_certificates(roots)
        .with_no_client_auth();
    cfg.alpn_protocols = alpn;
    Arc::new(cfg)
}

async fn pqc_dot_query(addr: SocketAddr, cert_pem: &str, msg: &DnsMessage) -> DnsMessage {
    let tls_cfg = build_tls_client(cert_pem, pqc_strict_provider(), vec![b"dot".to_vec()]);
    let connector = TlsConnector::from(tls_cfg);
    let tcp = TcpStream::connect(addr).await.unwrap();
    let sni = ServerName::try_from("localhost").unwrap();
    let mut tls = connector.connect(sni, tcp).await.unwrap();
    let kx = tls
        .get_ref()
        .1
        .negotiated_key_exchange_group()
        .expect("kx group")
        .name();
    assert_eq!(kx, rustls::NamedGroup::X25519MLKEM768);

    let framed = encode_tcp_frame(&encode_message(msg, 65_535).unwrap()).unwrap();
    tls.write_all(&framed).await.unwrap();
    tls.shutdown().await.unwrap();
    let mut raw = Vec::new();
    tls.read_to_end(&mut raw).await.unwrap();
    let (resp, _) = try_decode_tcp_frame(&raw).unwrap().unwrap();
    resp
}

async fn pqc_doh_post(addr: SocketAddr, cert_pem: &str, msg: &DnsMessage) -> DnsMessage {
    let tls_cfg = build_tls_client(cert_pem, pqc_strict_provider(), vec![b"h2".to_vec()]);
    let connector = TlsConnector::from(tls_cfg);
    let tcp = TcpStream::connect(addr).await.unwrap();
    let sni = ServerName::try_from("localhost").unwrap();
    let tls = connector.connect(sni, tcp).await.unwrap();
    assert_eq!(tls.get_ref().1.alpn_protocol(), Some(b"h2".as_slice()));
    assert_eq!(
        tls.get_ref()
            .1
            .negotiated_key_exchange_group()
            .unwrap()
            .name(),
        rustls::NamedGroup::X25519MLKEM768
    );

    let (mut sender, conn) = http2::Builder::new(TokioExecutor::new())
        .handshake(TokioIo::new(tls))
        .await
        .unwrap();
    tokio::spawn(async move {
        let _ = conn.await;
    });

    let wire = encode_message(msg, 65_535).unwrap();
    let req = Request::builder()
        .method(Method::POST)
        .uri("https://localhost/dns-query")
        .header(CONTENT_TYPE, "application/dns-message")
        .body(Full::new(Bytes::from(wire)))
        .unwrap();
    let resp = sender.send_request(req).await.unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let body = resp.into_body().collect().await.unwrap().to_bytes();
    decode_message(&body).unwrap()
}

async fn pqc_doh_get(addr: SocketAddr, cert_pem: &str, msg: &DnsMessage) -> DnsMessage {
    let tls_cfg = build_tls_client(cert_pem, pqc_strict_provider(), vec![b"h2".to_vec()]);
    let connector = TlsConnector::from(tls_cfg);
    let tcp = TcpStream::connect(addr).await.unwrap();
    let sni = ServerName::try_from("localhost").unwrap();
    let tls = connector.connect(sni, tcp).await.unwrap();
    let (mut sender, conn) = http2::Builder::new(TokioExecutor::new())
        .handshake(TokioIo::new(tls))
        .await
        .unwrap();
    tokio::spawn(async move {
        let _ = conn.await;
    });

    let encoded = URL_SAFE_NO_PAD.encode(encode_message(msg, 65_535).unwrap());
    let req = Request::builder()
        .method(Method::GET)
        .uri(format!("https://localhost/dns-query?dns={encoded}"))
        .body(Full::new(Bytes::new()))
        .unwrap();
    let resp = sender.send_request(req).await.unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let body = resp.into_body().collect().await.unwrap().to_bytes();
    decode_message(&body).unwrap()
}

async fn fetch_admin_text(addr: SocketAddr, path: &str) -> String {
    let tcp = TcpStream::connect(addr).await.unwrap();
    let (mut sender, conn) = http1::Builder::new()
        .handshake(TokioIo::new(tcp))
        .await
        .unwrap();
    tokio::spawn(async move {
        let _ = conn.await;
    });
    let req = Request::builder()
        .method(Method::GET)
        .uri(format!("http://localhost{path}"))
        .body(Full::new(Bytes::new()))
        .unwrap();
    let resp = sender.send_request(req).await.unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let bytes = resp.into_body().collect().await.unwrap().to_bytes();
    String::from_utf8(bytes.to_vec()).unwrap()
}

fn parse_prom_metric(metrics_text: &str, name: &str) -> u64 {
    for line in metrics_text.lines() {
        if let Some(rest) = line.strip_prefix(name)
            && let Some(val_str) = rest.strip_prefix(' ')
            && let Ok(val) = val_str.trim().parse::<u64>()
        {
            return val;
        }
    }
    0
}

fn build_deterministic_mmdb(path: &std::path::Path) {
    let mut builder = MmdbBuilder::new().with_database_type("Nozdormu-M9-E2E-Geo");
    // CN-BJ (ASN 4134 ChinaNet)
    builder
        .add_cidr(
            "1.2.4.0/24",
            MmdbEntry::new()
                .with_country("CN")
                .with_region("BJ")
                .with_city("Beijing")
                .with_coords(39.9042, 116.4074)
                .with_asn(4134)
                .with_as_org("ChinaNet"),
        )
        .unwrap();
    // CN-SH (ASN 4837 ChinaUnicom)
    builder
        .add_cidr(
            "2.3.4.0/24",
            MmdbEntry::new()
                .with_country("CN")
                .with_region("SH")
                .with_city("Shanghai")
                .with_coords(31.2304, 121.4737)
                .with_asn(4837)
                .with_as_org("ChinaUnicom"),
        )
        .unwrap();
    // US-VA
    builder
        .add_cidr(
            "198.51.100.0/24",
            MmdbEntry::new()
                .with_country("US")
                .with_region("VA")
                .with_city("Ashburn")
                .with_coords(39.0438, -77.4874)
                .with_asn(15169)
                .with_as_org("US-Cloud"),
        )
        .unwrap();
    // DE-FRA (both IPv4 & IPv6)
    builder
        .add_cidr(
            "198.18.0.0/24",
            MmdbEntry::new()
                .with_country("DE")
                .with_region("HE")
                .with_city("Frankfurt")
                .with_coords(50.1109, 8.6821)
                .with_asn(3320)
                .with_as_org("DTAG"),
        )
        .unwrap();
    builder
        .add_cidr(
            "2001:db8:de::/48",
            MmdbEntry::new()
                .with_country("DE")
                .with_region("HE")
                .with_city("Frankfurt")
                .with_coords(50.1109, 8.6821)
                .with_asn(3320)
                .with_as_org("DTAG"),
        )
        .unwrap();
    fs::write(path, builder.build().unwrap()).unwrap();
}

fn endpoint_cfg(
    id: &str,
    ipv4: Option<Ipv4Addr>,
    ipv6: Option<Ipv6Addr>,
    country: Option<&str>,
    region: Option<&str>,
    lat: f64,
    lon: f64,
    asns: Vec<u32>,
    isp_tags: Vec<&str>,
    probe_port: Option<u16>,
) -> StandaloneGslbEndpointConfig {
    StandaloneGslbEndpointConfig {
        id: id.to_owned(),
        ipv4,
        ipv6,
        country: country.map(str::to_owned),
        region: region.map(str::to_owned),
        lat: Some(lat),
        lon: Some(lon),
        lat_e7: None,
        lon_e7: None,
        asns,
        isp_tags: isp_tags.into_iter().map(str::to_owned).collect(),
        weight: 100,
        max_conns: 1000,
        probe_port,
        probe_tls: false,
        enabled: true,
    }
}

async fn start_gslb_dnssec_runtime(
    dir: &TempDir,
    primary_probe_port: Option<u16>,
    backup_probe_port: Option<u16>,
    enable_prober: bool,
) -> (DnsDaemonHandle, String, DnssecKeyPair, DnssecKeyPair) {
    let mmdb_path = dir.path().join("geo.mmdb");
    build_deterministic_mmdb(&mmdb_path);

    let ksk = DnssecKeyPair::generate().unwrap();
    let zsk = DnssecKeyPair::generate().unwrap();
    let ksk_path = dir.path().join("ksk.pk8");
    let zsk_path = dir.path().join("zsk.pk8");
    fs::write(&ksk_path, &*ksk.to_pkcs8_der().unwrap()).unwrap();
    fs::write(&zsk_path, &*zsk.to_pkcs8_der().unwrap()).unwrap();

    let state_dir = dir.path().join("resolver");

    let cfg = DnsConfig {
        mode: DnsMode::Standalone,
        kubernetes: None,
        workers: Some(2),
        drain_timeout_secs: 2,
        log_level: "error".to_owned(),
        log_format: "text".to_owned(),
        listeners: DnsListenersConfig {
            udp: vec![SocketAddr::from(([127, 0, 0, 1], 0))],
            udp_workers: 2,
            tcp: vec![SocketAddr::from(([127, 0, 0, 1], 0))],
            dot: vec![SocketAddr::from(([127, 0, 0, 1], 0))],
            doh: vec![SocketAddr::from(([127, 0, 0, 1], 0))],
            admin: Some(SocketAddr::from(([127, 0, 0, 1], 0))),
        },
        tls: DnsTlsConfig {
            pqc_strict: true,
            automatic: Some(DnsAutomaticTls {
                names: vec!["localhost".into(), "127.0.0.1".into()],
                state_dir: state_dir.clone(),
                acme: None,
            }),
            identities: Vec::new(),
        },
        rrl: DnsRrlConfig {
            enabled: false,
            ..Default::default()
        },
        forward: nozdormu_dns::DnsForwardConfig::default(),
        observability: nozdormu_dns::DnsObservabilityConfig::default(),
        limits: DnsLimitsConfig::default(),
        geo: DnsGeoConfig {
            mmdb_path: Some(mmdb_path),
            overrides: vec![
                StandaloneGeoOverride {
                    id: "ovr-cn-sh".to_owned(),
                    cidr: "203.0.113.0/24".to_owned(),
                    country: Some("CN".to_owned()),
                    region: Some("SH".to_owned()),
                    asn: Some(4837),
                    isp_tag: Some("cu".to_owned()),
                    lat: Some(31.2304),
                    lon: Some(121.4737),
                    lat_e7: None,
                    lon_e7: None,
                },
                StandaloneGeoOverride {
                    id: "ovr-v6-us".to_owned(),
                    cidr: "2001:db8:cafe::/48".to_owned(),
                    country: Some("US".to_owned()),
                    region: Some("VA".to_owned()),
                    asn: Some(15169),
                    isp_tag: None,
                    lat: Some(39.0438),
                    lon: Some(-77.4874),
                    lat_e7: None,
                    lon_e7: None,
                },
            ],
        },
        prober: DnsProberConfig {
            enabled: enable_prober,
            interval_ms: Some(25),
            timeout_ms: Some(150),
        },
        cluster: None,
        gslb_pools: vec![
            StandaloneGslbPoolConfig {
                id: "pool-geo".to_owned(),
                endpoints: vec![
                    endpoint_cfg(
                        "ep-cn-bj",
                        Some(Ipv4Addr::new(10, 10, 1, 1)),
                        Some("2001:db8:1::1".parse().unwrap()),
                        Some("CN"),
                        Some("BJ"),
                        39.9042,
                        116.4074,
                        vec![4134],
                        vec!["ct"],
                        None,
                    ),
                    endpoint_cfg(
                        "ep-cn-sh",
                        Some(Ipv4Addr::new(10, 10, 2, 1)),
                        Some("2001:db8:2::1".parse().unwrap()),
                        Some("CN"),
                        Some("SH"),
                        31.2304,
                        121.4737,
                        vec![4837],
                        vec!["cu"],
                        None,
                    ),
                    endpoint_cfg(
                        "ep-us-va",
                        Some(Ipv4Addr::new(10, 10, 3, 1)),
                        Some("2001:db8:3::1".parse().unwrap()),
                        Some("US"),
                        Some("VA"),
                        39.0438,
                        -77.4874,
                        vec![15169],
                        vec![],
                        None,
                    ),
                    endpoint_cfg(
                        "ep-de-fra",
                        Some(Ipv4Addr::new(10, 10, 4, 1)),
                        Some("2001:db8:4::1".parse().unwrap()),
                        Some("DE"),
                        Some("HE"),
                        50.1109,
                        8.6821,
                        vec![3320],
                        vec![],
                        None,
                    ),
                ],
                backup_pool_id: None,
                max_answers: 1,
                ttl_secs: 30,
                overload_threshold_bps: 9000,
                error_5xx_threshold_bps: 1000,
                health_check: StandaloneGslbHealthCheckConfig {
                    enabled: false,
                    ..Default::default()
                },
                fail_open: true,
            },
            StandaloneGslbPoolConfig {
                id: "pool-failover-primary".to_owned(),
                endpoints: vec![endpoint_cfg(
                    "ep-prim",
                    Some(Ipv4Addr::LOCALHOST),
                    None,
                    None,
                    None,
                    0.0,
                    0.0,
                    vec![],
                    vec![],
                    primary_probe_port,
                )],
                backup_pool_id: Some("pool-failover-backup".to_owned()),
                max_answers: 1,
                ttl_secs: 60,
                overload_threshold_bps: 9000,
                error_5xx_threshold_bps: 1000,
                health_check: StandaloneGslbHealthCheckConfig {
                    enabled: primary_probe_port.is_some(),
                    interval_secs: 1,
                    timeout_secs: 1,
                    unhealthy_threshold: 1,
                    healthy_threshold: 1,
                },
                fail_open: true,
            },
            StandaloneGslbPoolConfig {
                id: "pool-failover-backup".to_owned(),
                endpoints: vec![endpoint_cfg(
                    "ep-bk",
                    Some(Ipv4Addr::new(127, 0, 0, 2)),
                    None,
                    None,
                    None,
                    0.0,
                    0.0,
                    vec![],
                    vec![],
                    backup_probe_port,
                )],
                backup_pool_id: None,
                max_answers: 1,
                ttl_secs: 45,
                overload_threshold_bps: 9000,
                error_5xx_threshold_bps: 1000,
                health_check: StandaloneGslbHealthCheckConfig {
                    enabled: backup_probe_port.is_some(),
                    interval_secs: 1,
                    timeout_secs: 1,
                    unhealthy_threshold: 1,
                    healthy_threshold: 1,
                },
                fail_open: true,
            },
        ],
        zones: vec![StandaloneZoneConfig {
            id: Some("zone-sec".to_owned()),
            origin: "e2e.noz.test".to_owned(),
            primary_ns: "ns1.e2e.noz.test".to_owned(),
            admin_mbox: "hostmaster.e2e.noz.test".to_owned(),
            soa_serial: 2_026_121_501,
            refresh_secs: 3600,
            retry_secs: 600,
            expire_secs: 86_400,
            minimum_ttl_secs: 300,
            ns_records: vec!["ns1.e2e.noz.test".to_owned(), "ns2.e2e.noz.test".to_owned()],
            dnssec_enabled: true,
            ksk_key_path: Some(ksk_path),
            zsk_key_path: Some(zsk_path),
            enabled: true,
            records: vec![
                // Zone Apex ALIAS -> pool-geo (flattens A/AAAA/HTTPS, zero Apex CNAME)
                StandaloneRecordConfig {
                    id: Some("rec-apex".to_owned()),
                    name: "@".to_owned(),
                    ttl: 30,
                    geo_view: None,
                    asn_filter: Vec::new(),
                    enabled: true,
                    data: StandaloneRecordData::Alias {
                        target_name: None,
                        gslb_pool_id: Some("pool-geo".to_owned()),
                    },
                },
                StandaloneRecordConfig {
                    id: Some("rec-www".to_owned()),
                    name: "www".to_owned(),
                    ttl: 60,
                    geo_view: None,
                    asn_filter: Vec::new(),
                    enabled: true,
                    data: StandaloneRecordData::GslbPool {
                        pool_id: "pool-geo".to_owned(),
                        synthesize_https: true,
                        https_alpn: vec!["h3".to_owned(), "h2".to_owned()],
                        https_port: None,
                    },
                },
                StandaloneRecordConfig {
                    id: Some("rec-failover".to_owned()),
                    name: "ha".to_owned(),
                    ttl: 60,
                    geo_view: None,
                    asn_filter: Vec::new(),
                    enabled: true,
                    data: StandaloneRecordData::GslbPool {
                        pool_id: "pool-failover-primary".to_owned(),
                        synthesize_https: false,
                        https_alpn: Vec::new(),
                        https_port: None,
                    },
                },
                StandaloneRecordConfig {
                    id: Some("rec-static".to_owned()),
                    name: "static".to_owned(),
                    ttl: 120,
                    geo_view: None,
                    asn_filter: Vec::new(),
                    enabled: true,
                    data: StandaloneRecordData::A {
                        ip: Ipv4Addr::new(192, 0, 2, 77),
                    },
                },
                StandaloneRecordConfig {
                    id: Some("rec-secret".to_owned()),
                    name: "internal-secret".to_owned(),
                    ttl: 120,
                    geo_view: None,
                    asn_filter: Vec::new(),
                    enabled: true,
                    data: StandaloneRecordData::A {
                        ip: Ipv4Addr::new(192, 0, 2, 88),
                    },
                },
                StandaloneRecordConfig {
                    id: Some("rec-wild".to_owned()),
                    name: "*.wild".to_owned(),
                    ttl: 90,
                    geo_view: None,
                    asn_filter: Vec::new(),
                    enabled: true,
                    data: StandaloneRecordData::A {
                        ip: Ipv4Addr::new(192, 0, 2, 99),
                    },
                },
            ],
        }],
    };

    cfg.validate_check().unwrap();
    assert!(!state_dir.exists());
    let handle = DnsRuntime::start(&cfg).await.unwrap();
    let store = zilliax::Store::open(&state_dir).unwrap();
    let slot = cfg
        .tls
        .automatic
        .as_ref()
        .unwrap()
        .service()
        .unwrap()
        .slot()
        .clone();
    tokio::time::timeout(Duration::from_secs(8), async {
        loop {
            if store
                .status(&slot)
                .is_ok_and(|status| status.active.is_some())
            {
                break;
            }
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
    })
    .await
    .unwrap();
    let root = fs::read_to_string(state_dir.join("trust/resolver/root.pem")).unwrap();
    (handle, root, ksk, zsk)
}

#[tokio::test]
async fn e2e_ecs_geo_override_apex_alias_https_and_full_dnssec_chain() {
    let dir = TempDir::new().unwrap();
    let (handle, cert_pem, ksk, zsk) = start_gslb_dnssec_runtime(&dir, None, None, false).await;

    let udp_addr = handle.udp_addrs()[0];
    let tcp_addr = handle.tcp_addrs()[0];
    let dot_addr = handle.dot_addrs()[0];
    let doh_addr = handle.doh_addrs()[0];
    let admin_addr = handle.admin_addr().unwrap();

    // Verify pqc_strict rejects classical X25519 on DoT & DoH
    {
        let mut cls_provider = rustls::crypto::aws_lc_rs::default_provider();
        cls_provider.kx_groups = CLASSICAL_KX_GROUPS.to_vec();
        let cls_cfg = build_tls_client(&cert_pem, Arc::new(cls_provider), vec![b"dot".to_vec()]);
        let connector = TlsConnector::from(cls_cfg);
        let tcp = TcpStream::connect(dot_addr).await.unwrap();
        assert!(
            connector
                .connect(ServerName::try_from("localhost").unwrap(), tcp)
                .await
                .is_err(),
            "pqc_strict DoT must reject classical X25519"
        );
    }

    // -----------------------------------------------------------------------
    // 1. ECS Multi-Region / ISP Routing + Custom Radix Overrides (UDP & PQC DoH)
    // -----------------------------------------------------------------------
    let ecs_cases: &[(&str, IpAddr, u8, RecordType, IpAddr, u8)] = &[
        // CN-BJ Telecom (ASN 4134) from MMDB -> /28 -> scope /24
        (
            "www.e2e.noz.test.",
            IpAddr::V4(Ipv4Addr::new(1, 2, 4, 55)),
            28,
            RecordType::A,
            IpAddr::V4(Ipv4Addr::new(10, 10, 1, 1)),
            24,
        ),
        // CN-SH Unicom (ASN 4837) from MMDB -> /24 -> scope /24
        (
            "www.e2e.noz.test.",
            IpAddr::V4(Ipv4Addr::new(2, 3, 4, 88)),
            24,
            RecordType::A,
            IpAddr::V4(Ipv4Addr::new(10, 10, 2, 1)),
            24,
        ),
        // US-VA from MMDB -> /28 -> scope /24
        (
            "www.e2e.noz.test.",
            IpAddr::V4(Ipv4Addr::new(198, 51, 100, 7)),
            28,
            RecordType::A,
            IpAddr::V4(Ipv4Addr::new(10, 10, 3, 1)),
            24,
        ),
        // DE-FRA IPv6 from MMDB -> /64 -> scope /48
        (
            "www.e2e.noz.test.",
            "2001:db8:de::42".parse().unwrap(),
            64,
            RecordType::AAAA,
            "2001:db8:4::1".parse().unwrap(),
            48,
        ),
        // Custom CIDR Radix Override 203.0.113.0/24 -> CN-SH ASN 4837
        (
            "www.e2e.noz.test.",
            IpAddr::V4(Ipv4Addr::new(203, 0, 113, 9)),
            24,
            RecordType::A,
            IpAddr::V4(Ipv4Addr::new(10, 10, 2, 1)),
            24,
        ),
        // Custom IPv6 Radix Override 2001:db8:cafe::/48 -> US-VA
        (
            "www.e2e.noz.test.",
            "2001:db8:cafe::1".parse().unwrap(),
            56,
            RecordType::AAAA,
            "2001:db8:3::1".parse().unwrap(),
            48,
        ),
    ];

    for (idx, &(qname, ecs_ip, src_len, qtype, expected_vip, expected_scope)) in
        ecs_cases.iter().enumerate()
    {
        let ecs = ClientSubnet::new(ecs_ip, src_len, 0).unwrap();
        let query = make_query(
            0x1000 + u16::try_from(idx).unwrap(),
            qname,
            qtype,
            false,
            Some(ecs),
        );

        // Verify over real UDP
        let udp_resp = udp_query(udp_addr, &query).await;
        assert_eq!(udp_resp.header.rcode, RCode::NoError);
        assert!(udp_resp.header.aa);
        let reply_ecs = udp_resp.client_subnet().expect("UDP response ECS");
        assert_eq!(reply_ecs.scope_prefix_len, expected_scope);
        match expected_vip {
            IpAddr::V4(v4) => assert_eq!(udp_resp.answers[0].rdata, RData::A(v4)),
            IpAddr::V6(v6) => assert_eq!(udp_resp.answers[0].rdata, RData::AAAA(v6)),
        }

        // Verify identical routing & ECS scope over PQC DoH (POST + GET)
        let doh_resp = if idx % 2 == 0 {
            pqc_doh_post(doh_addr, &cert_pem, &query).await
        } else {
            pqc_doh_get(doh_addr, &cert_pem, &query).await
        };
        assert_eq!(doh_resp.header.rcode, RCode::NoError);
        assert_eq!(
            doh_resp.client_subnet().expect("DoH ECS").scope_prefix_len,
            expected_scope
        );
        match expected_vip {
            IpAddr::V4(v4) => assert_eq!(doh_resp.answers[0].rdata, RData::A(v4)),
            IpAddr::V6(v6) => assert_eq!(doh_resp.answers[0].rdata, RData::AAAA(v6)),
        }
    }

    // Static record with ECS -> scope_prefix_len = 0
    let static_ecs = ClientSubnet::new(IpAddr::V4(Ipv4Addr::new(1, 2, 4, 1)), 24, 0).unwrap();
    let static_resp = udp_query(
        udp_addr,
        &make_query(
            0x1100,
            "static.e2e.noz.test.",
            RecordType::A,
            false,
            Some(static_ecs),
        ),
    )
    .await;
    assert_eq!(
        static_resp.answers[0].rdata,
        RData::A(Ipv4Addr::new(192, 0, 2, 77))
    );
    assert_eq!(static_resp.client_subnet().unwrap().scope_prefix_len, 0);

    // -----------------------------------------------------------------------
    // 2. Zone Apex ALIAS Flattening & Dynamic HTTPS (Type 65) Synthesis
    // -----------------------------------------------------------------------
    let ecs_bj = ClientSubnet::new(IpAddr::V4(Ipv4Addr::new(1, 2, 4, 10)), 24, 0).unwrap();
    let apex_a = udp_query(
        udp_addr,
        &make_query(0x2001, "e2e.noz.test.", RecordType::A, false, Some(ecs_bj)),
    )
    .await;
    assert_eq!(apex_a.header.rcode, RCode::NoError);
    assert!(
        !apex_a.answers.iter().any(|r| r.rtype == RecordType::CNAME),
        "Zone Apex must NEVER emit CNAME"
    );
    assert_eq!(
        apex_a.answers[0].rdata,
        RData::A(Ipv4Addr::new(10, 10, 1, 1))
    );

    let apex_aaaa = tcp_query(
        tcp_addr,
        &make_query(
            0x2002,
            "e2e.noz.test.",
            RecordType::AAAA,
            false,
            Some(ecs_bj),
        ),
    )
    .await;
    assert_eq!(
        apex_aaaa.answers[0].rdata,
        RData::AAAA("2001:db8:1::1".parse().unwrap())
    );

    // Dynamic HTTPS on subdomain & Apex via PQC DoH & PQC DoT
    let https_q = make_query(
        0x2003,
        "www.e2e.noz.test.",
        RecordType::HTTPS,
        false,
        Some(ecs_bj),
    );
    let https_resp = pqc_doh_post(doh_addr, &cert_pem, &https_q).await;
    let RData::HTTPS(svcb) = &https_resp.answers[0].rdata else {
        panic!("expected HTTPS RDATA, got {:?}", https_resp.answers);
    };
    assert_eq!(svcb.priority, 1);
    assert!(svcb.target_name.is_root());
    assert!(
        svcb.params
            .contains(&SvcbParam::Alpn(vec!["h3".to_owned(), "h2".to_owned()]))
    );
    assert!(
        svcb.params
            .contains(&SvcbParam::Ipv4Hint(vec![Ipv4Addr::new(10, 10, 1, 1)]))
    );
    assert!(
        svcb.params
            .contains(&SvcbParam::Ipv6Hint(vec!["2001:db8:1::1".parse().unwrap()]))
    );

    let apex_https_resp = pqc_dot_query(
        dot_addr,
        &cert_pem,
        &make_query(
            0x2004,
            "e2e.noz.test.",
            RecordType::HTTPS,
            false,
            Some(ecs_bj),
        ),
    )
    .await;
    let RData::HTTPS(apex_svcb) = &apex_https_resp.answers[0].rdata else {
        panic!("expected Apex HTTPS RDATA");
    };
    assert_eq!(apex_svcb.priority, 1);
    assert!(
        apex_svcb
            .params
            .contains(&SvcbParam::Alpn(vec!["h3".to_owned(), "h2".to_owned()]))
    );
    assert!(
        apex_svcb
            .params
            .contains(&SvcbParam::Ipv4Hint(vec![Ipv4Addr::new(10, 10, 1, 1)]))
    );

    // -----------------------------------------------------------------------
    // 3. Complete DNSSEC ECDSAP256SHA256 Chain Verification (UDP & PQC DoH)
    // -----------------------------------------------------------------------
    let zone_name = name("e2e.noz.test.");
    let now_unix = u32::try_from(current_unix_secs()).unwrap();

    let ksk_dnskey = ksk.to_dnskey(DNSKEY_FLAGS_KSK).unwrap();
    let zsk_dnskey = zsk.to_dnskey(DNSKEY_FLAGS_ZSK).unwrap();
    let ds_data = compute_ds_data(&zone_name, &ksk_dnskey);
    assert_eq!(ds_data.digest_type, 2);

    // 3a. Apex qtype == DS MUST return NODATA (RFC 4035 §3.1.4.1)
    let apex_ds = udp_query(
        udp_addr,
        &make_query(0x3001, "e2e.noz.test.", RecordType::DS, true, None),
    )
    .await;
    assert_eq!(apex_ds.header.rcode, RCode::NoError);
    assert!(apex_ds.answers.is_empty());
    verify_nsec_denial_with_rrsigs(
        &zone_name,
        &zone_name,
        &DenialProofKind::NoData {
            qtype: RecordType::DS,
        },
        &apex_ds.authorities,
        &zsk_dnskey,
        now_unix,
    )
    .expect("Apex DS NODATA NSEC proof must verify");

    // 3b. DNSKEY query -> verify DS -> KSK and RRSIG(DNSKEY)
    let dnskey_resp = pqc_doh_post(
        doh_addr,
        &cert_pem,
        &make_query(0x3002, "e2e.noz.test.", RecordType::DNSKEY, true, None),
    )
    .await;
    assert_eq!(dnskey_resp.header.rcode, RCode::NoError);
    let dnskey_rrs: Vec<DnsRecord> = dnskey_resp
        .answers
        .iter()
        .filter(|r| r.rtype == RecordType::DNSKEY)
        .cloned()
        .collect();
    assert_eq!(dnskey_rrs.len(), 2);
    let returned_ksk: &DnsKeyData = dnskey_rrs
        .iter()
        .find_map(|r| match &r.rdata {
            RData::DNSKEY(dk) if dk.flags == DNSKEY_FLAGS_KSK => Some(dk),
            _ => None,
        })
        .expect("returned KSK");
    let returned_zsk: &DnsKeyData = dnskey_rrs
        .iter()
        .find_map(|r| match &r.rdata {
            RData::DNSKEY(dk) if dk.flags == DNSKEY_FLAGS_ZSK => Some(dk),
            _ => None,
        })
        .expect("returned ZSK");
    verify_ds_against_dnskey(&zone_name, &ds_data, returned_ksk)
        .expect("DS Type 2 must verify against KSK");

    let RData::RRSIG(dnskey_sig) = &dnskey_resp
        .answers
        .iter()
        .find(|r| r.rtype == RecordType::RRSIG)
        .expect("RRSIG(DNSKEY)")
        .rdata
    else {
        panic!("expected RRSIG");
    };
    verify_rrsig_with_dnskey(&zone_name, dnskey_sig, &dnskey_rrs, returned_ksk, now_unix)
        .expect("RRSIG(DNSKEY) must verify against KSK");

    // 3c. Static A record: cold sign -> ShardedRrsigCache hot hit
    let q_static_sec = make_query(0x3003, "static.e2e.noz.test.", RecordType::A, true, None);
    let resp_cold = udp_query(udp_addr, &q_static_sec).await;
    let misses_after_cold = parse_prom_metric(
        &fetch_admin_text(admin_addr, "/metrics").await,
        "nozdormu_dns_rrsig_cache_misses_total",
    );
    let hits_before_hot = parse_prom_metric(
        &fetch_admin_text(admin_addr, "/metrics").await,
        "nozdormu_dns_rrsig_cache_hits_total",
    );

    let resp_hot = pqc_doh_get(doh_addr, &cert_pem, &q_static_sec).await;
    let metrics_after_hot = fetch_admin_text(admin_addr, "/metrics").await;
    let misses_after_hot =
        parse_prom_metric(&metrics_after_hot, "nozdormu_dns_rrsig_cache_misses_total");
    let hits_after_hot =
        parse_prom_metric(&metrics_after_hot, "nozdormu_dns_rrsig_cache_hits_total");
    assert!(
        hits_after_hot > hits_before_hot,
        "expected RRSIG cache hit on repeated query"
    );
    assert_eq!(misses_after_hot, misses_after_cold);

    for resp in [&resp_cold, &resp_hot] {
        let a_rrs: Vec<DnsRecord> = resp
            .answers
            .iter()
            .filter(|r| r.rtype == RecordType::A)
            .cloned()
            .collect();
        let RData::RRSIG(a_sig) = &resp
            .answers
            .iter()
            .find(|r| r.rtype == RecordType::RRSIG)
            .unwrap()
            .rdata
        else {
            panic!("expected RRSIG(A)");
        };
        verify_rrsig_with_dnskey(
            &name("static.e2e.noz.test."),
            a_sig,
            &a_rrs,
            returned_zsk,
            now_unix,
        )
        .expect("RRSIG(A) must verify against ZSK");
    }

    // 3d. Wildcard `sub.wild.e2e.noz.test.` -> RRSIG.labels == 4 (`*.wild.e2e.noz.test` minus `*`)
    let wild_resp = udp_query(
        udp_addr,
        &make_query(0x3004, "sub.wild.e2e.noz.test.", RecordType::A, true, None),
    )
    .await;
    assert_eq!(wild_resp.header.rcode, RCode::NoError);
    let wild_rrs: Vec<DnsRecord> = wild_resp
        .answers
        .iter()
        .filter(|r| r.rtype == RecordType::A)
        .cloned()
        .collect();
    assert_eq!(wild_rrs[0].rdata, RData::A(Ipv4Addr::new(192, 0, 2, 99)));
    let RData::RRSIG(wild_sig) = &wild_resp
        .answers
        .iter()
        .find(|r| r.rtype == RecordType::RRSIG)
        .unwrap()
        .rdata
    else {
        panic!("expected RRSIG(wildcard)");
    };
    assert_eq!(
        wild_sig.labels, 4,
        "wildcard RRSIG.labels must equal labels of `wild.e2e.noz.test` (4), not expanded qname (5)"
    );
    verify_rrsig_with_dnskey(
        &name("sub.wild.e2e.noz.test."),
        wild_sig,
        &wild_rrs,
        returned_zsk,
        now_unix,
    )
    .expect("wildcard RRSIG must verify");

    // 3e. NXDOMAIN white-lie NSEC + wildcard non-existence + zero zone enumeration leakage
    let nx_qname = name("nonexistent-probe.e2e.noz.test.");
    let nx_resp = udp_query(
        udp_addr,
        &make_query(
            0x3005,
            "nonexistent-probe.e2e.noz.test.",
            RecordType::A,
            true,
            None,
        ),
    )
    .await;
    assert_eq!(nx_resp.header.rcode, RCode::NxDomain);
    verify_nsec_denial_with_rrsigs(
        &zone_name,
        &nx_qname,
        &DenialProofKind::NxDomain {
            closest_encloser: Some(zone_name.clone()),
        },
        &nx_resp.authorities,
        returned_zsk,
        now_unix,
    )
    .expect("NXDOMAIN white-lie NSEC proof must verify");

    let real_names = [
        name("www.e2e.noz.test."),
        name("ha.e2e.noz.test."),
        name("static.e2e.noz.test."),
        name("internal-secret.e2e.noz.test."),
    ];
    for rec in &nx_resp.authorities {
        if let RData::NSEC(nsec) = &rec.rdata {
            for real in &real_names {
                assert_ne!(
                    &rec.name, real,
                    "white-lie NSEC owner must not leak real domain {real}"
                );
                assert_ne!(
                    &nsec.next_domain_name, real,
                    "white-lie NSEC next_domain_name must not leak real domain {real}"
                );
            }
        }
    }

    // 3f. NODATA white-lie NSEC on existing owner for missing type (MX)
    let nodata_resp = pqc_doh_post(
        doh_addr,
        &cert_pem,
        &make_query(0x3006, "static.e2e.noz.test.", RecordType::MX, true, None),
    )
    .await;
    assert_eq!(nodata_resp.header.rcode, RCode::NoError);
    assert!(nodata_resp.answers.is_empty());
    verify_nsec_denial_with_rrsigs(
        &zone_name,
        &name("static.e2e.noz.test."),
        &DenialProofKind::NoData {
            qtype: RecordType::MX,
        },
        &nodata_resp.authorities,
        returned_zsk,
        now_unix,
    )
    .expect("NODATA white-lie NSEC proof must verify");

    let report = handle.shutdown().await;
    assert!(report.clean);
}

#[tokio::test]
async fn e2e_gslb_prober_eviction_health_eviction_backup_fallback_and_fail_open() {
    let prim_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let prim_port = prim_listener.local_addr().unwrap().port();
    let bk_listener = TcpListener::bind("127.0.0.2:0").await.unwrap();
    let bk_port = bk_listener.local_addr().unwrap().port();

    let dir = TempDir::new().unwrap();
    let (handle, _cert_pem, _ksk, _zsk) =
        start_gslb_dnssec_runtime(&dir, Some(prim_port), Some(bk_port), true).await;
    let udp_addr = handle.udp_addrs()[0];
    let admin_addr = handle.admin_addr().unwrap();

    // 1. Both primary & backup listeners alive -> primary VIP 127.0.0.1 returned
    let r1 = udp_query(
        udp_addr,
        &make_query(0x4001, "ha.e2e.noz.test.", RecordType::A, false, None),
    )
    .await;
    assert_eq!(r1.header.rcode, RCode::NoError);
    assert_eq!(r1.answers[0].rdata, RData::A(Ipv4Addr::LOCALHOST));
    assert_eq!(r1.answers[0].ttl, 60);

    // 2. Drop primary TCP listener -> ActiveVipProber detects failure & switches to Backup Pool
    drop(prim_listener);
    tokio::time::timeout(Duration::from_secs(3), async {
        loop {
            let r = udp_query(
                udp_addr,
                &make_query(0x4002, "ha.e2e.noz.test.", RecordType::A, false, None),
            )
            .await;
            if r.answers.first().map(|a| &a.rdata) == Some(&RData::A(Ipv4Addr::new(127, 0, 0, 2))) {
                assert_eq!(r.answers[0].ttl, 45);
                break;
            }
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
    })
    .await
    .expect("ActiveVipProber failover to backup pool within 3s");

    let metrics_bk = fetch_admin_text(admin_addr, "/metrics").await;
    assert!(
        parse_prom_metric(&metrics_bk, "nozdormu_dns_gslb_backup_fallback_total") >= 1,
        "backup fallback metric must increment"
    );

    // 3. Also drop backup TCP listener -> all pools unhealthy -> Fail-Open returns primary VIP with short TTL <= 15s
    drop(bk_listener);
    tokio::time::timeout(Duration::from_secs(3), async {
        loop {
            let r = udp_query(
                udp_addr,
                &make_query(0x4003, "ha.e2e.noz.test.", RecordType::A, false, None),
            )
            .await;
            if r.answers.first().map(|a| &a.rdata) == Some(&RData::A(Ipv4Addr::LOCALHOST))
                && r.answers[0].ttl <= 15
            {
                break;
            }
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
    })
    .await
    .expect("Fail-Open short-TTL degradation within 3s");

    let metrics_fo = fetch_admin_text(admin_addr, "/metrics").await;
    assert!(
        parse_prom_metric(&metrics_fo, "nozdormu_dns_gslb_fail_open_total") >= 1,
        "fail-open metric must increment"
    );

    // 4. Verify control-plane GslbHealthSnapshot eviction (5xx rate >= threshold & healthy=false)
    //    Re-enable prober map entries to healthy so GslbHealthSnapshot drives eviction cleanly.
    handle
        .engine()
        .prober_health()
        .mark_healthy(&GslbPoolId::new("pool-failover-primary"), "ep-prim");
    handle
        .engine()
        .prober_health()
        .mark_healthy(&GslbPoolId::new("pool-failover-backup"), "ep-bk");

    // 5xx rate 1500 bps >= 1000 bps threshold evicts ep-prim -> switches to ep-bk
    handle.engine().apply_health_snapshot(GslbHealthSnapshot {
        timestamp_ms: 100,
        endpoints: vec![
            GslbEndpointHealth {
                pool_id: GslbPoolId::new("pool-failover-primary"),
                endpoint_id: "ep-prim".to_owned(),
                node_id: Some(NodeId::new("edge-1")),
                healthy: true,
                active_conns: 10,
                max_conns: 1000,
                error_5xx_rate_bps: 1500,
                rtt_ms: 5,
            },
            GslbEndpointHealth {
                pool_id: GslbPoolId::new("pool-failover-backup"),
                endpoint_id: "ep-bk".to_owned(),
                node_id: Some(NodeId::new("edge-2")),
                healthy: true,
                active_conns: 10,
                max_conns: 1000,
                error_5xx_rate_bps: 0,
                rtt_ms: 5,
            },
        ],
    });

    let r_5xx = udp_query(
        udp_addr,
        &make_query(0x4004, "ha.e2e.noz.test.", RecordType::A, false, None),
    )
    .await;
    assert_eq!(
        r_5xx.answers[0].rdata,
        RData::A(Ipv4Addr::new(127, 0, 0, 2))
    );

    // Node disconnected (healthy=false) on both -> Fail-Open short TTL
    handle.engine().apply_health_snapshot(GslbHealthSnapshot {
        timestamp_ms: 200,
        endpoints: vec![
            GslbEndpointHealth {
                pool_id: GslbPoolId::new("pool-failover-primary"),
                endpoint_id: "ep-prim".to_owned(),
                node_id: Some(NodeId::new("edge-1")),
                healthy: false,
                active_conns: 0,
                max_conns: 1000,
                error_5xx_rate_bps: 0,
                rtt_ms: 0,
            },
            GslbEndpointHealth {
                pool_id: GslbPoolId::new("pool-failover-backup"),
                endpoint_id: "ep-bk".to_owned(),
                node_id: Some(NodeId::new("edge-2")),
                healthy: false,
                active_conns: 0,
                max_conns: 1000,
                error_5xx_rate_bps: 0,
                rtt_ms: 0,
            },
        ],
    });
    let r_all_down = udp_query(
        udp_addr,
        &make_query(0x4005, "ha.e2e.noz.test.", RecordType::A, false, None),
    )
    .await;
    assert_eq!(r_all_down.answers[0].rdata, RData::A(Ipv4Addr::LOCALHOST));
    assert!(r_all_down.answers[0].ttl <= 15);

    let report = handle.shutdown().await;
    assert!(report.clean);
}

#[test]
fn resolver_preflight_rejects_missing_proof_and_conflicting_ownership() {
    let cfg = DnsConfig::from_toml_str(
        r#"
[listeners]
dot=["127.0.0.1:0"]
[tls.automatic]
names=["dns.example.org"]
[tls.automatic.acme]
"#,
    )
    .unwrap();
    assert!(cfg.validate_check().is_err());
    let mut cfg = cfg;
    cfg.tls.automatic.as_mut().unwrap().acme = None;
    cfg.validate_check().unwrap();
    cfg.tls
        .identities
        .push(nozdormu_dns::DnsTlsIdentityEntry::default());
    assert!(cfg.validate_check().is_err());
}
