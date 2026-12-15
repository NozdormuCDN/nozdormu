#![allow(clippy::unwrap_used, clippy::expect_used, clippy::too_many_lines)]
//! Daemon tests for `nozdormu-dns`: standalone TOML loading (zones, static/ALIAS/GSLB records,
//! DNSSEC PKCS#8 private keys, MMDB + geo overrides), `--check-config`, `--mode`, and graceful drain.

use std::fs;
use std::net::{IpAddr, Ipv4Addr};
use std::process::Command;

use nozdormu_dns::{DnsConfig, DnsMode, DnsRuntime};
use nozdormu_dns_dnssec::DnssecKeyPair;
use nozdormu_dns_geo::{MmdbBuilder, MmdbEntry};
use nozdormu_dns_wire::{
    ClientSubnet, DnsMessage, DnsName, DnsQuestion, Edns0Opt, EdnsOption, RCode, RData, RecordType,
    decode_message, encode_message,
};
use tempfile::TempDir;
use tokio::net::UdpSocket;

#[tokio::test]
async fn standalone_toml_dnssec_mmdb_gslb_alias_and_cli_check_config() {
    let dir = TempDir::new().unwrap();

    // Generate ECDSAP256SHA256 KSK and ZSK PKCS#8 DER files.
    let ksk = DnssecKeyPair::generate().unwrap();
    let zsk = DnssecKeyPair::generate().unwrap();
    let ksk_path = dir.path().join("ksk.pk8");
    let zsk_path = dir.path().join("zsk.pk8");
    fs::write(&ksk_path, &*ksk.to_pkcs8_der().unwrap()).unwrap();
    fs::write(&zsk_path, &*zsk.to_pkcs8_der().unwrap()).unwrap();

    // Build a deterministic MMDB database.
    let mmdb_path = dir.path().join("geo.mmdb");
    let mut builder = MmdbBuilder::new();
    builder
        .add_cidr(
            "198.51.100.0/24",
            MmdbEntry {
                country: Some("CN".to_owned()),
                region: Some("BJ".to_owned()),
                city: Some("Beijing".to_owned()),
                latitude: Some(39.9042),
                longitude: Some(116.4074),
                asn: Some(4134),
                as_org: Some("ChinaNet".to_owned()),
            },
        )
        .unwrap();
    fs::write(&mmdb_path, builder.build().unwrap()).unwrap();

    let cfg_path = dir.path().join("dns-standalone.toml");
    let toml_cfg = format!(
        r#"
mode = "standalone"
drain_timeout_secs = 2

[listeners]
udp = ["127.0.0.1:0"]
udp_workers = 1
tcp = ["127.0.0.1:0"]
admin = "127.0.0.1:0"

[geo]
mmdb_path = "{mmdb}"

[[geo.overrides]]
id = "ov-us"
cidr = "203.0.113.0/24"
country = "US"
region = "VA"
asn = 64512
lat = 39.0438
lon = -77.4874

[prober]
enabled = false

[[gslb_pools]]
id = "pool-edge"
max_answers = 1
ttl_secs = 30

[[gslb_pools.endpoints]]
id = "ep-cn"
ipv4 = "10.10.10.1"
country = "CN"
region = "BJ"
lat = 39.9042
lon = 116.4074
asns = [4134]
weight = 100

[[gslb_pools.endpoints]]
id = "ep-us"
ipv4 = "10.20.20.1"
country = "US"
region = "VA"
lat = 39.0438
lon = -77.4874
asns = [64512]
weight = 100

[[zones]]
origin = "standalone.test"
primary_ns = "ns1.standalone.test"
admin_mbox = "hostmaster.standalone.test"
ns_records = ["ns1.standalone.test"]
dnssec_enabled = true
ksk_key_path = "{ksk}"
zsk_key_path = "{zsk}"

[[zones.records]]
name = "@"
ttl = 30
type = "ALIAS"
gslb_pool_id = "pool-edge"

[[zones.records]]
name = "static"
ttl = 60
type = "A"
ip = "192.0.2.55"

[[zones.records]]
name = "app"
ttl = 30
type = "GSLB_POOL"
pool_id = "pool-edge"
synthesize_https = true
https_alpn = ["h3", "h2"]
"#,
        mmdb = mmdb_path.display(),
        ksk = ksk_path.display(),
        zsk = zsk_path.display(),
    );
    fs::write(&cfg_path, toml_cfg).unwrap();

    // Validate CLI `--check-config` & `--mode standalone`
    let bin = env!("CARGO_BIN_EXE_nozdormu-dns");
    let out = Command::new(bin)
        .args([
            "--config",
            cfg_path.to_str().unwrap(),
            "--mode",
            "standalone",
            "--check-config",
        ])
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "expected --check-config to succeed: {}",
        String::from_utf8_lossy(&out.stderr)
    );

    let cfg = DnsConfig::from_toml_file(&cfg_path).unwrap();
    assert_eq!(cfg.mode, DnsMode::Standalone);
    let handle = DnsRuntime::start(&cfg).await.unwrap();
    let udp_addr = handle.udp_addrs()[0];
    assert_eq!(handle.tcp_addrs().len(), 1);
    assert!(handle.admin_addr().is_some());
    assert_eq!(handle.engine().zones_count(), 1);

    // Query static A with DO=1 over real UDP socket
    let sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let mut query = DnsMessage::new_query(
        0x1234,
        DnsQuestion::new(
            "static.standalone.test.".parse::<DnsName>().unwrap(),
            RecordType::A,
        ),
    );
    query.edns = Some(Edns0Opt {
        udp_payload_size: 1232,
        extended_rcode: 0,
        version: 0,
        do_bit: true,
        options: Vec::new(),
    });
    let wire = encode_message(&query, 1232).unwrap();
    sock.send_to(&wire, udp_addr).await.unwrap();

    let mut buf = [0u8; 2048];
    let (n, _) = sock.recv_from(&mut buf).await.unwrap();
    let resp = decode_message(&buf[..n]).unwrap();
    assert_eq!(resp.header.rcode, RCode::NoError);
    assert!(resp.answers.iter().any(|r| r.rtype == RecordType::A));
    assert!(resp.answers.iter().any(|r| r.rtype == RecordType::RRSIG));

    // Query Zone Apex ALIAS with ECS 203.0.113.5 (geo override -> US)
    let mut ecs_query = DnsMessage::new_query(
        0x2234,
        DnsQuestion::new(
            "standalone.test.".parse::<DnsName>().unwrap(),
            RecordType::A,
        ),
    );
    ecs_query.edns = Some(Edns0Opt {
        udp_payload_size: 1232,
        extended_rcode: 0,
        version: 0,
        do_bit: false,
        options: vec![EdnsOption::ClientSubnet(ClientSubnet {
            address: IpAddr::V4(Ipv4Addr::new(203, 0, 113, 5)),
            source_prefix_len: 24,
            scope_prefix_len: 0,
        })],
    });
    let ecs_wire = encode_message(&ecs_query, 1232).unwrap();
    sock.send_to(&ecs_wire, udp_addr).await.unwrap();
    let (n2, _) = sock.recv_from(&mut buf).await.unwrap();
    let ecs_resp = decode_message(&buf[..n2]).unwrap();
    assert_eq!(ecs_resp.header.rcode, RCode::NoError);
    assert_eq!(
        ecs_resp.answers[0].rdata,
        RData::A(Ipv4Addr::new(10, 20, 20, 1))
    );

    // Query HTTPS synthesized record with ECS 198.51.100.9 (MMDB -> CN)
    let mut https_query = DnsMessage::new_query(
        0x3234,
        DnsQuestion::new(
            "app.standalone.test.".parse::<DnsName>().unwrap(),
            RecordType::HTTPS,
        ),
    );
    https_query.edns = Some(Edns0Opt {
        udp_payload_size: 1232,
        extended_rcode: 0,
        version: 0,
        do_bit: false,
        options: vec![EdnsOption::ClientSubnet(ClientSubnet {
            address: IpAddr::V4(Ipv4Addr::new(198, 51, 100, 9)),
            source_prefix_len: 24,
            scope_prefix_len: 0,
        })],
    });
    let https_wire = encode_message(&https_query, 1232).unwrap();
    sock.send_to(&https_wire, udp_addr).await.unwrap();
    let (n3, _) = sock.recv_from(&mut buf).await.unwrap();
    let https_resp = decode_message(&buf[..n3]).unwrap();
    assert_eq!(https_resp.header.rcode, RCode::NoError);
    assert!(
        https_resp
            .answers
            .iter()
            .any(|r| r.rtype == RecordType::HTTPS)
    );

    let report = handle.shutdown().await;
    assert!(report.clean);
}

#[test]
fn cluster_mode_check_config_requires_cluster_section() {
    let dir = TempDir::new().unwrap();
    let bad_cfg = dir.path().join("bad-cluster.toml");
    fs::write(
        &bad_cfg,
        r#"
mode = "cluster"
[listeners]
udp = ["127.0.0.1:0"]
"#,
    )
    .unwrap();

    let bin = env!("CARGO_BIN_EXE_nozdormu-dns");
    let out = Command::new(bin)
        .args(["--config", bad_cfg.to_str().unwrap(), "--check-config"])
        .output()
        .unwrap();
    assert!(!out.status.success());
}
