#![forbid(unsafe_code)]
//! Reproducible local throughput, tail-latency, and failover-convergence benchmark suite
//! for `nozdormu-dns`.
//!
//! Measures 5 core data-plane & control-plane scenarios against real `DnsRuntime` listeners:
//! 1. `udp_static_a`: `UDP` static `A` record query
//! 2. `udp_ecs_gslb_geo`: `UDP` `ECS` + `MMDB`/`Radix` multi-tier `GSLB` scheduling
//! 3. `udp_dnssec_cold`: `UDP` `DO=1` cold `ECDSAP256SHA256` signing (cache miss per query)
//! 4. `udp_dnssec_hot_cache`: `UDP` `DO=1` hot `ShardedRrsigCache` hit
//! 5. `doh_pqc_h2_dns_query`: `PQC DoH` (`/dns-query` `HTTP/2` + `X25519MLKEM768`)
//! 6. `gslb_failover_convergence`: real `WatchHub` `mTLS` health eviction -> `DnsRuntime` `UDP`
//!    switch to backup `VIP` convergence latency (`ms`).

#[path = "../../nozdormu-ctrl-pki/tests/support/mod.rs"]
mod support;

use std::convert::Infallible;
use std::fs;
use std::io::{self, Write as _};
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::task::{Context, Poll};
use std::time::{Duration, Instant};

use bytes::Bytes;
use clap::Parser;
use mimalloc::MiMalloc;

#[global_allocator]
static GLOBAL: MiMalloc = MiMalloc;
use futures_util::future::poll_fn;
use http::header::CONTENT_TYPE;
use http::{Method, Request, StatusCode};
use http_body_util::{BodyExt as _, Full};
use hyper::body::{Body, Frame};
use hyper::client::conn::http2;
use hyper_util::rt::{TokioExecutor, TokioIo};
use nozdormu_ctrl_hub::{HubServer, HubServerConfig, HubTlsIdentity, WatchHub, WatchHubConfig};
use nozdormu_ctrl_pki::{ClusterCa, ClusterCaConfig};
use nozdormu_ctrl_store::{CtrlStore, EnvelopeCipher, RedbCtrlStore, SecretAad};
use nozdormu_dns::{
    DnsClusterConfig, DnsConfig, DnsGeoConfig, DnsLimitsConfig, DnsListenersConfig, DnsMode,
    DnsProberConfig, DnsRrlConfig, DnsRuntime, DnsTlsConfig, DnsTlsIdentityEntry,
    StandaloneGeoOverride, StandaloneGslbEndpointConfig, StandaloneGslbHealthCheckConfig,
    StandaloneGslbPoolConfig, StandaloneRecordConfig, StandaloneRecordData, StandaloneZoneConfig,
};
use nozdormu_dns_dnssec::DnssecKeyPair;
use nozdormu_dns_geo::{MmdbBuilder, MmdbEntry};
use nozdormu_dns_wire::{
    ClientSubnet, DnsMessage, DnsName, DnsQuestion, Edns0Opt, EdnsOption, RCode, RData, RecordType,
    decode_message, encode_message,
};
use nozdormu_proto::tls::{cluster_mtls_provider, pqc_strict_provider};
use nozdormu_proto::{
    DnsRecordConfig, DnsRecordData, DnsRecordId, DnsZoneConfig, DnsZoneId, EdgeToCtrlFrame,
    GslbEndpoint, GslbPoolConfig, GslbPoolId, HealthCheckConfig, NodeId, Revision, SecretText,
    SiteId, SiteMetricsSummary, TenantConfig, TenantId, encode_frame,
};
use rcgen::{
    CertificateParams, DistinguishedName, DnType, ExtendedKeyUsagePurpose, IsCa, Issuer, KeyPair,
    KeyUsagePurpose, PKCS_ECDSA_P256_SHA256, PKCS_ML_DSA_65,
};
use rustls::pki_types::pem::PemObject as _;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, ServerName};
use rustls::{ClientConfig, RootCertStore};
use serde::Serialize;
use tempfile::TempDir;
use tokio::net::{TcpStream, UdpSocket};
use tokio::sync::mpsc;
use tokio_rustls::TlsConnector;
use zeroize::Zeroizing;

type BenchResult<T> = Result<T, Box<dyn std::error::Error + Send + Sync>>;

#[derive(Debug, Parser)]
#[command(
    name = "bench_dns",
    about = "Reproducible local throughput, tail-latency, and failover convergence benchmark for nozdormu-dns"
)]
struct BenchCli {
    /// Measured requests per query scenario.
    #[arg(long, default_value_t = 2000)]
    requests: usize,

    /// Concurrent worker tasks per query scenario.
    #[arg(long, default_value_t = 16)]
    concurrency: usize,

    /// Unmeasured warmup requests per query scenario.
    #[arg(long, default_value_t = 64)]
    warmup: usize,

    /// Emit machine-readable JSON output instead of the human table.
    #[arg(long)]
    json: bool,
}

#[derive(Debug, Serialize)]
struct ScenarioReport {
    scenario: &'static str,
    requests: usize,
    concurrency: usize,
    total_bytes: u64,
    elapsed_ms: f64,
    qps: f64,
    p50_us: u64,
    p95_us: u64,
    p99_us: u64,
    max_us: u64,
}

#[derive(Debug, Serialize)]
struct ConvergenceReport {
    scenario: &'static str,
    convergence_ms: f64,
    initial_vip: String,
    backup_vip: String,
}

#[derive(Debug, Serialize)]
struct BenchSummary {
    requests_per_scenario: usize,
    concurrency: usize,
    warmup: usize,
    scenarios: Vec<ScenarioReport>,
    failover_convergence: ConvergenceReport,
}

struct ChannelBody {
    rx: mpsc::Receiver<Bytes>,
}

impl Body for ChannelBody {
    type Data = Bytes;
    type Error = Infallible;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Self::Data>, Self::Error>>> {
        match self.rx.poll_recv(cx) {
            Poll::Ready(Some(bytes)) => Poll::Ready(Some(Ok(Frame::data(bytes)))),
            Poll::Ready(None) => Poll::Ready(None),
            Poll::Pending => Poll::Pending,
        }
    }
}

fn main() -> std::process::ExitCode {
    let cli = BenchCli::parse();
    match run_bench(&cli) {
        Ok(()) => std::process::ExitCode::SUCCESS,
        Err(err) => {
            let _ = writeln!(io::stderr(), "bench_dns error: {err}");
            std::process::ExitCode::FAILURE
        }
    }
}

#[allow(clippy::too_many_lines)]
fn run_bench(cli: &BenchCli) -> BenchResult<()> {
    let requests = cli.requests.max(1);
    let concurrency = cli.concurrency.max(1);
    let warmup = cli.warmup;

    let workers = std::thread::available_parallelism().map_or(4, std::num::NonZeroUsize::get);
    let rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(workers)
        .enable_all()
        .build()?;

    rt.block_on(async move {
        let dir = TempDir::new()?;
        let (handle, cert_pem) = start_standalone_bench_dns(&dir, requests, warmup).await?;
        let udp_addr = *handle.udp_addrs().first().ok_or("missing UDP listener")?;
        let doh_addr = *handle.doh_addrs().first().ok_or("missing DoH listener")?;

        let mut scenarios = Vec::with_capacity(6);

        // 1. UDP static A (single-flight per client socket)
        let static_wire = Arc::new(build_wire_query(
            "static.bench.test.",
            RecordType::A,
            false,
            None,
        )?);
        let static_wires = vec![Arc::clone(&static_wire)];
        scenarios.push(
            bench_udp_scenario(
                "udp_static_a",
                udp_addr,
                &static_wires,
                requests,
                concurrency,
                warmup,
            )
            .await?,
        );

        // 1B. UDP static A pipelined burst (`dnsperf -q`-style 8 in-flight window per client socket,
        // bounded below default Linux `net.core.rmem_max = 212992` skb queue depth across 4 sockets)
        scenarios.push(
            bench_udp_pipelined_scenario(
                "udp_static_a_pipelined",
                udp_addr,
                &static_wire,
                requests,
                concurrency,
                8,
            )
            .await?,
        );

        // 2. UDP ECS + MMDB/Radix GSLB geo routing
        let ecs = ClientSubnet::new(IpAddr::V4(Ipv4Addr::new(1, 2, 4, 10)), 24, 0)?;
        let ecs_wire = Arc::new(build_wire_query(
            "geo.bench.test.",
            RecordType::A,
            false,
            Some(ecs),
        )?);
        let ecs_wires = vec![ecs_wire];
        scenarios.push(
            bench_udp_scenario(
                "udp_ecs_gslb_geo",
                udp_addr,
                &ecs_wires,
                requests,
                concurrency,
                warmup,
            )
            .await?,
        );

        // 3. UDP DNSSEC DO=1 cold signing (unique record per request -> 100% RRSIG cache miss)
        let mut cold_wires = Vec::with_capacity(requests);
        for i in 0..requests {
            let qname = format!("cold-{i}.bench.test.");
            cold_wires.push(Arc::new(build_wire_query(
                &qname,
                RecordType::A,
                true,
                None,
            )?));
        }
        scenarios.push(
            bench_udp_scenario(
                "udp_dnssec_cold",
                udp_addr,
                &cold_wires,
                requests,
                concurrency,
                0,
            )
            .await?,
        );

        // 4. UDP DNSSEC DO=1 hot ShardedRrsigCache hit
        let hot_wire = Arc::new(build_wire_query(
            "hot.bench.test.",
            RecordType::A,
            true,
            None,
        )?);
        let hot_wires = vec![hot_wire];
        scenarios.push(
            bench_udp_scenario(
                "udp_dnssec_hot_cache",
                udp_addr,
                &hot_wires,
                requests,
                concurrency,
                warmup,
            )
            .await?,
        );

        // 5. PQC DoH (/dns-query HTTP/2 + X25519MLKEM768)
        let doh_wire = Bytes::from(build_wire_query(
            "static.bench.test.",
            RecordType::A,
            false,
            None,
        )?);
        scenarios.push(
            bench_doh_scenario(
                "doh_pqc_h2_dns_query",
                doh_addr,
                &cert_pem,
                doh_wire,
                requests,
                concurrency,
                warmup,
            )
            .await?,
        );

        let _ = handle.shutdown().await;

        // 6. Control-plane GSLB failover convergence latency
        let failover_convergence = measure_gslb_failover_convergence().await?;

        let summary = BenchSummary {
            requests_per_scenario: requests,
            concurrency,
            warmup,
            scenarios,
            failover_convergence,
        };
        print_summary(&summary, cli.json)?;
        Ok(())
    })
}

fn build_wire_query(
    qname: &str,
    qtype: RecordType,
    do_bit: bool,
    ecs: Option<ClientSubnet>,
) -> BenchResult<Vec<u8>> {
    let parsed: DnsName = qname.parse()?;
    let mut msg = DnsMessage::new_query(0x1001, DnsQuestion::new(parsed, qtype));
    if do_bit || ecs.is_some() {
        let mut opt = Edns0Opt::new(1232, do_bit);
        if let Some(sub) = ecs {
            opt.options.push(EdnsOption::ClientSubnet(sub));
        }
        msg.edns = Some(opt);
    }
    Ok(encode_message(&msg, 1232)?)
}

#[allow(clippy::too_many_lines)]
async fn start_standalone_bench_dns(
    dir: &TempDir,
    cold_count: usize,
    warmup: usize,
) -> BenchResult<(nozdormu_dns::DnsDaemonHandle, String)> {
    let mut mmdb = MmdbBuilder::new().with_database_type("Nozdormu-Bench-Geo");
    mmdb.add_cidr(
        "1.2.4.0/24",
        MmdbEntry::new()
            .with_country("CN")
            .with_region("BJ")
            .with_coords(39.9042, 116.4074)
            .with_asn(4134),
    )?;
    mmdb.add_cidr(
        "198.51.100.0/24",
        MmdbEntry::new()
            .with_country("US")
            .with_region("VA")
            .with_coords(39.0438, -77.4874)
            .with_asn(15169),
    )?;
    let mmdb_path = dir.path().join("bench.mmdb");
    fs::write(&mmdb_path, mmdb.build()?)?;

    let ksk = DnssecKeyPair::generate()?;
    let zsk = DnssecKeyPair::generate()?;
    let ksk_path = dir.path().join("ksk.pk8");
    let zsk_path = dir.path().join("zsk.pk8");
    fs::write(&ksk_path, &*ksk.to_pkcs8_der()?)?;
    fs::write(&zsk_path, &*zsk.to_pkcs8_der()?)?;

    let tls_key = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256)?;
    let tls_cert = CertificateParams::new(vec!["localhost".to_owned(), "127.0.0.1".to_owned()])?
        .self_signed(&tls_key)?;
    let cert_pem = tls_cert.pem();
    let key_pem = tls_key.serialize_pem();

    let mut records = vec![
        StandaloneRecordConfig {
            id: Some("rec-static".to_owned()),
            name: "static".to_owned(),
            ttl: 300,
            geo_view: None,
            asn_filter: Vec::new(),
            enabled: true,
            data: StandaloneRecordData::A {
                ip: Ipv4Addr::new(192, 0, 2, 10),
            },
        },
        StandaloneRecordConfig {
            id: Some("rec-hot".to_owned()),
            name: "hot".to_owned(),
            ttl: 300,
            geo_view: None,
            asn_filter: Vec::new(),
            enabled: true,
            data: StandaloneRecordData::A {
                ip: Ipv4Addr::new(192, 0, 2, 20),
            },
        },
        StandaloneRecordConfig {
            id: Some("rec-geo".to_owned()),
            name: "geo".to_owned(),
            ttl: 30,
            geo_view: None,
            asn_filter: Vec::new(),
            enabled: true,
            data: StandaloneRecordData::GslbPool {
                pool_id: "pool-bench".to_owned(),
                synthesize_https: false,
                https_alpn: Vec::new(),
                https_port: None,
            },
        },
    ];

    let total_cold = cold_count.saturating_add(warmup);
    records.reserve(total_cold);
    for i in 0..total_cold {
        let octet3 = u8::try_from((i >> 8) & 0xFF).unwrap_or(0);
        let octet4 = u8::try_from(i & 0xFF).unwrap_or(0);
        records.push(StandaloneRecordConfig {
            id: Some(format!("rec-cold-{i}")),
            name: format!("cold-{i}"),
            ttl: 300,
            geo_view: None,
            asn_filter: Vec::new(),
            enabled: true,
            data: StandaloneRecordData::A {
                ip: Ipv4Addr::new(192, 18, octet3, octet4),
            },
        });
    }

    let workers = std::thread::available_parallelism().map_or(2, std::num::NonZeroUsize::get);
    let cfg = DnsConfig {
        mode: DnsMode::Standalone,
        kubernetes: None,
        workers: Some(workers),
        drain_timeout_secs: 2,
        log_level: "error".to_owned(),
        log_format: "text".to_owned(),
        listeners: DnsListenersConfig {
            udp: vec![SocketAddr::from(([127, 0, 0, 1], 0))],
            udp_workers: workers.min(8),
            tcp: Vec::new(),
            dot: Vec::new(),
            doh: vec![SocketAddr::from(([127, 0, 0, 1], 0))],
            admin: None,
        },
        tls: DnsTlsConfig {
            pqc_strict: true,
            identities: vec![DnsTlsIdentityEntry {
                cert_pem: Some(cert_pem.clone()),
                key_pem: Some(key_pem),
                subjects: vec!["localhost".to_owned(), "127.0.0.1".to_owned()],
                is_fallback: true,
                ..Default::default()
            }],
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
            overrides: vec![StandaloneGeoOverride {
                id: "ovr-bench".to_owned(),
                cidr: "203.0.113.0/24".to_owned(),
                country: Some("CN".to_owned()),
                region: Some("BJ".to_owned()),
                asn: Some(4134),
                isp_tag: Some("ct".to_owned()),
                lat: Some(39.9042),
                lon: Some(116.4074),
                lat_e7: None,
                lon_e7: None,
            }],
        },
        prober: DnsProberConfig {
            enabled: false,
            ..Default::default()
        },
        cluster: None,
        gslb_pools: vec![StandaloneGslbPoolConfig {
            id: "pool-bench".to_owned(),
            endpoints: vec![
                StandaloneGslbEndpointConfig {
                    id: "ep-cn".to_owned(),
                    ipv4: Some(Ipv4Addr::new(10, 10, 1, 1)),
                    ipv6: None,
                    country: Some("CN".to_owned()),
                    region: Some("BJ".to_owned()),
                    lat: Some(39.9042),
                    lon: Some(116.4074),
                    lat_e7: None,
                    lon_e7: None,
                    asns: vec![4134],
                    isp_tags: vec!["ct".to_owned()],
                    weight: 100,
                    max_conns: 1000,
                    probe_port: None,
                    probe_tls: false,
                    enabled: true,
                },
                StandaloneGslbEndpointConfig {
                    id: "ep-us".to_owned(),
                    ipv4: Some(Ipv4Addr::new(10, 10, 2, 1)),
                    ipv6: None,
                    country: Some("US".to_owned()),
                    region: Some("VA".to_owned()),
                    lat: Some(39.0438),
                    lon: Some(-77.4874),
                    lat_e7: None,
                    lon_e7: None,
                    asns: vec![15169],
                    isp_tags: Vec::new(),
                    weight: 100,
                    max_conns: 1000,
                    probe_port: None,
                    probe_tls: false,
                    enabled: true,
                },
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
        }],
        zones: vec![StandaloneZoneConfig {
            id: Some("z-bench".to_owned()),
            origin: "bench.test".to_owned(),
            primary_ns: "ns1.bench.test".to_owned(),
            admin_mbox: "hostmaster.bench.test".to_owned(),
            soa_serial: 1,
            refresh_secs: 3600,
            retry_secs: 600,
            expire_secs: 86_400,
            minimum_ttl_secs: 300,
            ns_records: vec!["ns1.bench.test".to_owned()],
            dnssec_enabled: true,
            ksk_key_path: Some(ksk_path),
            zsk_key_path: Some(zsk_path),
            enabled: true,
            records,
        }],
    };

    let handle = DnsRuntime::start(&cfg).await?;
    Ok((handle, cert_pem))
}

async fn bench_udp_scenario(
    scenario: &'static str,
    addr: SocketAddr,
    wires: &[Arc<Vec<u8>>],
    total_requests: usize,
    concurrency: usize,
    warmup: usize,
) -> BenchResult<ScenarioReport> {
    if wires.is_empty() {
        return Err("empty query wire list".into());
    }

    // Warmup on dedicated client socket
    if warmup > 0 {
        let sock = UdpSocket::bind("127.0.0.1:0").await?;
        let mut buf = [0u8; 4096];
        for i in 0..warmup {
            let w = &wires[i % wires.len()];
            sock.send_to(w, addr).await?;
            let (n, _) = tokio::time::timeout(Duration::from_secs(3), sock.recv_from(&mut buf))
                .await
                .map_err(|_| format!("{scenario} warmup recv timeout"))??;
            let resp = decode_message(&buf[..n])?;
            if resp.header.rcode != RCode::NoError || resp.answers.is_empty() {
                return Err(format!(
                    "{scenario} warmup returned unexpected {:?}",
                    resp.header.rcode
                )
                .into());
            }
        }
    }

    let counter = Arc::new(AtomicUsize::new(0));
    let mut worker_tasks = Vec::with_capacity(concurrency);
    let wires_shared = Arc::new(wires.to_vec());

    let mut sockets = Vec::with_capacity(concurrency);
    for _ in 0..concurrency {
        sockets.push(UdpSocket::bind("127.0.0.1:0").await?);
    }

    let bench_start = Instant::now();
    for sock in sockets {
        let counter = Arc::clone(&counter);
        let wires_ref = Arc::clone(&wires_shared);
        worker_tasks.push(tokio::spawn(async move {
            let mut latencies_us = Vec::with_capacity(total_requests / concurrency + 16);
            let mut total_bytes = 0u64;
            let mut buf = [0u8; 4096];
            loop {
                let idx = counter.fetch_add(1, Ordering::Relaxed);
                if idx >= total_requests {
                    break;
                }
                let qwire = &wires_ref[idx % wires_ref.len()];
                let t0 = Instant::now();
                sock.send_to(qwire, addr).await?;
                let (n, _) = tokio::time::timeout(Duration::from_secs(3), sock.recv_from(&mut buf))
                    .await
                    .map_err(|_| format!("{scenario} UDP recv timeout"))??;
                let elapsed_us = u64::try_from(t0.elapsed().as_micros()).unwrap_or(u64::MAX);
                let resp = decode_message(&buf[..n])?;
                if resp.header.rcode != RCode::NoError || resp.answers.is_empty() {
                    return Err::<_, Box<dyn std::error::Error + Send + Sync>>(
                        format!("{scenario} returned {:?}", resp.header.rcode).into(),
                    );
                }
                total_bytes = total_bytes.saturating_add(n as u64);
                latencies_us.push(elapsed_us);
            }
            Ok((latencies_us, total_bytes))
        }));
    }

    let mut all_latencies = Vec::with_capacity(total_requests);
    let mut total_bytes = 0u64;
    for task in worker_tasks {
        let (lats, bytes) = task.await??;
        all_latencies.extend(lats);
        total_bytes = total_bytes.saturating_add(bytes);
    }
    let elapsed = bench_start.elapsed();

    Ok(summarize_report(
        scenario,
        total_requests,
        concurrency,
        total_bytes,
        elapsed,
        all_latencies,
    ))
}

async fn bench_udp_pipelined_scenario(
    scenario: &'static str,
    addr: SocketAddr,
    base_wire: &[u8],
    total_requests: usize,
    concurrency: usize,
    window: usize,
) -> BenchResult<ScenarioReport> {
    let win = window.clamp(1, 64);
    let counter = Arc::new(AtomicUsize::new(0));
    let template = Arc::new(base_wire.to_vec());
    let mut sockets = Vec::with_capacity(concurrency);
    for _ in 0..concurrency {
        let sock = UdpSocket::bind("127.0.0.1:0").await?;
        sock.connect(addr).await?;
        sockets.push(sock);
    }

    let bench_start = Instant::now();
    let mut worker_tasks = Vec::with_capacity(concurrency);
    for sock in sockets {
        let counter = Arc::clone(&counter);
        let tmpl = Arc::clone(&template);
        worker_tasks.push(tokio::spawn(async move {
            let mut latencies_us = Vec::with_capacity(total_requests / concurrency + win);
            let mut total_bytes = 0u64;
            let mut pkt = (*tmpl).clone();
            let mut recv_buf = [0u8; 2048];
            let mut send_times = [Instant::now(); 64];

            loop {
                let first_idx = counter.fetch_add(win, Ordering::Relaxed);
                if first_idx >= total_requests {
                    break;
                }
                let batch_n = (total_requests - first_idx).min(win);
                for (slot, send_time) in send_times.iter_mut().enumerate().take(batch_n) {
                    #[allow(clippy::cast_possible_truncation)]
                    let tx_id = slot as u16;
                    pkt[0..2].copy_from_slice(&tx_id.to_be_bytes());
                    *send_time = Instant::now();
                    sock.send(&pkt).await?;
                }
                for _ in 0..batch_n {
                    let n = tokio::time::timeout(Duration::from_secs(3), sock.recv(&mut recv_buf))
                        .await
                        .map_err(|_| format!("{scenario} pipelined UDP recv timeout"))??;
                    if n < 12 || (recv_buf[3] & 0x0F) != 0 {
                        return Err::<_, Box<dyn std::error::Error + Send + Sync>>(
                            format!("{scenario} pipelined invalid reply len={n}").into(),
                        );
                    }
                    let rx_id = usize::from(u16::from_be_bytes([recv_buf[0], recv_buf[1]]));
                    let t0 = send_times[rx_id.min(win - 1)];
                    let elapsed_us = u64::try_from(t0.elapsed().as_micros()).unwrap_or(u64::MAX);
                    total_bytes = total_bytes.saturating_add(n as u64);
                    latencies_us.push(elapsed_us);
                }
            }
            Ok((latencies_us, total_bytes))
        }));
    }

    let mut all_latencies = Vec::with_capacity(total_requests);
    let mut total_bytes = 0u64;
    for task in worker_tasks {
        let (lats, bytes) = task.await??;
        all_latencies.extend(lats);
        total_bytes = total_bytes.saturating_add(bytes);
    }
    let elapsed = bench_start.elapsed();

    Ok(summarize_report(
        scenario,
        total_requests,
        concurrency,
        total_bytes,
        elapsed,
        all_latencies,
    ))
}

async fn bench_doh_scenario(
    scenario: &'static str,
    addr: SocketAddr,
    cert_pem: &str,
    query_wire: Bytes,
    total_requests: usize,
    concurrency: usize,
    warmup: usize,
) -> BenchResult<ScenarioReport> {
    let mut roots = RootCertStore::empty();
    for cert in CertificateDer::pem_slice_iter(cert_pem.as_bytes()) {
        roots.add(cert?)?;
    }
    let mut tls_cfg = ClientConfig::builder_with_provider(pqc_strict_provider())
        .with_safe_default_protocol_versions()?
        .with_root_certificates(roots)
        .with_no_client_auth();
    tls_cfg.alpn_protocols = vec![b"h2".to_vec()];
    let connector = TlsConnector::from(Arc::new(tls_cfg));

    let mut senders = Vec::with_capacity(concurrency);
    let mut drivers = Vec::with_capacity(concurrency);
    for _ in 0..concurrency {
        let tcp = TcpStream::connect(addr).await?;
        let _ = tcp.set_nodelay(true);
        let tls = connector
            .connect(ServerName::try_from("localhost")?, tcp)
            .await?;
        let (sender, conn) = http2::Builder::new(TokioExecutor::new())
            .handshake(TokioIo::new(tls))
            .await?;
        senders.push(sender);
        drivers.push(tokio::spawn(async move {
            let _ = conn.await;
        }));
    }

    if let Some(first) = senders.first_mut() {
        for _ in 0..warmup {
            let req = Request::builder()
                .method(Method::POST)
                .uri("https://localhost/dns-query")
                .header(CONTENT_TYPE, "application/dns-message")
                .body(Full::new(query_wire.clone()))?;
            let resp = first.send_request(req).await?;
            if resp.status() != StatusCode::OK {
                return Err(format!("DoH warmup returned status {}", resp.status()).into());
            }
            let _ = resp.into_body().collect().await?;
        }
    }

    let counter = Arc::new(AtomicUsize::new(0));
    let mut worker_tasks = Vec::with_capacity(concurrency);
    let bench_start = Instant::now();

    for mut sender in senders {
        let counter = Arc::clone(&counter);
        let query_wire = query_wire.clone();
        worker_tasks.push(tokio::spawn(async move {
            let mut latencies_us = Vec::with_capacity(total_requests / concurrency + 16);
            let mut total_bytes = 0u64;
            loop {
                let idx = counter.fetch_add(1, Ordering::Relaxed);
                if idx >= total_requests {
                    break;
                }
                let t0 = Instant::now();
                let req = Request::builder()
                    .method(Method::POST)
                    .uri("https://localhost/dns-query")
                    .header(CONTENT_TYPE, "application/dns-message")
                    .body(Full::new(query_wire.clone()))?;
                let resp = sender.send_request(req).await?;
                if resp.status() != StatusCode::OK {
                    return Err::<_, Box<dyn std::error::Error + Send + Sync>>(
                        format!("{scenario} returned HTTP {}", resp.status()).into(),
                    );
                }
                let body = resp.into_body().collect().await?.to_bytes();
                let elapsed_us = u64::try_from(t0.elapsed().as_micros()).unwrap_or(u64::MAX);
                let msg = decode_message(&body)?;
                if msg.header.rcode != RCode::NoError || msg.answers.is_empty() {
                    return Err(format!("{scenario} returned DNS {:?}", msg.header.rcode).into());
                }
                total_bytes = total_bytes.saturating_add(body.len() as u64);
                latencies_us.push(elapsed_us);
            }
            Ok((latencies_us, total_bytes))
        }));
    }

    let mut all_latencies = Vec::with_capacity(total_requests);
    let mut total_bytes = 0u64;
    for task in worker_tasks {
        let (lats, bytes) = task.await??;
        all_latencies.extend(lats);
        total_bytes = total_bytes.saturating_add(bytes);
    }
    let elapsed = bench_start.elapsed();
    for d in drivers {
        d.abort();
    }

    Ok(summarize_report(
        scenario,
        total_requests,
        concurrency,
        total_bytes,
        elapsed,
        all_latencies,
    ))
}

#[allow(clippy::too_many_lines)]
async fn measure_gslb_failover_convergence() -> BenchResult<ConvergenceReport> {
    let dir = TempDir::new()?;
    let store: Arc<dyn CtrlStore> =
        Arc::new(RedbCtrlStore::open(dir.path().join("ctrl.redb")).await?);
    let cipher = Arc::new(EnvelopeCipher::new(1, [0x7Au8; 32])?);
    let ca = Arc::new(
        ClusterCa::load_or_init(
            Arc::clone(&store),
            Arc::clone(&cipher),
            ClusterCaConfig::default(),
        )
        .await?,
    );
    let hub = WatchHub::new(
        Arc::clone(&store),
        Arc::clone(&cipher),
        Arc::clone(&ca),
        WatchHubConfig {
            revision_poll_interval: Duration::from_millis(25),
            ..WatchHubConfig::default()
        },
    );

    let ca_state = store
        .get_cluster_ca()
        .await?
        .ok_or("missing cluster CA state")?;
    let ca_key_sec = cipher.open_text(SecretAad::cluster_ca(), &ca_state.encrypted_ca_key)?;
    let ca_key = KeyPair::from_pem(ca_key_sec.expose_secret())?;
    let issuer = Issuer::from_ca_cert_pem(&ca_state.ca_cert_pem, ca_key)?;
    let leaf_key = Zeroizing::new(KeyPair::generate_for(&PKCS_ML_DSA_65)?);
    let mut params = CertificateParams::new(vec!["localhost".to_owned(), "127.0.0.1".to_owned()])?;
    params.distinguished_name = DistinguishedName::new();
    params
        .distinguished_name
        .push(DnType::CommonName, "bench-hub");
    params.is_ca = IsCa::NoCa;
    params.key_usages = vec![
        KeyUsagePurpose::DigitalSignature,
        KeyUsagePurpose::KeyEncipherment,
    ];
    params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];
    let leaf_cert = params.signed_by(&*leaf_key, &issuer)?;
    let chain_pem = format!("{}\n{}", leaf_cert.pem(), ca_state.ca_cert_pem);
    let tls_identity =
        HubTlsIdentity::from_pem(chain_pem, SecretText::new(leaf_key.serialize_pem()));

    let hub_handle = HubServer::new(
        hub.clone(),
        HubServerConfig {
            enroll_addr: SocketAddr::from(([127, 0, 0, 1], 0)),
            mtls_addr: SocketAddr::from(([127, 0, 0, 1], 0)),
            http01_addr: None,
            tls_identity,
            mtls_tls_identity: None,
            provider: None,
        },
    )
    .serve()
    .await?;

    let edge_node_id = NodeId::new("edge-bench-01");
    let edge_jt = ca
        .issue_join_token(
            Some(edge_node_id.clone()),
            nozdormu_proto::NodeRole::Edge,
            300,
        )
        .await?;
    let (request, edge_enrolled_key) = support::prepare(
        &ca,
        &edge_node_id,
        nozdormu_proto::NodeRole::Edge,
        edge_jt.raw_token.expose_secret(),
    );
    let edge_enrolled = ca.enroll_node(request).await?;

    let mut roots = RootCertStore::empty();
    for cert in CertificateDer::pem_slice_iter(edge_enrolled.cluster_ca_pem.as_bytes()) {
        roots.add(cert?)?;
    }
    let client_certs: Vec<CertificateDer<'static>> =
        CertificateDer::pem_slice_iter(edge_enrolled.node_cert_pem.as_bytes())
            .collect::<Result<Vec<_>, _>>()?;
    let client_key = PrivateKeyDer::from_pem_slice(edge_enrolled_key.expose_secret().as_bytes())?;
    let mut edge_tls_cfg = ClientConfig::builder_with_provider(cluster_mtls_provider())
        .with_protocol_versions(&[&rustls::version::TLS13])?
        .with_root_certificates(roots)
        .with_client_auth_cert(client_certs, client_key)?;
    edge_tls_cfg.alpn_protocols = vec![b"h2".to_vec()];
    let edge_tcp = TcpStream::connect(hub_handle.mtls_addr()).await?;
    let edge_tls = TlsConnector::from(Arc::new(edge_tls_cfg))
        .connect(ServerName::try_from("localhost")?, edge_tcp)
        .await?;
    let (mut edge_sender, edge_h2) = http2::Builder::new(TokioExecutor::new())
        .handshake(TokioIo::new(edge_tls))
        .await?;
    let edge_conn_task = tokio::spawn(async move {
        let _ = edge_h2.await;
    });
    let (edge_tx, edge_rx) = mpsc::channel::<Bytes>(8);
    let edge_req = Request::builder()
        .method(Method::POST)
        .uri("/hub/v1/stream")
        .header("host", "localhost")
        .header(CONTENT_TYPE, nozdormu_proto::framing::WATCH_CONTENT_TYPE)
        .body(ChannelBody { rx: edge_rx })?;
    let edge_resp = edge_sender.send_request(edge_req).await?;
    let mut edge_in = edge_resp.into_body();
    let edge_drain = tokio::spawn(async move {
        let _keep = edge_sender;
        while let Some(Ok(_)) = poll_fn(|cx| Pin::new(&mut edge_in).poll_frame(cx)).await {}
        edge_conn_task.abort();
    });
    edge_tx
        .send(Bytes::from(encode_frame(&EdgeToCtrlFrame::Hello {
            node_id: edge_node_id.clone(),
            last_seen_rev: Revision::ZERO,
            capabilities: vec!["edge".to_owned()],
        })?))
        .await?;

    let deadline = Instant::now() + Duration::from_secs(3);
    while !hub.is_node_connected(&edge_node_id).await {
        if Instant::now() >= deadline {
            return Err("mock edge failed to connect to WatchHub".into());
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }

    // Seed tenant, primary/backup GSLB pools, zone & record
    let tenant_id = TenantId::new("t-bench");
    store
        .upsert_tenant(TenantConfig {
            certificates: None,
            id: tenant_id.clone(),
            name: "Bench".to_owned(),
            enabled: true,
            created_at_ms: 1000,
        })
        .await?;
    store
        .upsert_gslb_pool(GslbPoolConfig {
            id: GslbPoolId::new("pool-bk"),
            tenant_id: tenant_id.clone(),
            endpoints: vec![GslbEndpoint {
                id: "ep-bk".to_owned(),
                ipv4: Some(Ipv4Addr::new(198, 51, 100, 1)),
                ipv6: None,
                node_id: None,
                country: None,
                region: None,
                lat_e7: 0,
                lon_e7: 0,
                asns: Vec::new(),
                isp_tags: Vec::new(),
                weight: 100,
                max_conns: 1000,
                probe_port: None,
                probe_tls: false,
                enabled: true,
            }],
            backup_pool_id: None,
            max_answers: 1,
            ttl_secs: 30,
            overload_threshold_bps: 9000,
            error_5xx_threshold_bps: 1000,
            health_check: HealthCheckConfig::default(),
            fail_open: true,
        })
        .await?;
    store
        .upsert_gslb_pool(GslbPoolConfig {
            id: GslbPoolId::new("pool-prim"),
            tenant_id: tenant_id.clone(),
            endpoints: vec![GslbEndpoint {
                id: "ep-prim".to_owned(),
                ipv4: Some(Ipv4Addr::new(10, 10, 1, 1)),
                ipv6: None,
                node_id: Some(edge_node_id.clone()),
                country: None,
                region: None,
                lat_e7: 0,
                lon_e7: 0,
                asns: Vec::new(),
                isp_tags: Vec::new(),
                weight: 100,
                max_conns: 1000,
                probe_port: None,
                probe_tls: false,
                enabled: true,
            }],
            backup_pool_id: Some(GslbPoolId::new("pool-bk")),
            max_answers: 1,
            ttl_secs: 30,
            overload_threshold_bps: 9000,
            error_5xx_threshold_bps: 1000,
            health_check: HealthCheckConfig::default(),
            fail_open: true,
        })
        .await?;
    store
        .upsert_dns_zone(DnsZoneConfig {
            id: DnsZoneId::new("z-fail"),
            tenant_id: tenant_id.clone(),
            origin: "failover.bench.test".to_owned(),
            primary_ns: "ns1.failover.bench.test".to_owned(),
            admin_mbox: "hostmaster.failover.bench.test".to_owned(),
            soa_serial: 1,
            refresh_secs: 3600,
            retry_secs: 600,
            expire_secs: 86_400,
            minimum_ttl_secs: 60,
            ns_records: vec!["ns1.failover.bench.test".to_owned()],
            dnssec_enabled: false,
            enabled: true,
        })
        .await?;
    store
        .upsert_dns_record(DnsRecordConfig {
            id: DnsRecordId::new("r-vip"),
            zone_id: DnsZoneId::new("z-fail"),
            tenant_id,
            name: "vip".to_owned(),
            ttl: 30,
            geo_view: None,
            asn_filter: Vec::new(),
            enabled: true,
            data: DnsRecordData::GslbPool {
                pool_id: GslbPoolId::new("pool-prim"),
                synthesize_https: false,
                https_alpn: Vec::new(),
                https_port: None,
            },
        })
        .await?;

    let dns_node_id = NodeId::new("dns-bench-01");
    let dns_jt = ca
        .issue_join_token(
            Some(dns_node_id.clone()),
            nozdormu_proto::NodeRole::Dns,
            300,
        )
        .await?;
    let dns_cfg = DnsConfig {
        mode: DnsMode::Cluster,
        workers: Some(2),
        drain_timeout_secs: 2,
        log_level: "error".to_owned(),
        log_format: "text".to_owned(),
        listeners: DnsListenersConfig {
            udp: vec![SocketAddr::from(([127, 0, 0, 1], 0))],
            udp_workers: 1,
            ..Default::default()
        },
        rrl: DnsRrlConfig {
            enabled: false,
            ..Default::default()
        },
        forward: nozdormu_dns::DnsForwardConfig::default(),
        observability: nozdormu_dns::DnsObservabilityConfig::default(),
        prober: DnsProberConfig {
            enabled: false,
            ..Default::default()
        },
        cluster: Some(DnsClusterConfig {
            node_id: dns_node_id.as_str().to_owned(),
            state_dir: dir.path().join("dns_state"),
            enroll_url: format!("https://127.0.0.1:{}", hub_handle.enroll_addr().port()),
            watch_url: format!("https://127.0.0.1:{}", hub_handle.mtls_addr().port()),
            join_token: Some(dns_jt.raw_token.expose_secret().to_owned()),
            join_token_path: None,
            ctrl_ca_pem: Some(ca.ca_cert_pem().to_owned()),
            ctrl_ca_path: None,
            snapshot_key_path: None,
            heartbeat_interval_ms: 100,
            reconnect_base_delay_ms: 50,
            reconnect_max_delay_ms: 200,
        }),
        ..Default::default()
    };

    let dns_handle = DnsRuntime::start(&dns_cfg).await?;
    let dns_udp = *dns_handle
        .udp_addrs()
        .first()
        .ok_or("missing DNS UDP addr")?;
    let q_wire = build_wire_query("vip.failover.bench.test.", RecordType::A, false, None)?;
    let probe_sock = UdpSocket::bind("127.0.0.1:0").await?;
    let mut buf = [0u8; 2048];

    // Wait until initial snapshot returns primary VIP 10.10.1.1
    let init_deadline = Instant::now() + Duration::from_secs(5);
    loop {
        if Instant::now() >= init_deadline {
            return Err("DNS node did not sync primary VIP within timeout".into());
        }
        probe_sock.send_to(&q_wire, dns_udp).await?;
        if let Ok(Ok((n, _))) =
            tokio::time::timeout(Duration::from_millis(200), probe_sock.recv_from(&mut buf)).await
            && let Ok(msg) = decode_message(&buf[..n])
            && msg.answers.first().map(|r| &r.rdata) == Some(&RData::A(Ipv4Addr::new(10, 10, 1, 1)))
        {
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }

    // Trigger 5xx circuit break on edge node and measure end-to-end convergence to backup VIP
    let t0 = Instant::now();
    edge_tx
        .send(Bytes::from(encode_frame(
            &EdgeToCtrlFrame::MetricsAggregate {
                node_id: edge_node_id,
                window_secs: 10,
                sites: vec![SiteMetricsSummary {
                    site_id: SiteId::new("site-bench"),
                    requests_total: 100,
                    status_5xx: 25,
                    ..Default::default()
                }],
            },
        )?))
        .await?;

    let conv_deadline = Instant::now() + Duration::from_secs(5);
    let convergence_ms = loop {
        if Instant::now() >= conv_deadline {
            return Err("GSLB failover did not converge to backup VIP within timeout".into());
        }
        probe_sock.send_to(&q_wire, dns_udp).await?;
        if let Ok(Ok((n, _))) =
            tokio::time::timeout(Duration::from_millis(200), probe_sock.recv_from(&mut buf)).await
            && let Ok(msg) = decode_message(&buf[..n])
            && msg.answers.first().map(|r| &r.rdata)
                == Some(&RData::A(Ipv4Addr::new(198, 51, 100, 1)))
        {
            break t0.elapsed().as_secs_f64() * 1000.0;
        }
        tokio::time::sleep(Duration::from_millis(2)).await;
    };

    drop(edge_tx);
    edge_drain.abort();
    let _ = dns_handle.shutdown().await;
    hub_handle.shutdown().await;

    Ok(ConvergenceReport {
        scenario: "gslb_failover_convergence",
        convergence_ms,
        initial_vip: "10.10.1.1".to_owned(),
        backup_vip: "198.51.100.1".to_owned(),
    })
}

#[allow(clippy::cast_precision_loss)]
fn summarize_report(
    scenario: &'static str,
    requests: usize,
    concurrency: usize,
    total_bytes: u64,
    elapsed: Duration,
    mut latencies_us: Vec<u64>,
) -> ScenarioReport {
    latencies_us.sort_unstable();
    let elapsed_secs = elapsed.as_secs_f64().max(1e-9);
    let elapsed_ms = elapsed_secs * 1000.0;
    let qps = requests as f64 / elapsed_secs;

    ScenarioReport {
        scenario,
        requests,
        concurrency,
        total_bytes,
        elapsed_ms,
        qps,
        p50_us: percentile(&latencies_us, 50),
        p95_us: percentile(&latencies_us, 95),
        p99_us: percentile(&latencies_us, 99),
        max_us: latencies_us.last().copied().unwrap_or(0),
    }
}

fn percentile(sorted: &[u64], pct: usize) -> u64 {
    if sorted.is_empty() {
        return 0;
    }
    let idx = (sorted.len().saturating_sub(1) * pct) / 100;
    sorted[idx]
}

#[allow(clippy::cast_precision_loss)]
fn print_summary(summary: &BenchSummary, as_json: bool) -> BenchResult<()> {
    let mut out = io::stdout();
    if as_json {
        writeln!(out, "{}", serde_json::to_string_pretty(summary)?)?;
        return Ok(());
    }

    writeln!(
        out,
        "NozdormuCDN DNS Benchmark (requests={}, concurrency={}, warmup={})",
        summary.requests_per_scenario, summary.concurrency, summary.warmup
    )?;
    writeln!(
        out,
        "{:<26} {:>10} {:>10} {:>10} {:>10} {:>10} {:>10}",
        "Scenario", "QPS", "Elapsed(ms)", "p50(us)", "p95(us)", "p99(us)", "max(us)"
    )?;
    writeln!(out, "{}", "-".repeat(92))?;
    for s in &summary.scenarios {
        writeln!(
            out,
            "{:<26} {:>10.1} {:>10.2} {:>10} {:>10} {:>10} {:>10}",
            s.scenario, s.qps, s.elapsed_ms, s.p50_us, s.p95_us, s.p99_us, s.max_us,
        )?;
    }
    writeln!(out, "{}", "-".repeat(92))?;
    writeln!(
        out,
        "{:<26} convergence={:.2} ms ({} -> {})",
        summary.failover_convergence.scenario,
        summary.failover_convergence.convergence_ms,
        summary.failover_convergence.initial_vip,
        summary.failover_convergence.backup_vip,
    )?;
    Ok(())
}
