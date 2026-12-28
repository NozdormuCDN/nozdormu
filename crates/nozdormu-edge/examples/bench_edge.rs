//! Reproducible local throughput & tail-latency benchmark suite for `nozdormu-edge`.
//!
//! Spins up an in-process async HTTP origin and a real `nozdormu-edge` runtime (TLS H2 + QUIC H3)
//! and benchmarks four core CDN data-plane scenarios:
//! 1. Cache HIT (L1 S3-FIFO) over HTTPS/HTTP2
//! 2. Upstream Proxy Passthrough (Uncached / MISS) over HTTPS/HTTP2
//! 3. Full Security & Transform Pipeline (ACL + GCRA + `dredge` Rules + `zephrys` WAF + Gzip)
//! 4. HTTP/3 (QUIC `quinn` + `h3` Cache HIT)

use std::convert::Infallible;
use std::io::{self, Write as _};
use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, Instant};

use bytes::{Buf as _, Bytes};
use clap::Parser;
use http::header::{ACCEPT_ENCODING, CACHE_CONTROL, CONTENT_TYPE, HOST};
use http::{Method, Request, Response, StatusCode};
use http_body_util::{BodyExt as _, Empty, Full};
use hyper::body::Incoming;
use hyper::client::conn::http2;
use hyper::service::service_fn;
use hyper_util::rt::{TokioExecutor, TokioIo};
use mimalloc::MiMalloc;

#[global_allocator]
static GLOBAL: MiMalloc = MiMalloc;
use hyper_util::server::conn::auto;
use nozdormu_edge::{
    EdgeConfig, EdgeMode, EdgeRuntime, EdgeServerHandle, ListenersConfig, StandaloneCacheConfig,
    StandaloneCertConfig, StandaloneHealthCheckConfig, StandaloneLbPolicy,
    StandaloneSiteCachePolicy, StandaloneSiteConfig, StandaloneSiteGovernanceConfig,
    StandaloneUpstreamConfig, StandaloneWafProfileConfig, TlsConfig, UpstreamEndpointConfig,
};
use nozdormu_edge_waf::compute_bundle_sha256;
use nozdormu_proto::tls::pqc_priority_provider;
use nozdormu_proto::{
    CompressionConfig, EdgeRuleAction, EdgeRuleConfig, IpAclConfig, RateLimitConfig, RateLimitKey,
    SiteWafBinding, WafMode, WafProfileId,
};
use rustls::ClientConfig;
use rustls::pki_types::{CertificateDer, ServerName};
use serde::Serialize;
use tokio::net::{TcpListener, TcpStream};
use tokio_rustls::TlsConnector;

type BenchResult<T> = Result<T, Box<dyn std::error::Error + Send + Sync>>;

#[derive(Debug, Parser)]
#[command(
    name = "bench_edge",
    about = "Reproducible local data-plane benchmark for nozdormu-edge"
)]
struct BenchCli {
    /// Measured requests per scenario.
    #[arg(long, default_value_t = 2000)]
    requests: usize,

    /// Concurrent worker tasks per scenario.
    #[arg(long, default_value_t = 16)]
    concurrency: usize,

    /// Unmeasured warmup requests per scenario.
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
    rps: f64,
    throughput_mb_s: f64,
    p50_us: u64,
    p95_us: u64,
    p99_us: u64,
    max_us: u64,
}

#[derive(Debug, Serialize)]
struct BenchSummary {
    requests_per_scenario: usize,
    concurrency: usize,
    warmup: usize,
    scenarios: Vec<ScenarioReport>,
}

#[derive(Debug)]
struct AcceptAnyCert;

impl rustls::client::danger::ServerCertVerifier for AcceptAnyCert {
    fn verify_server_cert(
        &self,
        _end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: rustls_pki_types::UnixTime,
    ) -> Result<rustls::client::danger::ServerCertVerified, rustls::Error> {
        Ok(rustls::client::danger::ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls12_signature(
            message,
            cert,
            dss,
            &pqc_priority_provider().signature_verification_algorithms,
        )
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls13_signature(
            message,
            cert,
            dss,
            &pqc_priority_provider().signature_verification_algorithms,
        )
    }

    fn supported_verify_schemes(&self) -> Vec<rustls::SignatureScheme> {
        pqc_priority_provider()
            .signature_verification_algorithms
            .supported_schemes()
    }
}

fn main() -> std::process::ExitCode {
    let cli = BenchCli::parse();
    match run_bench(&cli) {
        Ok(()) => std::process::ExitCode::SUCCESS,
        Err(err) => {
            let _ = writeln!(io::stderr(), "bench_edge error: {err}");
            std::process::ExitCode::FAILURE
        }
    }
}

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
        let origin_addr = spawn_bench_origin().await?;
        let handle = start_bench_edge(origin_addr)?;
        let https_addr = handle
            .https_addrs()
            .first()
            .copied()
            .ok_or("missing HTTPS listener")?;
        let h3_addr = handle
            .h3_addrs()
            .first()
            .copied()
            .ok_or("missing H3 listener")?;

        let mut scenarios = Vec::with_capacity(4);

        // 1. Cache HIT (L1 S3-FIFO) over HTTPS/H2
        scenarios.push(
            bench_h2_scenario(
                "cache_hit_l1_s3fifo_h2",
                https_addr,
                "cache.bench.local",
                "/static/4k.bin",
                None,
                requests,
                concurrency,
                warmup,
            )
            .await?,
        );

        // 2. Upstream Proxy Passthrough (Uncached / MISS) over HTTPS/H2
        scenarios.push(
            bench_h2_scenario(
                "upstream_passthrough_miss_h2",
                https_addr,
                "miss.bench.local",
                "/dynamic/4k.bin",
                None,
                requests,
                concurrency,
                warmup,
            )
            .await?,
        );

        // 3. Full Security & Transform Pipeline (ACL + GCRA + dredge + WAF + Gzip) over HTTPS/H2
        scenarios.push(
            bench_h2_scenario(
                "full_security_transform_h2",
                https_addr,
                "sec.bench.local",
                "/legacy/compressible.txt",
                Some("gzip"),
                requests,
                concurrency,
                warmup,
            )
            .await?,
        );

        // 4. HTTP/3 (QUIC quinn + h3 Cache HIT)
        scenarios.push(
            bench_h3_scenario(
                "http3_cache_hit_quic",
                h3_addr,
                "cache.bench.local",
                "/static/4k.bin",
                requests,
                concurrency,
                warmup,
            )
            .await?,
        );

        handle.shutdown().await;

        let summary = BenchSummary {
            requests_per_scenario: requests,
            concurrency,
            warmup,
            scenarios,
        };
        print_summary(&summary, cli.json)?;
        Ok(())
    })
}

async fn spawn_bench_origin() -> BenchResult<SocketAddr> {
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let addr = listener.local_addr()?;

    let static_payload = Bytes::from(vec![b'A'; 4096]);
    let compressible_payload =
        Bytes::from("NozdormuCDN-benchmark-compressible-payload-".repeat(96));

    tokio::spawn(async move {
        let server = auto::Builder::new(TokioExecutor::new());
        while let Ok((stream, _)) = listener.accept().await {
            let _ = stream.set_nodelay(true);
            let server = server.clone();
            let static_payload = static_payload.clone();
            let compressible_payload = compressible_payload.clone();
            tokio::spawn(async move {
                let svc = service_fn(move |req: Request<Incoming>| {
                    let static_payload = static_payload.clone();
                    let compressible_payload = compressible_payload.clone();
                    async move {
                        let resp = match req.uri().path() {
                            "/static/4k.bin" => Response::builder()
                                .status(StatusCode::OK)
                                .header(CONTENT_TYPE, "application/octet-stream")
                                .header(CACHE_CONTROL, "public, max-age=300")
                                .body(Full::new(static_payload).map_err(|e| match e {}).boxed()),
                            "/v2/compressible.txt" => Response::builder()
                                .status(StatusCode::OK)
                                .header(CONTENT_TYPE, "text/plain; charset=utf-8")
                                .header(CACHE_CONTROL, "no-store")
                                .body(
                                    Full::new(compressible_payload)
                                        .map_err(|e| match e {})
                                        .boxed(),
                                ),
                            _ => Response::builder()
                                .status(StatusCode::OK)
                                .header(CONTENT_TYPE, "application/octet-stream")
                                .header(CACHE_CONTROL, "no-store")
                                .body(Full::new(static_payload).map_err(|e| match e {}).boxed()),
                        };
                        Ok::<_, Infallible>(resp.unwrap_or_else(|_| {
                            Response::new(Full::new(Bytes::new()).map_err(|e| match e {}).boxed())
                        }))
                    }
                });
                let _ = server.serve_connection(TokioIo::new(stream), svc).await;
            });
        }
    });

    Ok(addr)
}

#[allow(clippy::too_many_lines)]
fn start_bench_edge(origin_addr: SocketAddr) -> BenchResult<EdgeServerHandle> {
    let subjects = vec![
        "cache.bench.local".to_owned(),
        "miss.bench.local".to_owned(),
        "sec.bench.local".to_owned(),
    ];
    let pqc_key = rcgen::KeyPair::generate_for(&rcgen::PKCS_ML_DSA_65)?;
    let pqc_cert = rcgen::CertificateParams::new(subjects.clone())?.self_signed(&pqc_key)?;
    let pqc_cert_pem = pqc_cert.pem();
    let pqc_key_pem = pqc_key.serialize_pem();

    let rcgen::CertifiedKey {
        cert: ecdsa_cert,
        signing_key: ecdsa_key,
    } = rcgen::generate_simple_self_signed(subjects.clone())?;
    let ecdsa_cert_pem = ecdsa_cert.pem();
    let ecdsa_key_pem = ecdsa_key.serialize_pem();

    let waf_directives = r#"
SecRuleEngine On
SecRule REQUEST_URI "@contains /blocked-attack" "id:7001,phase:1,deny,status:403,msg:'bench block'"
"#;
    let waf_bundle = vec![("/waf.conf".to_owned(), waf_directives.as_bytes().to_vec())];
    let waf_sha = compute_bundle_sha256(&waf_bundle);

    let cfg = EdgeConfig {
        mode: EdgeMode::Standalone,
        workers: None,
        drain_timeout_secs: 3,
        reuse_port: true,
        listeners_per_addr: 1,
        log_level: "error".to_owned(),
        listeners: ListenersConfig {
            http: vec![],
            https: vec![SocketAddr::from(([127, 0, 0, 1], 0))],
        },
        h3_listen_addrs: vec![SocketAddr::from(([127, 0, 0, 1], 0))],
        tls: TlsConfig {
            auto_tls: None,
            pqc_strict: false,
            fallback_cert: None,
            fallback_certs: Vec::new(),
            certificates: vec![
                StandaloneCertConfig {
                    id: "bench-cert-mldsa65".to_owned(),
                    subjects: subjects.clone(),
                    cert_pem: Some(pqc_cert_pem),
                    cert_path: None,
                    key_pem: Some(pqc_key_pem),
                    key_path: None,
                },
                StandaloneCertConfig {
                    id: "bench-cert-ecdsa".to_owned(),
                    subjects,
                    cert_pem: Some(ecdsa_cert_pem),
                    cert_path: None,
                    key_pem: Some(ecdsa_key_pem),
                    key_path: None,
                },
            ],
        },
        cache: StandaloneCacheConfig {
            enabled: true,
            l1_max_bytes: 32 * 1024 * 1024,
            l1_max_entries: 4096,
            shards: 8,
            ..Default::default()
        },
        upstreams: vec![StandaloneUpstreamConfig {
            id: "origin".to_owned(),
            endpoints: vec![UpstreamEndpointConfig {
                addr: origin_addr.to_string(),
                weight: 1,
                tls: false,
            }],
            lb_policy: StandaloneLbPolicy::P2cEwma,
            health_check: StandaloneHealthCheckConfig {
                enabled: false,
                ..Default::default()
            },
            origin_sni: None,
            origin_mtls: None,
            pqc_strict: false,
        }],
        waf_profiles: vec![StandaloneWafProfileConfig {
            id: "bench-waf".to_owned(),
            content_sha256: Some(waf_sha),
            directives: Some(waf_directives.to_owned()),
            files: Vec::new(),
            ..Default::default()
        }],
        sites: vec![
            StandaloneSiteConfig {
                id: "site-cache".to_owned(),
                hosts: vec!["cache.bench.local".to_owned()],
                upstream_pool: "origin".to_owned(),
                origin_shield: None,
                h3_alt_svc: true,
                cache_policy: Some(StandaloneSiteCachePolicy {
                    enabled: true,
                    default_ttl_secs: 300,
                    ..Default::default()
                }),
            },
            StandaloneSiteConfig {
                id: "site-miss".to_owned(),
                hosts: vec!["miss.bench.local".to_owned()],
                upstream_pool: "origin".to_owned(),
                origin_shield: None,
                h3_alt_svc: false,
                cache_policy: Some(StandaloneSiteCachePolicy {
                    enabled: false,
                    ..Default::default()
                }),
            },
            StandaloneSiteConfig {
                id: "site-sec".to_owned(),
                hosts: vec!["sec.bench.local".to_owned()],
                upstream_pool: "origin".to_owned(),
                origin_shield: None,
                h3_alt_svc: false,
                cache_policy: Some(StandaloneSiteCachePolicy {
                    enabled: false,
                    ..Default::default()
                }),
            },
        ],
        site_governance: vec![StandaloneSiteGovernanceConfig {
            site_id: "site-sec".to_owned(),
            acl: IpAclConfig {
                allow_cidrs: vec!["127.0.0.0/8".to_owned()],
                deny_cidrs: Vec::new(),
                default_allow: false,
            },
            rate_limit: Some(RateLimitConfig {
                requests_per_sec: 1_000_000,
                burst: 1_000_000,
                key_by: RateLimitKey::ClientIp,
            }),
            rules: vec![EdgeRuleConfig {
                id: 1,
                priority: 10,
                match_host: None,
                path_regex: r"^/legacy/(.*)$".to_owned(),
                caseless: false,
                action: EdgeRuleAction::RewritePath {
                    template: "/v2/$1".to_owned(),
                },
            }],
            compression: CompressionConfig {
                gzip: true,
                brotli: true,
                min_bytes: 128,
                level: 4,
            },
            waf: SiteWafBinding {
                profile_id: Some(WafProfileId::new("bench-waf")),
                mode: WafMode::On,
                disabled_rule_ids: Vec::new(),
                disabled_rule_ranges: Vec::new(),
                disabled_tags: Vec::new(),
            },
            ..Default::default()
        }],
        ..Default::default()
    };

    Ok(EdgeRuntime::start(&cfg)?)
}

#[allow(clippy::too_many_arguments)]
async fn bench_h2_scenario(
    scenario: &'static str,
    addr: SocketAddr,
    host: &'static str,
    path: &'static str,
    accept_encoding: Option<&'static str>,
    total_requests: usize,
    concurrency: usize,
    warmup: usize,
) -> BenchResult<ScenarioReport> {
    let mut tls_cfg = ClientConfig::builder_with_provider(pqc_priority_provider())
        .with_safe_default_protocol_versions()?
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(AcceptAnyCert))
        .with_no_client_auth();
    tls_cfg.alpn_protocols = vec![b"h2".to_vec()];
    let connector = TlsConnector::from(Arc::new(tls_cfg));

    let mut senders = Vec::with_capacity(concurrency);
    let mut drivers = Vec::with_capacity(concurrency);
    for _ in 0..concurrency {
        let tcp = TcpStream::connect(addr).await?;
        let _ = tcp.set_nodelay(true);
        let tls = connector.connect(ServerName::try_from(host)?, tcp).await?;
        let (sender, conn) = http2::handshake(TokioExecutor::new(), TokioIo::new(tls)).await?;
        senders.push(sender);
        drivers.push(tokio::spawn(async move {
            let _ = conn.await;
        }));
    }

    // Sequential warmup primes L1 cache before concurrent measurements
    if let Some(first_sender) = senders.first_mut() {
        for _ in 0..warmup {
            let mut builder = Request::builder()
                .method(Method::GET)
                .uri(path)
                .header(HOST, host);
            if let Some(ae) = accept_encoding {
                builder = builder.header(ACCEPT_ENCODING, ae);
            }
            let resp = first_sender
                .send_request(builder.body(Empty::<Bytes>::new())?)
                .await?;
            if resp.status() != StatusCode::OK {
                return Err(format!("warmup returned unexpected status {}", resp.status()).into());
            }
            let _ = resp.into_body().collect().await?;
        }
    }

    let counter = Arc::new(AtomicUsize::new(0));
    let mut worker_tasks = Vec::with_capacity(concurrency);
    let bench_start = Instant::now();

    for mut sender in senders {
        let counter = Arc::clone(&counter);
        worker_tasks.push(tokio::spawn(async move {
            let mut latencies_us = Vec::with_capacity(total_requests / concurrency + 16);
            let mut bytes_received = 0u64;
            loop {
                let idx = counter.fetch_add(1, Ordering::Relaxed);
                if idx >= total_requests {
                    break;
                }
                let t0 = Instant::now();
                let mut builder = Request::builder()
                    .method(Method::GET)
                    .uri(path)
                    .header(HOST, host);
                if let Some(ae) = accept_encoding {
                    builder = builder.header(ACCEPT_ENCODING, ae);
                }
                let resp = sender
                    .send_request(builder.body(Empty::<Bytes>::new())?)
                    .await?;
                if resp.status() != StatusCode::OK {
                    return Err::<_, Box<dyn std::error::Error + Send + Sync>>(
                        format!("scenario {scenario} got status {}", resp.status()).into(),
                    );
                }
                let body = resp.into_body().collect().await?.to_bytes();
                bytes_received = bytes_received.saturating_add(body.len() as u64);
                let elapsed_us = u64::try_from(t0.elapsed().as_micros()).unwrap_or(u64::MAX);
                latencies_us.push(elapsed_us);
            }
            Ok((latencies_us, bytes_received))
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
    for driver in drivers {
        driver.abort();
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

async fn bench_h3_scenario(
    scenario: &'static str,
    addr: SocketAddr,
    host: &'static str,
    path: &'static str,
    total_requests: usize,
    concurrency: usize,
    warmup: usize,
) -> BenchResult<ScenarioReport> {
    let mut tls_cfg = ClientConfig::builder_with_provider(pqc_priority_provider())
        .with_protocol_versions(&[&rustls::version::TLS13])?
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(AcceptAnyCert))
        .with_no_client_auth();
    tls_cfg.alpn_protocols = vec![b"h3".to_vec()];

    let quic_crypto = quinn::crypto::rustls::QuicClientConfig::try_from(tls_cfg)?;
    let client_cfg = quinn::ClientConfig::new(Arc::new(quic_crypto));
    let mut endpoint = quinn::Endpoint::client(SocketAddr::from(([127, 0, 0, 1], 0)))?;
    endpoint.set_default_client_config(client_cfg);

    let mut senders = Vec::with_capacity(concurrency);
    let mut drivers = Vec::with_capacity(concurrency);
    for _ in 0..concurrency {
        let conn = endpoint.connect(addr, host)?.await?;
        let (mut driver, send_req) = h3::client::new(h3_quinn::Connection::new(conn)).await?;
        senders.push(send_req);
        drivers.push(tokio::spawn(async move {
            let _ = std::future::poll_fn(|cx| driver.poll_close(cx)).await;
        }));
    }

    let uri = format!("https://{host}{path}");
    if let Some(first_sender) = senders.first_mut() {
        for _ in 0..warmup {
            let req = Request::builder().method(Method::GET).uri(&uri).body(())?;
            let mut stream = first_sender.send_request(req).await?;
            stream.finish().await?;
            let resp = stream.recv_response().await?;
            if resp.status() != StatusCode::OK {
                return Err(
                    format!("H3 warmup returned unexpected status {}", resp.status()).into(),
                );
            }
            while let Some(mut chunk) = stream.recv_data().await? {
                chunk.advance(chunk.remaining());
            }
        }
    }

    let counter = Arc::new(AtomicUsize::new(0));
    let mut worker_tasks = Vec::with_capacity(concurrency);
    let bench_start = Instant::now();

    for mut send_req in senders {
        let counter = Arc::clone(&counter);
        let uri = uri.clone();
        worker_tasks.push(tokio::spawn(async move {
            let mut latencies_us = Vec::with_capacity(total_requests / concurrency + 16);
            let mut bytes_received = 0u64;
            loop {
                let idx = counter.fetch_add(1, Ordering::Relaxed);
                if idx >= total_requests {
                    break;
                }
                let t0 = Instant::now();
                let req = Request::builder().method(Method::GET).uri(&uri).body(())?;
                let mut stream = send_req.send_request(req).await?;
                stream.finish().await?;
                let resp = stream.recv_response().await?;
                if resp.status() != StatusCode::OK {
                    return Err::<_, Box<dyn std::error::Error + Send + Sync>>(
                        format!("scenario {scenario} got status {}", resp.status()).into(),
                    );
                }
                while let Some(mut chunk) = stream.recv_data().await? {
                    let len = chunk.remaining();
                    chunk.advance(len);
                    bytes_received = bytes_received.saturating_add(len as u64);
                }
                let elapsed_us = u64::try_from(t0.elapsed().as_micros()).unwrap_or(u64::MAX);
                latencies_us.push(elapsed_us);
            }
            Ok((latencies_us, bytes_received))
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

    for driver in drivers {
        driver.abort();
    }
    endpoint.close(quinn::VarInt::from_u32(0), b"bench done");
    endpoint.wait_idle().await;

    Ok(summarize_report(
        scenario,
        total_requests,
        concurrency,
        total_bytes,
        elapsed,
        all_latencies,
    ))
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
    let rps = requests as f64 / elapsed_secs;
    let throughput_mb_s = (total_bytes as f64 / (1024.0 * 1024.0)) / elapsed_secs;

    ScenarioReport {
        scenario,
        requests,
        concurrency,
        total_bytes,
        elapsed_ms,
        rps,
        throughput_mb_s,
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
        "NozdormuCDN Edge Benchmark (requests={}, concurrency={}, warmup={})",
        summary.requests_per_scenario, summary.concurrency, summary.warmup
    )?;
    writeln!(
        out,
        "{:<32} {:>10} {:>10} {:>10} {:>10} {:>10} {:>10}",
        "Scenario", "RPS", "MB/s", "p50(ms)", "p95(ms)", "p99(ms)", "max(ms)"
    )?;
    writeln!(out, "{}", "-".repeat(98))?;
    for s in &summary.scenarios {
        writeln!(
            out,
            "{:<32} {:>10.1} {:>10.2} {:>10.3} {:>10.3} {:>10.3} {:>10.3}",
            s.scenario,
            s.rps,
            s.throughput_mb_s,
            s.p50_us as f64 / 1000.0,
            s.p95_us as f64 / 1000.0,
            s.p99_us as f64 / 1000.0,
            s.max_us as f64 / 1000.0,
        )?;
    }
    Ok(())
}
