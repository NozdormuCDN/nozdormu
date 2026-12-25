#![forbid(unsafe_code)]
#![allow(
    clippy::print_stdout,
    clippy::print_stderr,
    clippy::unwrap_used,
    clippy::expect_used
)]
//! High-concurrency UDP & TCP DNS load generator emitting structured JSON stats for
//! apples-to-apples `CoreDNS` vs `nozdormu-dns` benchmarking.

use std::net::SocketAddr;
use std::str::FromStr;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::time::{Duration, Instant};

use clap::Parser;
use nozdormu_dns_wire::{
    DnsHeader, DnsMessage, DnsName, DnsQuestion, Edns0Opt, Opcode, RCode, RecordClass, RecordType,
    decode_message, encode_message, encode_tcp_frame,
};
use serde::Serialize;
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
use tokio::net::{TcpStream, UdpSocket};
use tokio::sync::Mutex;

#[derive(Debug, Parser)]
struct Cli {
    /// Target DNS server `IP:port`.
    #[arg(long)]
    server: SocketAddr,
    /// Protocol (`udp` or `tcp`).
    #[arg(long, default_value = "udp")]
    protocol: String,
    /// Concurrent worker count.
    #[arg(long, default_value_t = 64)]
    concurrency: usize,
    /// Measured duration in seconds.
    #[arg(long, default_value_t = 10)]
    duration_secs: u64,
    /// Warmup duration in seconds.
    #[arg(long, default_value_t = 3)]
    warmup_secs: u64,
    /// Per-query timeout in milliseconds.
    #[arg(long, default_value_t = 1000)]
    timeout_ms: u64,
    /// Query record type (`A`, `AAAA`, `SRV`, `PTR`, `TXT`).
    #[arg(long, default_value = "A")]
    qtype: String,
    /// Comma-separated or repeated query domain names.
    #[arg(long, required = true)]
    qnames: Vec<String>,
}

#[derive(Debug, Default)]
struct Counters {
    noerror: AtomicU64,
    nxdomain: AtomicU64,
    other_rcode: AtomicU64,
    timeouts: AtomicU64,
}

#[derive(Debug, Serialize)]
struct BenchOutput {
    server: String,
    protocol: String,
    concurrency: usize,
    duration_secs: f64,
    total_ok: u64,
    qps: f64,
    noerror: u64,
    nxdomain: u64,
    other_rcode: u64,
    timeouts: u64,
    p50_us: f64,
    p90_us: f64,
    p99_us: f64,
    p999_us: f64,
}

fn build_query_wire(id: u16, qname: &DnsName, qtype: RecordType) -> Vec<u8> {
    let msg = DnsMessage {
        header: DnsHeader {
            id,
            qr: false,
            opcode: Opcode::Query,
            aa: false,
            tc: false,
            rd: true,
            ra: false,
            z: false,
            ad: false,
            cd: false,
            rcode: RCode::NoError,
            qd_count: 1,
            an_count: 0,
            ns_count: 0,
            ar_count: 1,
        },
        questions: vec![DnsQuestion {
            name: qname.clone(),
            qtype,
            qclass: RecordClass::IN,
        }],
        answers: Vec::new(),
        authorities: Vec::new(),
        additionals: Vec::new(),
        edns: Some(Edns0Opt {
            udp_payload_size: 1232,
            extended_rcode: 0,
            version: 0,
            do_bit: false,
            options: Vec::new(),
        }),
    };
    encode_message(&msg, 1232).expect("encode query")
}

#[allow(clippy::too_many_lines)]
#[tokio::main(flavor = "multi_thread")]
async fn main() {
    let cli = Cli::parse();
    let qtype = RecordType::from_str(&cli.qtype).expect("valid qtype");
    let mut names = Vec::new();
    for raw in &cli.qnames {
        for part in raw.split(',') {
            let trimmed = part.trim().trim_end_matches('.');
            if !trimmed.is_empty() {
                names.push(DnsName::from_str(trimmed).expect("valid qname"));
            }
        }
    }
    assert!(!names.is_empty(), "at least one qname required");
    let packets: Arc<Vec<Vec<u8>>> = Arc::new(
        names
            .iter()
            .enumerate()
            .map(|(i, n)| {
                let id = u16::try_from((i + 1) & 0xFFFF).unwrap_or(1);
                build_query_wire(id, n, qtype)
            })
            .collect(),
    );

    let stop = Arc::new(AtomicBool::new(false));
    let record = Arc::new(AtomicBool::new(false));
    let counters = Arc::new(Counters::default());
    let samples = Arc::new(Mutex::new(Vec::<u64>::with_capacity(200_000)));
    let timeout = Duration::from_millis(cli.timeout_ms);
    let use_tcp = cli.protocol.eq_ignore_ascii_case("tcp");

    let mut handles = Vec::with_capacity(cli.concurrency);
    for worker_id in 0..cli.concurrency {
        let packets = Arc::clone(&packets);
        let stop = Arc::clone(&stop);
        let record = Arc::clone(&record);
        let counters = Arc::clone(&counters);
        let samples = Arc::clone(&samples);
        let server = cli.server;

        handles.push(tokio::spawn(async move {
            let mut local_samples = Vec::with_capacity(8192);
            let mut seq = worker_id;
            let mut rx_buf = [0u8; 4096];

            if use_tcp {
                let mut stream = TcpStream::connect(server).await.ok();
                if let Some(ref s) = stream {
                    let _ = s.set_nodelay(true);
                }
                while !stop.load(Ordering::Relaxed) {
                    let pkt = &packets[seq % packets.len()];
                    seq = seq.wrapping_add(1);
                    let framed = encode_tcp_frame(pkt).expect("frame");
                    let t0 = Instant::now();
                    let ok = if let Some(ref mut s) = stream {
                        let res = tokio::time::timeout(timeout, async {
                            s.write_all(&framed).await?;
                            let mut lb = [0u8; 2];
                            s.read_exact(&mut lb).await?;
                            let fl = usize::from(u16::from_be_bytes(lb));
                            s.read_exact(&mut rx_buf[..fl]).await?;
                            Ok::<usize, std::io::Error>(fl)
                        })
                        .await;
                        if let Ok(Ok(fl)) = res {
                            Some(fl)
                        } else {
                            stream = TcpStream::connect(server).await.ok();
                            if let Some(ref ns) = stream {
                                let _ = ns.set_nodelay(true);
                            }
                            None
                        }
                    } else {
                        stream = TcpStream::connect(server).await.ok();
                        tokio::time::sleep(Duration::from_millis(5)).await;
                        None
                    };
                    if record.load(Ordering::Relaxed) {
                        match ok {
                            Some(fl) => {
                                let us =
                                    u64::try_from(t0.elapsed().as_micros()).unwrap_or(u64::MAX);
                                if seq.is_multiple_of(8) {
                                    local_samples.push(us);
                                }
                                match decode_message(&rx_buf[..fl]).map(|m| m.header.rcode) {
                                    Ok(RCode::NoError) => {
                                        counters.noerror.fetch_add(1, Ordering::Relaxed);
                                    }
                                    Ok(RCode::NxDomain) => {
                                        counters.nxdomain.fetch_add(1, Ordering::Relaxed);
                                    }
                                    _ => {
                                        counters.other_rcode.fetch_add(1, Ordering::Relaxed);
                                    }
                                }
                            }
                            None => {
                                counters.timeouts.fetch_add(1, Ordering::Relaxed);
                            }
                        }
                    }
                }
            } else {
                let bind_addr = if server.is_ipv4() {
                    SocketAddr::from(([0, 0, 0, 0], 0))
                } else {
                    SocketAddr::from(([0u16; 8], 0))
                };
                let sock = UdpSocket::bind(bind_addr).await.expect("bind udp");
                sock.connect(server).await.expect("connect udp");
                while !stop.load(Ordering::Relaxed) {
                    let pkt = &packets[seq % packets.len()];
                    seq = seq.wrapping_add(1);
                    let t0 = Instant::now();
                    let _ = sock.send(pkt).await;
                    let recv = tokio::time::timeout(timeout, sock.recv(&mut rx_buf)).await;
                    if record.load(Ordering::Relaxed) {
                        match recv {
                            Ok(Ok(n)) if n >= 12 => {
                                let us =
                                    u64::try_from(t0.elapsed().as_micros()).unwrap_or(u64::MAX);
                                if seq.is_multiple_of(8) {
                                    local_samples.push(us);
                                }
                                let rcode = u16::from(rx_buf[3] & 0x0F);
                                match rcode {
                                    0 => {
                                        counters.noerror.fetch_add(1, Ordering::Relaxed);
                                    }
                                    3 => {
                                        counters.nxdomain.fetch_add(1, Ordering::Relaxed);
                                    }
                                    _ => {
                                        counters.other_rcode.fetch_add(1, Ordering::Relaxed);
                                    }
                                }
                            }
                            _ => {
                                counters.timeouts.fetch_add(1, Ordering::Relaxed);
                            }
                        }
                    }
                }
            }

            if !local_samples.is_empty() {
                samples.lock().await.extend(local_samples);
            }
        }));
    }

    if cli.warmup_secs > 0 {
        tokio::time::sleep(Duration::from_secs(cli.warmup_secs)).await;
    }
    let start = Instant::now();
    record.store(true, Ordering::Release);
    tokio::time::sleep(Duration::from_secs(cli.duration_secs)).await;
    stop.store(true, Ordering::Release);
    let elapsed = start.elapsed().as_secs_f64();

    for h in handles {
        let _ = h.await;
    }

    let mut s = samples.lock().await;
    s.sort_unstable();
    let pct = |p: f64| -> f64 {
        if s.is_empty() {
            return 0.0;
        }
        #[allow(
            clippy::cast_precision_loss,
            clippy::cast_possible_truncation,
            clippy::cast_sign_loss
        )]
        let idx = ((s.len() as f64 - 1.0) * p).round() as usize;
        #[allow(clippy::cast_precision_loss)]
        {
            s[idx.min(s.len() - 1)] as f64
        }
    };

    let noerror = counters.noerror.load(Ordering::Relaxed);
    let nxdomain = counters.nxdomain.load(Ordering::Relaxed);
    let other_rcode = counters.other_rcode.load(Ordering::Relaxed);
    let timeouts = counters.timeouts.load(Ordering::Relaxed);
    let total_ok = noerror + nxdomain + other_rcode;
    #[allow(clippy::cast_precision_loss)]
    let qps = (total_ok as f64) / elapsed.max(0.001);

    let out = BenchOutput {
        server: cli.server.to_string(),
        protocol: cli.protocol,
        concurrency: cli.concurrency,
        duration_secs: (elapsed * 1000.0).round() / 1000.0,
        total_ok,
        qps: (qps * 10.0).round() / 10.0,
        noerror,
        nxdomain,
        other_rcode,
        timeouts,
        p50_us: pct(0.50),
        p90_us: pct(0.90),
        p99_us: pct(0.99),
        p999_us: pct(0.999),
    };
    println!("{}", serde_json::to_string(&out).expect("json"));
}
