//! Async recursive upstream DNS forwarder with `Singleflight` coalescing, `UDP` -> `TCP`
//! truncation fallback, encrypted `DoT` (`tls://`), `resolv.conf` parsing, and loop protection.

use std::collections::HashSet;
use std::fs;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::time::{Duration, Instant};

use arc_swap::ArcSwap;
use nozdormu_dns_wire::{
    DnsHeader, DnsMessage, DnsName, DnsQuestion, DnsRecord, Edns0Opt, MAX_TCP_FRAME_LEN, Opcode,
    RCode, RData, RecordClass, RecordType, decode_message, encode_message, encode_tcp_frame,
};
use parking_lot::Mutex;
use rustc_hash::FxHashMap;
use rustls::pki_types::pem::PemObject as _;
use rustls::pki_types::{CertificateDer, ServerName};
use rustls::{ClientConfig, RootCertStore};
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
use tokio::net::{TcpStream, UdpSocket};
use tokio::sync::{Notify, Semaphore};
use tokio_rustls::TlsConnector;
use tokio_rustls::client::TlsStream;
use tracing::{debug, warn};

use crate::cache::{CachedEntry, ForwardCacheKey, ForwardCacheStats, ShardedForwardCache};
use crate::diag::{
    DiagnosticEvent, DiagnosticTracker, LatencyHistogram, LatencyHistogramSnapshot, now_unix_ms,
};
use crate::error::ServerError;

/// Default maximum cached entries in [`ShardedForwardCache`].
pub const DEFAULT_FORWARD_CACHE_MAX_ENTRIES: usize = 65_536;

/// Default maximum concurrent upstream forwarding operations.
pub const DEFAULT_FORWARD_MAX_INFLIGHT: usize = 2048;

/// Maximum external `CNAME` chase hops for `ExternalName` Services.
const MAX_EXTERNAL_CNAME_HOPS: usize = 4;

/// Transport protocol used when querying an upstream recursive resolver.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UpstreamProtocol {
    /// Standard UDP (`:53`) with automatic `TC=1` fallback to TCP.
    Udp,
    /// Plaintext TCP (`:53`).
    Tcp,
    /// Encrypted DNS-over-TLS (`:853`, `RFC 7858`).
    Tls,
}

/// Parsed upstream DNS server target.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UpstreamTarget {
    /// Upstream socket address.
    pub addr: SocketAddr,
    /// Transport protocol.
    pub protocol: UpstreamProtocol,
    /// Optional TLS SNI hostname override (for `tls://ip:853#sni`).
    pub tls_server_name: Option<String>,
}

impl UpstreamTarget {
    /// Parses an upstream specification:
    /// - `"1.1.1.1"` or `"1.1.1.1:53"` or `"udp://1.1.1.1:53"`
    /// - `"tcp://1.1.1.1:53"`
    /// - `"tls://1.1.1.1:853"` or `"tls://1.1.1.1:853#cloudflare-dns.com"`
    ///
    /// # Errors
    ///
    /// Returns [`ServerError::Config`] if the syntax or IP/port is invalid.
    pub fn parse(raw: &str) -> Result<Self, ServerError> {
        let trimmed = raw.trim();
        let (protocol, rest, default_port) = if let Some(s) = trimmed.strip_prefix("tls://") {
            (UpstreamProtocol::Tls, s, 853u16)
        } else if let Some(s) = trimmed.strip_prefix("tcp://") {
            (UpstreamProtocol::Tcp, s, 53u16)
        } else if let Some(s) = trimmed.strip_prefix("udp://") {
            (UpstreamProtocol::Udp, s, 53u16)
        } else {
            (UpstreamProtocol::Udp, trimmed, 53u16)
        };

        let (host_port, tls_server_name) = if let Some((hp, sni)) = rest.split_once('#') {
            let sni_clean = sni.trim();
            (
                hp.trim(),
                (!sni_clean.is_empty()).then(|| sni_clean.to_owned()),
            )
        } else {
            (rest, None)
        };

        let addr = if let Ok(sa) = host_port.parse::<SocketAddr>() {
            sa
        } else if let Ok(ip) = host_port.parse::<IpAddr>() {
            SocketAddr::new(ip, default_port)
        } else {
            return Err(ServerError::Config(format!(
                "invalid upstream DNS target `{raw}` (expected IP or IP:port)"
            )));
        };

        Ok(Self {
            addr,
            protocol,
            tls_server_name,
        })
    }
}

/// Configuration for [`UpstreamForwarder`] and [`ShardedForwardCache`].
#[derive(Debug, Clone)]
pub struct ForwardConfig {
    /// Enable recursive forwarding + TTL cache for non-authoritative queries with `RD=1`.
    pub enabled: bool,
    /// Path to `resolv.conf` used when `upstreams` is empty.
    pub resolv_conf_path: PathBuf,
    /// Explicit upstream targets (e.g. `["tls://1.1.1.1:853#cloudflare-dns.com"]`).
    pub upstreams: Vec<String>,
    /// Additional IP addresses excluded from `resolv.conf` parsing to prevent loops (e.g. `10.43.0.10`).
    pub exclude_ips: Vec<IpAddr>,
    /// Optional PEM root CA bundle for DoT verification (defaults to `webpki-roots`).
    pub ca_pem: Option<String>,
    /// Maximum cached entries.
    pub cache_max_entries: usize,
    /// Minimum positive cache TTL in seconds.
    pub min_ttl_secs: u32,
    /// Maximum positive cache TTL in seconds.
    pub max_ttl_secs: u32,
    /// Maximum `RFC 2308` negative cache TTL (`NXDOMAIN`/`NODATA`) in seconds.
    pub negative_ttl_secs: u32,
    /// Per-upstream query timeout.
    pub timeout: Duration,
    /// Maximum concurrent in-flight forwarded queries.
    pub max_inflight: usize,
}

impl Default for ForwardConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            resolv_conf_path: PathBuf::from("/etc/resolv.conf"),
            upstreams: Vec::new(),
            exclude_ips: Vec::new(),
            ca_pem: None,
            cache_max_entries: DEFAULT_FORWARD_CACHE_MAX_ENTRIES,
            min_ttl_secs: 1,
            max_ttl_secs: 30,
            negative_ttl_secs: 30,
            timeout: Duration::from_secs(2),
            max_inflight: DEFAULT_FORWARD_MAX_INFLIGHT,
        }
    }
}

/// Per-upstream target telemetry snapshot exported to `/metrics`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UpstreamTargetSnapshot {
    /// Target identifier (e.g. `"udp://223.5.5.5:53"`, `"tls://1.1.1.1:853"`).
    pub label: String,
    /// Protocol label (`"udp"`, `"tcp"`, or `"tls"`).
    pub protocol: &'static str,
    /// Total queries dispatched to this upstream.
    pub requests_total: u64,
    /// `NOERROR` responses received.
    pub rcode_noerror: u64,
    /// `NXDOMAIN` responses received.
    pub rcode_nxdomain: u64,
    /// `SERVFAIL` responses received.
    pub rcode_servfail: u64,
    /// Other `RCODE` responses received.
    pub rcode_other: u64,
    /// Timeout errors.
    pub timeouts_total: u64,
    /// Non-timeout transport/decode errors.
    pub errors_total: u64,
    /// `TC=1` UDP -> TCP fallback retries.
    pub tc_fallbacks_total: u64,
    /// Upstream round-trip latency histogram.
    pub duration: LatencyHistogramSnapshot,
}

#[derive(Debug)]
struct UpstreamTargetMetrics {
    label: String,
    protocol: &'static str,
    requests_total: AtomicU64,
    rcode_noerror: AtomicU64,
    rcode_nxdomain: AtomicU64,
    rcode_servfail: AtomicU64,
    rcode_other: AtomicU64,
    timeouts_total: AtomicU64,
    errors_total: AtomicU64,
    tc_fallbacks_total: AtomicU64,
    duration: LatencyHistogram,
}

impl UpstreamTargetMetrics {
    fn new(target: &UpstreamTarget) -> Self {
        let proto = match target.protocol {
            UpstreamProtocol::Udp => "udp",
            UpstreamProtocol::Tcp => "tcp",
            UpstreamProtocol::Tls => "tls",
        };
        Self {
            label: format!("{proto}://{}", target.addr),
            protocol: proto,
            requests_total: AtomicU64::new(0),
            rcode_noerror: AtomicU64::new(0),
            rcode_nxdomain: AtomicU64::new(0),
            rcode_servfail: AtomicU64::new(0),
            rcode_other: AtomicU64::new(0),
            timeouts_total: AtomicU64::new(0),
            errors_total: AtomicU64::new(0),
            tc_fallbacks_total: AtomicU64::new(0),
            duration: LatencyHistogram::new(),
        }
    }

    fn record_rcode(&self, rcode: RCode) {
        match rcode {
            RCode::NoError => {
                self.rcode_noerror.fetch_add(1, Ordering::Relaxed);
            }
            RCode::NxDomain => {
                self.rcode_nxdomain.fetch_add(1, Ordering::Relaxed);
            }
            RCode::ServFail => {
                self.rcode_servfail.fetch_add(1, Ordering::Relaxed);
            }
            _ => {
                self.rcode_other.fetch_add(1, Ordering::Relaxed);
            }
        }
    }

    fn snapshot(&self) -> UpstreamTargetSnapshot {
        UpstreamTargetSnapshot {
            label: self.label.clone(),
            protocol: self.protocol,
            requests_total: self.requests_total.load(Ordering::Relaxed),
            rcode_noerror: self.rcode_noerror.load(Ordering::Relaxed),
            rcode_nxdomain: self.rcode_nxdomain.load(Ordering::Relaxed),
            rcode_servfail: self.rcode_servfail.load(Ordering::Relaxed),
            rcode_other: self.rcode_other.load(Ordering::Relaxed),
            timeouts_total: self.timeouts_total.load(Ordering::Relaxed),
            errors_total: self.errors_total.load(Ordering::Relaxed),
            tc_fallbacks_total: self.tc_fallbacks_total.load(Ordering::Relaxed),
            duration: self.duration.snapshot(),
        }
    }
}

/// Metrics maintained by [`UpstreamForwarder`].
#[derive(Debug, Default)]
pub struct ForwardMetrics {
    /// Total queries routed to the forwarder tier.
    pub forward_queries_total: AtomicU64,
    /// Total queries satisfied synchronously from [`ShardedForwardCache`].
    pub forward_cache_hits_total: AtomicU64,
    /// Total upstream queries actually dispatched over UDP/TCP/DoT.
    pub forward_upstream_queries_total: AtomicU64,
    /// Total upstream errors / timeouts.
    pub forward_upstream_errors_total: AtomicU64,
    /// Total concurrent cache misses coalesced by Singleflight.
    pub forward_coalesced_total: AtomicU64,
    /// Total `TC=1` UDP -> TCP fallback retries.
    pub forward_tc_fallbacks_total: AtomicU64,
    /// Aggregate upstream RTT histogram.
    pub upstream_duration: LatencyHistogram,
}

/// Plain snapshot of [`ForwardMetrics`].
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct ForwardMetricsSnapshot {
    /// Total forwarded queries.
    pub forward_queries_total: u64,
    /// Total forward cache hits.
    pub forward_cache_hits_total: u64,
    /// Total upstream queries sent.
    pub forward_upstream_queries_total: u64,
    /// Total upstream errors/timeouts.
    pub forward_upstream_errors_total: u64,
    /// Total Singleflight-coalesced queries.
    pub forward_coalesced_total: u64,
    /// Total `TC=1` UDP -> TCP fallbacks.
    pub forward_tc_fallbacks_total: u64,
    /// Aggregate upstream RTT histogram.
    pub upstream_duration: LatencyHistogramSnapshot,
    /// Cache residency and hit/miss/eviction snapshot.
    pub cache_stats: ForwardCacheStats,
    /// Per-upstream target stats.
    pub per_upstream: Vec<UpstreamTargetSnapshot>,
}

struct InflightSlot {
    notify: Notify,
    result: Mutex<Option<Result<CachedEntry, ()>>>,
}

struct ForwardBackend {
    upstreams: Vec<UpstreamTarget>,
    target_metrics: Vec<UpstreamTargetMetrics>,
    timeout: Duration,
    dot_connector: Option<TlsConnector>,
    dot_pool: Vec<tokio::sync::Mutex<Option<TlsStream<TcpStream>>>>,
}

impl ForwardBackend {
    fn build(cfg: &ForwardConfig) -> Result<Self, ServerError> {
        let mut upstreams = Vec::new();
        if cfg.upstreams.is_empty() {
            let content = fs::read_to_string(&cfg.resolv_conf_path).map_err(|err| {
                ServerError::Config(format!(
                    "failed to read resolv.conf `{}`: {err}",
                    cfg.resolv_conf_path.display()
                ))
            })?;
            let excluded: HashSet<IpAddr> = cfg.exclude_ips.iter().copied().collect();
            for target in parse_resolv_conf(&content, &excluded) {
                upstreams.push(target);
            }
        } else {
            for raw in &cfg.upstreams {
                upstreams.push(UpstreamTarget::parse(raw)?);
            }
        }

        if upstreams.is_empty() {
            return Err(ServerError::Config(
                "forwarder enabled but no valid non-loopback upstream DNS servers found".to_owned(),
            ));
        }

        let has_tls = upstreams
            .iter()
            .any(|u| u.protocol == UpstreamProtocol::Tls);
        let dot_connector = if has_tls {
            Some(build_dot_tls_connector(cfg.ca_pem.as_deref())?)
        } else {
            None
        };
        let mut dot_pool = Vec::with_capacity(upstreams.len());
        let mut target_metrics = Vec::with_capacity(upstreams.len());
        for u in &upstreams {
            target_metrics.push(UpstreamTargetMetrics::new(u));
            dot_pool.push(tokio::sync::Mutex::new(None));
        }

        Ok(Self {
            upstreams,
            target_metrics,
            timeout: cfg.timeout,
            dot_connector,
            dot_pool,
        })
    }
}

/// Singleflight-coalescing upstream DNS forwarder with UDP/TCP/DoT support and TTL cache.
pub struct UpstreamForwarder {
    backend: ArcSwap<ForwardBackend>,
    cache: Arc<ShardedForwardCache>,
    rr_idx: AtomicUsize,
    inflight_sem: Arc<Semaphore>,
    inflight_map: Mutex<FxHashMap<ForwardCacheKey, Arc<InflightSlot>>>,
    metrics: ForwardMetrics,
    diagnostics: Option<Arc<DiagnosticTracker>>,
}

impl std::fmt::Debug for UpstreamForwarder {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let b = self.backend.load();
        f.debug_struct("UpstreamForwarder")
            .field("upstreams", &b.upstreams)
            .field("timeout", &b.timeout)
            .finish_non_exhaustive()
    }
}

impl UpstreamForwarder {
    /// Constructs an [`UpstreamForwarder`] from `cfg`.
    ///
    /// # Errors
    ///
    /// Returns [`ServerError::Config`] if no usable non-loopback upstream target exists or
    /// custom DoT CA PEM parsing fails.
    pub fn new(cfg: &ForwardConfig) -> Result<Self, ServerError> {
        let backend = ForwardBackend::build(cfg)?;
        let cache = Arc::new(ShardedForwardCache::new(
            cfg.cache_max_entries,
            cfg.min_ttl_secs,
            cfg.max_ttl_secs,
            cfg.negative_ttl_secs,
        ));

        Ok(Self {
            backend: ArcSwap::from_pointee(backend),
            cache,
            rr_idx: AtomicUsize::new(0),
            inflight_sem: Arc::new(Semaphore::new(cfg.max_inflight.max(1))),
            inflight_map: Mutex::new(FxHashMap::default()),
            metrics: ForwardMetrics::default(),
            diagnostics: None,
        })
    }

    /// Attaches a shared [`DiagnosticTracker`] for upstream error and slow-query recording.
    #[must_use]
    pub fn with_diagnostics(mut self, diag: Arc<DiagnosticTracker>) -> Self {
        self.diagnostics = Some(diag);
        self
    }

    /// Hot-reloads upstream targets, timeout, DoT CA, and cache TTL bounds in place while
    /// preserving all resident cache entries.
    ///
    /// # Errors
    ///
    /// Returns [`ServerError::Config`] if the new upstream configuration is invalid (leaving the
    /// active backend untouched).
    pub fn reload(&self, cfg: &ForwardConfig) -> Result<(), ServerError> {
        let new_backend = ForwardBackend::build(cfg)?;
        self.cache
            .update_ttls(cfg.min_ttl_secs, cfg.max_ttl_secs, cfg.negative_ttl_secs);
        self.backend.store(Arc::new(new_backend));
        Ok(())
    }

    /// Returns the shared [`ShardedForwardCache`].
    #[must_use]
    pub const fn cache(&self) -> &Arc<ShardedForwardCache> {
        &self.cache
    }

    /// Increments `forward_queries_total` for a synchronous UDP cache hit.
    pub fn record_udp_cache_hit(&self) {
        self.metrics
            .forward_queries_total
            .fetch_add(1, Ordering::Relaxed);
    }

    /// Acquires an optional permit for spawning an async UDP forward task.
    #[must_use]
    pub fn try_acquire_inflight(&self) -> Option<tokio::sync::OwnedSemaphorePermit> {
        Arc::clone(&self.inflight_sem).try_acquire_owned().ok()
    }

    /// Returns a consistent snapshot of [`ForwardMetrics`], cache stats, and per-upstream stats.
    #[must_use]
    pub fn metrics_snapshot(&self) -> ForwardMetricsSnapshot {
        let backend = self.backend.load();
        let per_upstream = backend
            .target_metrics
            .iter()
            .map(UpstreamTargetMetrics::snapshot)
            .collect();
        ForwardMetricsSnapshot {
            forward_queries_total: self.metrics.forward_queries_total.load(Ordering::Relaxed),
            forward_cache_hits_total: self.cache.hits_total(),
            forward_upstream_queries_total: self
                .metrics
                .forward_upstream_queries_total
                .load(Ordering::Relaxed),
            forward_upstream_errors_total: self
                .metrics
                .forward_upstream_errors_total
                .load(Ordering::Relaxed),
            forward_coalesced_total: self.metrics.forward_coalesced_total.load(Ordering::Relaxed),
            forward_tc_fallbacks_total: self
                .metrics
                .forward_tc_fallbacks_total
                .load(Ordering::Relaxed),
            upstream_duration: self.metrics.upstream_duration.snapshot(),
            cache_stats: self.cache.stats_snapshot(),
            per_upstream,
        }
    }

    /// Resolves `query` through cache -> Singleflight -> upstream targets (UDP+TC->TCP / TCP / DoT).
    #[must_use]
    pub async fn forward_query(&self, query: &DnsMessage) -> DnsMessage {
        self.forward_query_inner(query, true).await
    }

    /// Resolves `query` after the caller already confirmed a synchronous cache miss.
    #[must_use]
    pub async fn forward_query_miss(&self, query: &DnsMessage) -> DnsMessage {
        self.forward_query_inner(query, false).await
    }

    async fn forward_query_inner(&self, query: &DnsMessage, check_cache: bool) -> DnsMessage {
        let Some(q) = query.questions.first().cloned() else {
            return build_error_reply(query, RCode::FormErr);
        };
        let do_bit = query.edns.as_ref().is_some_and(|e| e.do_bit);
        let with_edns = query.edns.is_some();
        let key = ForwardCacheKey::new(&q.name, q.qtype, q.qclass, do_bit);

        self.metrics
            .forward_queries_total
            .fetch_add(1, Ordering::Relaxed);

        if check_cache {
            let now = Instant::now();
            if let Some(entry) = self.cache.get(&key, now)
                && let Some(resp) = entry.to_response(
                    query.header.id,
                    query.header.rd,
                    query.header.cd,
                    q.clone(),
                    with_edns,
                    do_bit,
                    now,
                )
            {
                return resp;
            }
        }

        match self.resolve_with_singleflight(&key, &q, do_bit).await {
            Some(entry) => entry
                .to_response(
                    query.header.id,
                    query.header.rd,
                    query.header.cd,
                    q,
                    with_edns,
                    do_bit,
                    Instant::now(),
                )
                .unwrap_or_else(|| build_error_reply(query, RCode::ServFail)),
            None => build_error_reply(query, RCode::ServFail),
        }
    }

    /// Chases an `ExternalName` `CNAME` target externally up to `MAX_EXTERNAL_CNAME_HOPS` hops
    /// and prepends `cname_record` to the returned answers.
    #[allow(clippy::too_many_arguments)]
    #[must_use]
    pub async fn chase_external_cname(
        &self,
        query_id: u16,
        rd: bool,
        cd: bool,
        question: DnsQuestion,
        cname_record: DnsRecord,
        target: DnsName,
        qtype: RecordType,
        client_edns: Option<Edns0Opt>,
    ) -> DnsMessage {
        let with_edns = client_edns.is_some();
        let do_bit = client_edns.as_ref().is_some_and(|e| e.do_bit);
        let mut answers = vec![cname_record];
        let mut authorities = Vec::new();
        let mut rcode = RCode::NoError;
        let mut cur = target.to_canonical();

        for _ in 0..MAX_EXTERNAL_CNAME_HOPS {
            let sub_q = DnsQuestion {
                name: cur.clone(),
                qtype,
                qclass: RecordClass::IN,
            };
            let key = ForwardCacheKey::new(&cur, qtype, RecordClass::IN, do_bit);
            let now = Instant::now();
            let entry = if let Some(hit) = self.cache.get(&key, now) {
                Some(hit)
            } else {
                self.resolve_with_singleflight(&key, &sub_q, do_bit).await
            };
            let Some(entry) = entry else {
                rcode = RCode::ServFail;
                break;
            };
            rcode = entry.rcode;
            let mut next_cname = None;
            let rem = entry.to_response(0, rd, cd, sub_q, false, false, Instant::now());
            if let Some(sub_resp) = rem {
                let empty = sub_resp.answers.is_empty();
                for rr in sub_resp.answers {
                    if let RData::CNAME(ref t) = rr.rdata
                        && qtype != RecordType::CNAME
                    {
                        next_cname = Some(t.to_canonical());
                    }
                    answers.push(rr);
                }
                if empty {
                    authorities = sub_resp.authorities;
                }
            }
            if let Some(next) = next_cname {
                cur = next;
                continue;
            }
            break;
        }

        let edns = if with_edns {
            Some(Edns0Opt {
                udp_payload_size: 1232,
                extended_rcode: 0,
                version: 0,
                do_bit,
                options: Vec::new(),
            })
        } else {
            None
        };

        DnsMessage {
            header: DnsHeader {
                id: query_id,
                qr: true,
                opcode: Opcode::Query,
                aa: false,
                tc: false,
                rd,
                ra: true,
                z: false,
                ad: false,
                cd,
                rcode,
                qd_count: 1,
                an_count: u16::try_from(answers.len()).unwrap_or(u16::MAX),
                ns_count: u16::try_from(authorities.len()).unwrap_or(u16::MAX),
                ar_count: u16::from(with_edns),
            },
            questions: vec![question],
            answers,
            authorities,
            additionals: Vec::new(),
            edns,
        }
    }

    async fn resolve_with_singleflight(
        &self,
        key: &ForwardCacheKey,
        question: &DnsQuestion,
        do_bit: bool,
    ) -> Option<CachedEntry> {
        let (slot, is_leader) = {
            let mut map = self.inflight_map.lock();
            if let Some(existing) = map.get(key) {
                (Arc::clone(existing), false)
            } else {
                let s = Arc::new(InflightSlot {
                    notify: Notify::new(),
                    result: Mutex::new(None),
                });
                map.insert(key.clone(), Arc::clone(&s));
                (s, true)
            }
        };

        if !is_leader {
            self.metrics
                .forward_coalesced_total
                .fetch_add(1, Ordering::Relaxed);
            loop {
                let notified = slot.notify.notified();
                if let Some(res) = slot.result.lock().clone() {
                    return res.ok();
                }
                notified.await;
            }
        }

        let fetched = self.query_upstreams(question, do_bit).await;
        let outcome = if let Some(resp) = fetched {
            let now = Instant::now();
            self.cache.insert_response(key.clone(), &resp, now);
            let cached = self
                .cache
                .peek_entry(key, now)
                .unwrap_or_else(|| CachedEntry::from_uncached(&resp, now));
            Ok(cached)
        } else {
            Err(())
        };

        // Ensure waiters always wake up and slot is removed before returning.
        *slot.result.lock() = Some(outcome.clone());
        self.inflight_map.lock().remove(key);
        slot.notify.notify_waiters();
        outcome.ok()
    }

    async fn query_upstreams(&self, question: &DnsQuestion, do_bit: bool) -> Option<DnsMessage> {
        let backend = self.backend.load_full();
        let n = backend.upstreams.len();
        let start = self.rr_idx.fetch_add(1, Ordering::Relaxed) % n;

        for offset in 0..n {
            let idx = (start + offset) % n;
            let target = &backend.upstreams[idx];
            let tm = &backend.target_metrics[idx];
            self.metrics
                .forward_upstream_queries_total
                .fetch_add(1, Ordering::Relaxed);
            tm.requests_total.fetch_add(1, Ordering::Relaxed);

            let t0 = Instant::now();
            let res = match target.protocol {
                UpstreamProtocol::Udp => {
                    self.query_udp_with_tcp_fallback(&backend, tm, target, question, do_bit)
                        .await
                }
                UpstreamProtocol::Tcp => {
                    self.query_tcp(backend.timeout, target, question, do_bit)
                        .await
                }
                UpstreamProtocol::Tls => {
                    self.query_dot(&backend, idx, target, question, do_bit)
                        .await
                }
            };
            let elapsed_us = u64::try_from(t0.elapsed().as_micros()).unwrap_or(u64::MAX);
            self.metrics.upstream_duration.observe_us(elapsed_us);
            tm.duration.observe_us(elapsed_us);

            match res {
                Ok(resp) => {
                    tm.record_rcode(resp.header.rcode);
                    if let Some(ref diag) = self.diagnostics {
                        let slow = diag.is_slow(elapsed_us);
                        let is_sf = resp.header.rcode == RCode::ServFail;
                        let is_dbg = diag.matches_debug_domain(&question.name.to_string());
                        if slow || is_sf || is_dbg {
                            let reason = if is_sf {
                                "upstream_servfail"
                            } else if slow {
                                "slow_upstream"
                            } else {
                                "debug_domain"
                            };
                            diag.record_event(DiagnosticEvent {
                                timestamp_unix_ms: now_unix_ms(),
                                client_ip: "upstream".to_owned(),
                                protocol: tm.protocol,
                                qname: question.name.to_string(),
                                qtype: format!("{:?}", question.qtype),
                                tier: "forward_upstream",
                                rcode: format!("{:?}", resp.header.rcode),
                                upstream: Some(tm.label.clone()),
                                elapsed_us,
                                reason: reason.to_owned(),
                            });
                        }
                    }
                    return Some(resp);
                }
                Err(err) => {
                    let is_timeout = err.contains("timeout");
                    if is_timeout {
                        tm.timeouts_total.fetch_add(1, Ordering::Relaxed);
                    } else {
                        tm.errors_total.fetch_add(1, Ordering::Relaxed);
                    }
                    self.metrics
                        .forward_upstream_errors_total
                        .fetch_add(1, Ordering::Relaxed);
                    if let Some(ref diag) = self.diagnostics {
                        diag.record_event(DiagnosticEvent {
                            timestamp_unix_ms: now_unix_ms(),
                            client_ip: "upstream".to_owned(),
                            protocol: tm.protocol,
                            qname: question.name.to_string(),
                            qtype: format!("{:?}", question.qtype),
                            tier: "forward_upstream",
                            rcode: if is_timeout { "TIMEOUT" } else { "ERROR" }.to_owned(),
                            upstream: Some(tm.label.clone()),
                            elapsed_us,
                            reason: err.clone(),
                        });
                    }
                    debug!(error = %err, upstream = %target.addr, proto = ?target.protocol, "upstream DNS query failed");
                }
            }
        }
        None
    }

    async fn query_udp_with_tcp_fallback(
        &self,
        backend: &ForwardBackend,
        tm: &UpstreamTargetMetrics,
        target: &UpstreamTarget,
        question: &DnsQuestion,
        do_bit: bool,
    ) -> Result<DnsMessage, String> {
        let txid = random_txid();
        let wire = build_upstream_wire_query(txid, question, do_bit)?;
        let bind_addr = if target.addr.is_ipv4() {
            SocketAddr::from(([0, 0, 0, 0], 0))
        } else {
            SocketAddr::from(([0u16; 8], 0))
        };
        let sock = UdpSocket::bind(bind_addr)
            .await
            .map_err(|e| format!("udp bind: {e}"))?;
        sock.connect(target.addr)
            .await
            .map_err(|e| format!("udp connect: {e}"))?;
        sock.send(&wire)
            .await
            .map_err(|e| format!("udp send: {e}"))?;

        let mut buf = [0u8; 4096];
        let n = tokio::time::timeout(backend.timeout, sock.recv(&mut buf))
            .await
            .map_err(|_| "udp timeout".to_owned())?
            .map_err(|e| format!("udp recv: {e}"))?;
        let resp = decode_message(&buf[..n]).map_err(|e| format!("udp decode: {e}"))?;
        if resp.header.id != txid {
            return Err("udp txid mismatch".to_owned());
        }
        if resp.header.tc {
            tm.tc_fallbacks_total.fetch_add(1, Ordering::Relaxed);
            self.metrics
                .forward_tc_fallbacks_total
                .fetch_add(1, Ordering::Relaxed);
            // Truncated response -> transparently retry over TCP.
            return self
                .query_tcp(backend.timeout, target, question, do_bit)
                .await;
        }
        Ok(resp)
    }

    async fn query_tcp(
        &self,
        timeout: Duration,
        target: &UpstreamTarget,
        question: &DnsQuestion,
        do_bit: bool,
    ) -> Result<DnsMessage, String> {
        let txid = random_txid();
        let wire = build_upstream_wire_query(txid, question, do_bit)?;
        let framed = encode_tcp_frame(&wire).map_err(|e| format!("tcp frame: {e}"))?;
        tokio::time::timeout(timeout, async {
            let mut stream = TcpStream::connect(target.addr)
                .await
                .map_err(|e| format!("tcp connect: {e}"))?;
            let _ = stream.set_nodelay(true);
            stream
                .write_all(&framed)
                .await
                .map_err(|e| format!("tcp write: {e}"))?;
            stream
                .flush()
                .await
                .map_err(|e| format!("tcp flush: {e}"))?;
            read_framed_dns(&mut stream, txid).await
        })
        .await
        .map_err(|_| "tcp timeout".to_owned())?
    }

    async fn query_dot(
        &self,
        backend: &ForwardBackend,
        idx: usize,
        target: &UpstreamTarget,
        question: &DnsQuestion,
        do_bit: bool,
    ) -> Result<DnsMessage, String> {
        let connector = backend
            .dot_connector
            .as_ref()
            .ok_or_else(|| "dot connector missing".to_owned())?;
        let txid = random_txid();
        let wire = build_upstream_wire_query(txid, question, do_bit)?;
        let framed = encode_tcp_frame(&wire).map_err(|e| format!("dot frame: {e}"))?;

        let mut pooled = backend.dot_pool[idx].lock().await;
        // Try reusing an existing idle TLS connection first.
        if let Some(mut stream) = pooled.take() {
            let reuse_res = tokio::time::timeout(backend.timeout, async {
                stream
                    .write_all(&framed)
                    .await
                    .map_err(|e| format!("dot write: {e}"))?;
                stream
                    .flush()
                    .await
                    .map_err(|e| format!("dot flush: {e}"))?;
                read_framed_dns(&mut stream, txid).await
            })
            .await;
            if let Ok(Ok(resp)) = reuse_res {
                *pooled = Some(stream);
                return Ok(resp);
            }
        }

        // Open a fresh TLS 1.3/1.2 connection to the DoT upstream.
        let sni_name = resolve_tls_server_name(target)?;
        let res = tokio::time::timeout(backend.timeout, async {
            let tcp = TcpStream::connect(target.addr)
                .await
                .map_err(|e| format!("dot tcp connect: {e}"))?;
            let _ = tcp.set_nodelay(true);
            let mut tls = connector
                .connect(sni_name, tcp)
                .await
                .map_err(|e| format!("dot tls handshake: {e}"))?;
            tls.write_all(&framed)
                .await
                .map_err(|e| format!("dot write: {e}"))?;
            tls.flush().await.map_err(|e| format!("dot flush: {e}"))?;
            let resp = read_framed_dns(&mut tls, txid).await?;
            Ok::<_, String>((tls, resp))
        })
        .await
        .map_err(|_| "dot timeout".to_owned())??;

        *pooled = Some(res.0);
        Ok(res.1)
    }
}

/// Parses `nameserver` entries from `/etc/resolv.conf`, filtering loopback and excluded IPs.
#[must_use]
pub fn parse_resolv_conf<S: std::hash::BuildHasher>(
    content: &str,
    exclude_ips: &HashSet<IpAddr, S>,
) -> Vec<UpstreamTarget> {
    let mut out = Vec::new();
    for line in content.lines() {
        let stripped = line
            .split('#')
            .next()
            .unwrap_or("")
            .split(';')
            .next()
            .unwrap_or("")
            .trim();
        let mut parts = stripped.split_whitespace();
        let Some(kw) = parts.next() else {
            continue;
        };
        if kw != "nameserver" {
            continue;
        }
        let Some(ip_str) = parts.next() else {
            continue;
        };
        let Ok(ip) = ip_str.parse::<IpAddr>() else {
            continue;
        };
        if ip.is_loopback() || exclude_ips.contains(&ip) {
            continue;
        }
        if !out
            .iter()
            .any(|t: &UpstreamTarget| t.addr.ip() == ip && t.addr.port() == 53)
        {
            out.push(UpstreamTarget {
                addr: SocketAddr::new(ip, 53),
                protocol: UpstreamProtocol::Udp,
                tls_server_name: None,
            });
        }
    }
    out
}

fn build_dot_tls_connector(ca_pem: Option<&str>) -> Result<TlsConnector, ServerError> {
    let mut roots = RootCertStore::empty();
    if let Some(pem) = ca_pem {
        let certs: Vec<CertificateDer<'static>> = CertificateDer::pem_slice_iter(pem.as_bytes())
            .collect::<Result<Vec<_>, _>>()
            .map_err(|e| ServerError::Config(format!("invalid DoT CA PEM: {e}")))?;
        for cert in certs {
            roots
                .add(cert)
                .map_err(|e| ServerError::Config(format!("failed to add DoT CA cert: {e}")))?;
        }
    } else {
        roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
    }

    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let mut cfg = ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .map_err(|e| ServerError::Config(format!("DoT TLS protocol versions error: {e}")))?
        .with_root_certificates(roots)
        .with_no_client_auth();
    cfg.alpn_protocols = vec![b"dot".to_vec()];
    Ok(TlsConnector::from(Arc::new(cfg)))
}

fn resolve_tls_server_name(target: &UpstreamTarget) -> Result<ServerName<'static>, String> {
    if let Some(ref sni) = target.tls_server_name {
        return ServerName::try_from(sni.clone()).map_err(|e| format!("invalid DoT SNI: {e}"));
    }
    Ok(ServerName::from(target.addr.ip()))
}

fn build_upstream_wire_query(
    txid: u16,
    question: &DnsQuestion,
    do_bit: bool,
) -> Result<Vec<u8>, String> {
    let msg = DnsMessage {
        header: DnsHeader {
            id: txid,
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
        questions: vec![question.clone()],
        answers: Vec::new(),
        authorities: Vec::new(),
        additionals: Vec::new(),
        edns: Some(Edns0Opt {
            udp_payload_size: 1232,
            extended_rcode: 0,
            version: 0,
            do_bit,
            options: Vec::new(),
        }),
    };
    encode_message(&msg, MAX_TCP_FRAME_LEN).map_err(|e| format!("encode upstream query: {e}"))
}

async fn read_framed_dns<S>(stream: &mut S, expected_txid: u16) -> Result<DnsMessage, String>
where
    S: tokio::io::AsyncRead + Unpin,
{
    let mut len_buf = [0u8; 2];
    stream
        .read_exact(&mut len_buf)
        .await
        .map_err(|e| format!("read len: {e}"))?;
    let frame_len = usize::from(u16::from_be_bytes(len_buf));
    if frame_len < 12 {
        return Err("upstream tcp frame too short".to_owned());
    }
    let mut payload = vec![0u8; frame_len];
    stream
        .read_exact(&mut payload)
        .await
        .map_err(|e| format!("read payload: {e}"))?;
    let resp = decode_message(&payload).map_err(|e| format!("decode tcp reply: {e}"))?;
    if resp.header.id != expected_txid {
        return Err("upstream tcp txid mismatch".to_owned());
    }
    Ok(resp)
}

fn build_error_reply(query: &DnsMessage, rcode: RCode) -> DnsMessage {
    DnsMessage {
        header: DnsHeader {
            id: query.header.id,
            qr: true,
            opcode: query.header.opcode,
            aa: false,
            tc: false,
            rd: query.header.rd,
            ra: true,
            z: false,
            ad: false,
            cd: query.header.cd,
            rcode,
            qd_count: u16::try_from(query.questions.len()).unwrap_or(0),
            an_count: 0,
            ns_count: 0,
            ar_count: u16::from(query.edns.is_some()),
        },
        questions: query.questions.clone(),
        answers: Vec::new(),
        authorities: Vec::new(),
        additionals: Vec::new(),
        edns: query.edns.clone().map(|e| Edns0Opt {
            udp_payload_size: 1232,
            extended_rcode: 0,
            version: 0,
            do_bit: e.do_bit,
            options: Vec::new(),
        }),
    }
}

fn random_txid() -> u16 {
    let mut b = [0u8; 2];
    if aws_lc_rs::rand::fill(&mut b).is_err() {
        let fallback = Ipv4Addr::LOCALHOST.octets()[0];
        return u16::from(fallback).wrapping_mul(257).wrapping_add(0x4242);
    }
    u16::from_be_bytes(b)
}

/// Logs an upstream configuration summary (helper used during daemon startup).
pub fn log_forwarder_upstreams(targets: &[UpstreamTarget]) {
    let summary: Vec<String> = targets
        .iter()
        .map(|t| format!("{:?}://{}", t.protocol, t.addr))
        .collect();
    if summary.is_empty() {
        warn!("forwarder configured with empty upstream list");
    }
}
