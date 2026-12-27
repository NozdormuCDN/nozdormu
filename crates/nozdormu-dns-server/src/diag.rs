//! Lock-free microsecond latency histograms, K8s watch metric view types, rate-limited
//! error/slow-query diagnostics, and bounded ring buffer for `GET /debug/recent-errors`.

use std::collections::VecDeque;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::time::{Instant, SystemTime, UNIX_EPOCH};

use arc_swap::ArcSwap;
use parking_lot::Mutex;
use serde::Serialize;
use tracing::warn;

/// Finite microsecond upper bounds for [`LatencyHistogram`] (12 finite + 1 `+Inf` bucket).
pub const LATENCY_BOUNDS_US: [u64; 12] = [
    100, 250, 500, 1_000, 2_500, 5_000, 10_000, 25_000, 50_000, 100_000, 250_000, 1_000_000,
];

/// Corresponding Prometheus `le` bucket labels expressed in seconds.
pub const LATENCY_BOUND_LABELS_SECS: [&str; 12] = [
    "0.0001", "0.00025", "0.0005", "0.001", "0.0025", "0.005", "0.01", "0.025", "0.05", "0.1",
    "0.25", "1.0",
];

/// Total bucket count (`12` finite + `1` `+Inf`).
pub const LATENCY_BUCKET_COUNT: usize = LATENCY_BOUNDS_US.len() + 1;

/// Plain snapshot of a [`LatencyHistogram`] with non-cumulative bucket counts.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct LatencyHistogramSnapshot {
    /// Non-cumulative observation counts per bucket (`[0..12]` finite, `[12]` `> 1s`).
    pub buckets: [u64; LATENCY_BUCKET_COUNT],
    /// Sum of observed latencies in microseconds.
    pub sum_us: u64,
    /// Total number of observations recorded.
    pub count: u64,
}

impl LatencyHistogramSnapshot {
    /// Returns cumulative counts aligned with [`LATENCY_BOUND_LABELS_SECS`] + `+Inf`.
    #[must_use]
    pub fn cumulative_buckets(&self) -> [u64; LATENCY_BUCKET_COUNT] {
        let mut out = [0u64; LATENCY_BUCKET_COUNT];
        let mut acc = 0u64;
        for (i, &c) in self.buckets.iter().enumerate() {
            acc = acc.saturating_add(c);
            out[i] = acc;
        }
        out
    }

    /// Merges another snapshot into `self`.
    #[must_use]
    pub fn merge(self, other: Self) -> Self {
        let mut buckets = self.buckets;
        for (dst, src) in buckets.iter_mut().zip(other.buckets) {
            *dst = dst.saturating_add(src);
        }
        Self {
            buckets,
            sum_us: self.sum_us.saturating_add(other.sum_us),
            count: self.count.saturating_add(other.count),
        }
    }
}

/// Lock-free fixed-bucket latency histogram updated with relaxed atomics (zero allocations).
#[derive(Debug)]
pub struct LatencyHistogram {
    buckets: [AtomicU64; LATENCY_BUCKET_COUNT],
    sum_us: AtomicU64,
    count: AtomicU64,
}

impl Default for LatencyHistogram {
    fn default() -> Self {
        Self::new()
    }
}

impl LatencyHistogram {
    /// Creates a zero-initialized [`LatencyHistogram`].
    #[must_use]
    pub const fn new() -> Self {
        Self {
            buckets: [
                AtomicU64::new(0),
                AtomicU64::new(0),
                AtomicU64::new(0),
                AtomicU64::new(0),
                AtomicU64::new(0),
                AtomicU64::new(0),
                AtomicU64::new(0),
                AtomicU64::new(0),
                AtomicU64::new(0),
                AtomicU64::new(0),
                AtomicU64::new(0),
                AtomicU64::new(0),
                AtomicU64::new(0),
            ],
            sum_us: AtomicU64::new(0),
            count: AtomicU64::new(0),
        }
    }

    #[inline]
    fn bucket_index(us: u64) -> usize {
        for (i, &bound) in LATENCY_BOUNDS_US.iter().enumerate() {
            if us <= bound {
                return i;
            }
        }
        LATENCY_BOUNDS_US.len()
    }

    /// Records a single latency observation in microseconds.
    #[inline]
    pub fn observe_us(&self, us: u64) {
        let idx = Self::bucket_index(us);
        self.buckets[idx].fetch_add(1, Ordering::Relaxed);
        self.sum_us.fetch_add(us, Ordering::Relaxed);
        self.count.fetch_add(1, Ordering::Relaxed);
    }

    /// Records a batch of `count` observations sharing total elapsed time `total_us`.
    #[inline]
    pub fn observe_batch_us(&self, total_us: u64, count: u64) {
        if count == 0 {
            return;
        }
        let per_req = total_us / count;
        let idx = Self::bucket_index(per_req);
        self.buckets[idx].fetch_add(count, Ordering::Relaxed);
        self.sum_us.fetch_add(total_us, Ordering::Relaxed);
        self.count.fetch_add(count, Ordering::Relaxed);
    }

    /// Takes a relaxed point-in-time snapshot of this histogram.
    #[must_use]
    pub fn snapshot(&self) -> LatencyHistogramSnapshot {
        let mut buckets = [0u64; LATENCY_BUCKET_COUNT];
        for (dst, src) in buckets.iter_mut().zip(&self.buckets) {
            *dst = src.load(Ordering::Relaxed);
        }
        LatencyHistogramSnapshot {
            buckets,
            sum_us: self.sum_us.load(Ordering::Relaxed),
            count: self.count.load(Ordering::Relaxed),
        }
    }
}

/// Plain view of a single Kubernetes Reflector collection exported to `/metrics`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct K8sResourceMetricView {
    /// Kubernetes resource kind (e.g. `"Service"`, `"EndpointSlice"`, `"Node"`).
    pub kind: &'static str,
    /// Whether initial `List` sync completed.
    pub synced: bool,
    /// Cached object count at the latest reconcile.
    pub items: usize,
    /// Cumulative full `List` / `410 Gone` relists.
    pub relists_total: u64,
    /// Cumulative incremental `Watch` mutation events.
    pub watch_events_total: u64,
}

/// Snapshot of Kubernetes Watch health passed into `/metrics` rendering without creating a
/// dependency from `nozdormu-dns-server` onto `nozdormu-dns-k8s`.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct K8sMetricsView {
    /// Per-resource reflector stats.
    pub resources: Vec<K8sResourceMetricView>,
    /// Unix epoch timestamp in seconds of the most recent compiled snapshot.
    pub last_sync_unix_secs: u64,
}

/// Optional callback invoked only when `/metrics` is scraped to pull Kubernetes Watch stats.
pub type K8sMetricsProvider = Arc<dyn Fn() -> K8sMetricsView + Send + Sync>;

/// Runtime observability and diagnostics settings.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ObservabilityConfig {
    /// Emit `CoreDNS`-compatible `coredns_*` metrics alongside native `nozdormu_dns_*` metrics.
    pub compat_coredns_metrics: bool,
    /// Log & record queries slower than this threshold in milliseconds (`0` disables).
    pub slow_query_threshold_ms: u64,
    /// Steady-state error/slow-query log rate limit (entries per second).
    pub error_log_per_sec: u32,
    /// Burst capacity for error/slow-query log rate limiting.
    pub error_log_burst: u32,
    /// Maximum number of entries retained in the `/debug/recent-errors` ring buffer.
    pub recent_errors_capacity: usize,
    /// Optional domain suffixes to capture into diagnostics regardless of latency/rcode.
    pub debug_domains: Vec<String>,
}

impl Default for ObservabilityConfig {
    fn default() -> Self {
        Self {
            compat_coredns_metrics: true,
            slow_query_threshold_ms: 50,
            error_log_per_sec: 20,
            error_log_burst: 50,
            recent_errors_capacity: 128,
            debug_domains: Vec::new(),
        }
    }
}

/// Single diagnostic event returned by `GET /debug/recent-errors`.
#[derive(Debug, Clone, Serialize)]
pub struct DiagnosticEvent {
    /// Unix epoch timestamp in milliseconds.
    pub timestamp_unix_ms: u64,
    /// Client IP address (`"upstream"` for background upstream errors).
    pub client_ip: String,
    /// Transport protocol (`"udp"`, `"tcp"`, `"dot"`, `"doh"`).
    pub protocol: &'static str,
    /// Queried domain name.
    pub qname: String,
    /// Queried record type (e.g. `"A"`, `"AAAA"`).
    pub qtype: String,
    /// Resolution tier (`"cluster"`, `"authoritative"`, `"forward_cache"`, `"forward_upstream"`).
    pub tier: &'static str,
    /// Response code string (e.g. `"SERVFAIL"`, `"TIMEOUT"`, `"FORMERR"`, `"NOERROR"`).
    pub rcode: String,
    /// Upstream server target when applicable.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub upstream: Option<String>,
    /// Observed elapsed latency in microseconds.
    pub elapsed_us: u64,
    /// Diagnostic reason (`"slow_query"`, `"upstream_timeout"`, `"servfail"`, `"debug_domain"`, etc.).
    pub reason: String,
}

#[derive(Debug)]
struct TokenBucket {
    tokens: f64,
    rate_per_sec: f64,
    burst: f64,
    last_refill: Instant,
}

impl TokenBucket {
    fn new(rate_per_sec: u32, burst: u32) -> Self {
        let b = f64::from(burst.max(1));
        Self {
            tokens: b,
            rate_per_sec: f64::from(rate_per_sec.max(1)),
            burst: b,
            last_refill: Instant::now(),
        }
    }

    fn update(&mut self, rate_per_sec: u32, burst: u32) {
        self.rate_per_sec = f64::from(rate_per_sec.max(1));
        self.burst = f64::from(burst.max(1));
        if self.tokens > self.burst {
            self.tokens = self.burst;
        }
    }

    fn allow(&mut self) -> bool {
        let now = Instant::now();
        let dt = now
            .saturating_duration_since(self.last_refill)
            .as_secs_f64();
        self.last_refill = now;
        self.tokens = (self.tokens + dt * self.rate_per_sec).min(self.burst);
        if self.tokens >= 1.0 {
            self.tokens -= 1.0;
            true
        } else {
            false
        }
    }
}

#[derive(Debug)]
struct RingState {
    cap: usize,
    events: VecDeque<DiagnosticEvent>,
}

/// Shared rate-limited diagnostic tracker and `/debug/recent-errors` ring buffer.
#[derive(Debug)]
pub struct DiagnosticTracker {
    compat_coredns_metrics: AtomicBool,
    slow_threshold_us: AtomicU64,
    has_debug_domains: AtomicBool,
    debug_domains: ArcSwap<Vec<String>>,
    bucket: Mutex<TokenBucket>,
    ring: Mutex<RingState>,
    /// Cumulative slow queries observed (exceeding `slow_query_threshold_ms`).
    pub slow_queries_total: AtomicU64,
    /// Cumulative diagnostic log emissions suppressed by the token bucket.
    pub suppressed_logs_total: AtomicU64,
    /// Cumulative successful live configuration reloads.
    pub config_reloads_total: AtomicU64,
    /// Cumulative rejected live configuration reloads.
    pub config_reload_errors_total: AtomicU64,
    /// Unix epoch timestamp in seconds of the most recent successful reload.
    pub last_reload_unix_secs: AtomicU64,
}

impl Default for DiagnosticTracker {
    fn default() -> Self {
        Self::new(&ObservabilityConfig::default())
    }
}

impl DiagnosticTracker {
    /// Creates a new [`DiagnosticTracker`] configured by `cfg`.
    #[must_use]
    pub fn new(cfg: &ObservabilityConfig) -> Self {
        let domains = normalize_debug_domains(&cfg.debug_domains);
        let has_dbg = !domains.is_empty();
        let cap = cfg.recent_errors_capacity.max(1);
        Self {
            compat_coredns_metrics: AtomicBool::new(cfg.compat_coredns_metrics),
            slow_threshold_us: AtomicU64::new(cfg.slow_query_threshold_ms.saturating_mul(1000)),
            has_debug_domains: AtomicBool::new(has_dbg),
            debug_domains: ArcSwap::from_pointee(domains),
            bucket: Mutex::new(TokenBucket::new(cfg.error_log_per_sec, cfg.error_log_burst)),
            ring: Mutex::new(RingState {
                cap,
                events: VecDeque::with_capacity(cap.min(128)),
            }),
            slow_queries_total: AtomicU64::new(0),
            suppressed_logs_total: AtomicU64::new(0),
            config_reloads_total: AtomicU64::new(0),
            config_reload_errors_total: AtomicU64::new(0),
            last_reload_unix_secs: AtomicU64::new(0),
        }
    }

    /// Returns whether `CoreDNS`-compatible Prometheus metrics should be emitted.
    #[inline]
    #[must_use]
    pub fn compat_coredns_metrics(&self) -> bool {
        self.compat_coredns_metrics.load(Ordering::Relaxed)
    }

    /// Returns the active slow-query threshold in microseconds (`0` means disabled).
    #[inline]
    #[must_use]
    pub fn slow_threshold_us(&self) -> u64 {
        self.slow_threshold_us.load(Ordering::Relaxed)
    }

    /// Fast relaxed check indicating whether any `debug_domains` suffix is active.
    #[inline]
    #[must_use]
    pub fn has_debug_domains(&self) -> bool {
        self.has_debug_domains.load(Ordering::Relaxed)
    }

    /// Returns `true` if `qname` matches any configured `debug_domains` suffix.
    #[must_use]
    pub fn matches_debug_domain(&self, qname: &str) -> bool {
        if !self.has_debug_domains() {
            return false;
        }
        let norm = qname.trim_end_matches('.').to_ascii_lowercase();
        let list = self.debug_domains.load();
        list.iter().any(|suffix| {
            norm == *suffix
                || (norm.len() > suffix.len()
                    && norm.ends_with(suffix.as_str())
                    && norm.as_bytes()[norm.len() - suffix.len() - 1] == b'.')
        })
    }

    /// Checks whether `elapsed_us` exceeds the active slow-query threshold (incrementing the
    /// slow-query counter when exceeded).
    #[inline]
    pub fn is_slow(&self, elapsed_us: u64) -> bool {
        let th = self.slow_threshold_us();
        if th > 0 && elapsed_us >= th {
            self.slow_queries_total.fetch_add(1, Ordering::Relaxed);
            true
        } else {
            false
        }
    }

    /// Updates live settings without restarting listeners.
    pub fn update_config(&self, cfg: &ObservabilityConfig) {
        self.compat_coredns_metrics
            .store(cfg.compat_coredns_metrics, Ordering::Relaxed);
        self.slow_threshold_us.store(
            cfg.slow_query_threshold_ms.saturating_mul(1000),
            Ordering::Relaxed,
        );
        let domains = normalize_debug_domains(&cfg.debug_domains);
        let has_dbg = !domains.is_empty();
        self.debug_domains.store(Arc::new(domains));
        self.has_debug_domains.store(has_dbg, Ordering::Relaxed);
        self.bucket
            .lock()
            .update(cfg.error_log_per_sec, cfg.error_log_burst);
        let new_cap = cfg.recent_errors_capacity.max(1);
        let mut ring = self.ring.lock();
        ring.cap = new_cap;
        while ring.events.len() > new_cap {
            ring.events.pop_front();
        }
    }

    /// Marks a successful live config reload.
    pub fn record_reload_ok(&self) {
        self.config_reloads_total.fetch_add(1, Ordering::Relaxed);
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |d| d.as_secs());
        self.last_reload_unix_secs.store(now, Ordering::Relaxed);
    }

    /// Marks a failed/rejected live config reload.
    pub fn record_reload_err(&self) {
        self.config_reload_errors_total
            .fetch_add(1, Ordering::Relaxed);
    }

    /// Appends a diagnostic event to the ring buffer and emits a rate-limited `WARN` log.
    pub fn record_event(&self, event: DiagnosticEvent) {
        let should_log = self.bucket.lock().allow();
        if should_log {
            warn!(
                reason = %event.reason,
                client_ip = %event.client_ip,
                protocol = event.protocol,
                qname = %event.qname,
                qtype = %event.qtype,
                tier = event.tier,
                rcode = %event.rcode,
                upstream = event.upstream.as_deref().unwrap_or(""),
                elapsed_us = event.elapsed_us,
                "DNS diagnostic event"
            );
        } else {
            self.suppressed_logs_total.fetch_add(1, Ordering::Relaxed);
        }

        let mut ring = self.ring.lock();
        while ring.events.len() >= ring.cap {
            ring.events.pop_front();
        }
        ring.events.push_back(event);
    }

    /// Returns a snapshot of recent diagnostic events (newest first).
    #[must_use]
    pub fn recent_events(&self) -> Vec<DiagnosticEvent> {
        let ring = self.ring.lock();
        ring.events.iter().rev().cloned().collect()
    }
}

/// Returns current Unix timestamp in milliseconds.
#[must_use]
pub fn now_unix_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX))
}

fn normalize_debug_domains(raw: &[String]) -> Vec<String> {
    raw.iter()
        .map(|s| s.trim().trim_end_matches('.').to_ascii_lowercase())
        .filter(|s| !s.is_empty())
        .collect()
}
