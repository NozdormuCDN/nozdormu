//! Atomic server-layer metrics and Prometheus exposition formatter.

use std::fmt::Write as _;
use std::fs;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, OnceLock};

use nozdormu_dns_gslb::AuthoritativeEngine;
use nozdormu_dns_wire::{RCode, RecordType};
use nozdormu_proto::{ObservationSessionRegistry, current_open_fds};

use crate::diag::{
    DiagnosticTracker, K8sMetricsView, LATENCY_BOUND_LABELS_SECS, LatencyHistogram,
    LatencyHistogramSnapshot,
};
use crate::forward::ForwardMetricsSnapshot;
use crate::rrl::ShardedRrlLimiter;

/// Fixed-order `qtype` metric labels (`qtype_queries[idx]`).
pub const QTYPE_LABELS: [&str; 9] = [
    "A", "AAAA", "CNAME", "PTR", "TXT", "SRV", "HTTPS", "SOA_NS", "OTHER",
];

/// Fixed-order `rcode` metric labels (`rcode_responses[idx]`).
pub const RCODE_LABELS: [&str; 7] = [
    "NOERROR", "NODATA", "NXDOMAIN", "SERVFAIL", "REFUSED", "FORMERR", "OTHER",
];

/// Maps a [`RecordType`] to its fixed-length index in [`ServerMetrics::qtype_queries`].
#[inline]
#[must_use]
pub const fn qtype_bucket(qt: RecordType) -> usize {
    match qt {
        RecordType::A => 0,
        RecordType::AAAA => 1,
        RecordType::CNAME => 2,
        RecordType::PTR => 3,
        RecordType::TXT => 4,
        RecordType::SRV => 5,
        RecordType::HTTPS => 6,
        RecordType::SOA | RecordType::NS => 7,
        _ => 8,
    }
}

/// Maps an [`RCode`] (plus `empty_answers` flag for `NODATA`) to its index in
/// [`ServerMetrics::rcode_responses`].
#[inline]
#[must_use]
pub const fn rcode_bucket(rc: RCode, empty_answers: bool) -> usize {
    match rc {
        RCode::NoError if empty_answers => 1,
        RCode::NoError => 0,
        RCode::NxDomain => 2,
        RCode::ServFail => 3,
        RCode::Refused => 4,
        RCode::FormErr => 5,
        _ => 6,
    }
}

/// Atomic transport and protocol metrics maintained by [`crate::DnsServer`].
#[derive(Debug, Default)]
pub struct ServerMetrics {
    /// Total DNS queries received over `UDP`.
    pub udp_queries_total: AtomicU64,
    /// Total DNS queries received over `TCP`.
    pub tcp_queries_total: AtomicU64,
    /// Total DNS queries received over `DoT`.
    pub dot_queries_total: AtomicU64,
    /// Total DNS queries received over `DoH`.
    pub doh_queries_total: AtomicU64,
    /// Total malformed DNS wire packets/frames rejected across all transports.
    pub malformed_packets_total: AtomicU64,
    /// Total `FormErr` responses transmitted for malformed queries whose header parsed.
    pub formerr_responses_total: AtomicU64,
    /// Current number of active `TCP` DNS connections.
    pub active_tcp_connections: AtomicUsize,
    /// Current number of active `DoT` connections.
    pub active_dot_connections: AtomicUsize,
    /// Current number of active `DoH` connections.
    pub active_doh_connections: AtomicUsize,
    /// Total live `TLS` certificate reloads performed via [`crate::HotReloadableCertResolver`].
    pub tls_cert_reloads_total: AtomicU64,
    /// Number of active `/obs/<session>` sessions (guards `current_open_fds()` on hot path).
    pub(crate) active_obs_sessions: AtomicUsize,
    /// Shared per-run read-only [`ObservationSessionRegistry`] (`D4`).
    pub obs: OnceLock<Arc<ObservationSessionRegistry>>,
    /// Per-record-type query counts indexed by [`qtype_bucket`].
    pub qtype_queries: [AtomicU64; 9],
    /// Per-response-code counts indexed by [`rcode_bucket`].
    pub rcode_responses: [AtomicU64; 7],
    /// End-to-end request latency histogram (microsecond fixed buckets).
    pub request_duration: LatencyHistogram,
    /// Shared rate-limited diagnostic tracker and `/debug/recent-errors` ring buffer.
    pub diagnostics: Arc<DiagnosticTracker>,
}

/// Plain-value snapshot of [`ServerMetrics`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct ServerMetricsSnapshot {
    /// Total `UDP` queries.
    pub udp_queries_total: u64,
    /// Total `TCP` queries.
    pub tcp_queries_total: u64,
    /// Total `DoT` queries.
    pub dot_queries_total: u64,
    /// Total `DoH` queries.
    pub doh_queries_total: u64,
    /// Total malformed wire packets.
    pub malformed_packets_total: u64,
    /// Total `FormErr` responses sent.
    pub formerr_responses_total: u64,
    /// Active `TCP` connections.
    pub active_tcp_connections: usize,
    /// Active `DoT` connections.
    pub active_dot_connections: usize,
    /// Active `DoH` connections.
    pub active_doh_connections: usize,
    /// Total `TLS` certificate reloads.
    pub tls_cert_reloads_total: u64,
    /// Per-record-type query counts indexed by [`QTYPE_LABELS`].
    pub qtype_queries: [u64; 9],
    /// Per-response-code counts indexed by [`RCODE_LABELS`].
    pub rcode_responses: [u64; 7],
    /// Request latency histogram snapshot.
    pub request_duration: LatencyHistogramSnapshot,
}

impl ServerMetrics {
    /// Creates zero-initialized [`ServerMetrics`].
    #[must_use]
    pub fn new() -> Self {
        Self {
            udp_queries_total: AtomicU64::new(0),
            tcp_queries_total: AtomicU64::new(0),
            dot_queries_total: AtomicU64::new(0),
            doh_queries_total: AtomicU64::new(0),
            malformed_packets_total: AtomicU64::new(0),
            formerr_responses_total: AtomicU64::new(0),
            active_tcp_connections: AtomicUsize::new(0),
            active_dot_connections: AtomicUsize::new(0),
            active_doh_connections: AtomicUsize::new(0),
            tls_cert_reloads_total: AtomicU64::new(0),
            active_obs_sessions: AtomicUsize::new(0),
            obs: OnceLock::new(),
            qtype_queries: [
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
            rcode_responses: [
                AtomicU64::new(0),
                AtomicU64::new(0),
                AtomicU64::new(0),
                AtomicU64::new(0),
                AtomicU64::new(0),
                AtomicU64::new(0),
                AtomicU64::new(0),
            ],
            request_duration: LatencyHistogram::new(),
            diagnostics: Arc::new(DiagnosticTracker::default()),
        }
    }

    /// Creates [`ServerMetrics`] initialized with a specific [`DiagnosticTracker`].
    #[must_use]
    pub fn with_diagnostics(diagnostics: Arc<DiagnosticTracker>) -> Self {
        Self {
            diagnostics,
            ..Self::default()
        }
    }

    /// Records a single query's `qtype`, `rcode`, and elapsed latency in microseconds.
    #[inline]
    pub fn record_query_outcome(
        &self,
        qtype: RecordType,
        rcode: RCode,
        empty_answers: bool,
        elapsed_us: u64,
    ) {
        self.qtype_queries[qtype_bucket(qtype)].fetch_add(1, Ordering::Relaxed);
        self.rcode_responses[rcode_bucket(rcode, empty_answers)].fetch_add(1, Ordering::Relaxed);
        self.request_duration.observe_us(elapsed_us);
    }

    /// Returns the shared [`ObservationSessionRegistry`] bound to this server's metrics.
    #[must_use]
    pub fn obs_registry(&self) -> Arc<ObservationSessionRegistry> {
        Arc::clone(
            self.obs
                .get_or_init(|| Arc::new(ObservationSessionRegistry::new())),
        )
    }

    /// Returns total currently active stream/TLS/DoH connections.
    #[must_use]
    pub fn total_active_connections(&self) -> u64 {
        let tcp = self.active_tcp_connections.load(Ordering::Relaxed);
        let dot = self.active_dot_connections.load(Ordering::Relaxed);
        let doh = self.active_doh_connections.load(Ordering::Relaxed);
        u64::try_from(tcp.saturating_add(dot).saturating_add(doh)).unwrap_or(u64::MAX)
    }

    pub(crate) fn observe_conn_change(&self) {
        if self.active_obs_sessions.load(Ordering::Relaxed) == 0 {
            return;
        }
        if let Some(obs) = self.obs.get() {
            obs.observe_all(&[
                ("active_connections", self.total_active_connections()),
                ("open_fds", current_open_fds()),
            ]);
        }
    }

    pub(crate) fn observe_query_spike(&self, engine_queries: u64) {
        if self.active_obs_sessions.load(Ordering::Relaxed) == 0 {
            return;
        }
        if let Some(obs) = self.obs.get() {
            obs.observe_all(&[
                ("queries_total", engine_queries),
                ("active_connections", self.total_active_connections()),
                ("open_fds", current_open_fds()),
            ]);
        }
    }

    /// Reads a consistent point-in-time [`ServerMetricsSnapshot`].
    #[must_use]
    pub fn snapshot(&self) -> ServerMetricsSnapshot {
        ServerMetricsSnapshot {
            udp_queries_total: self.udp_queries_total.load(Ordering::Relaxed),
            tcp_queries_total: self.tcp_queries_total.load(Ordering::Relaxed),
            dot_queries_total: self.dot_queries_total.load(Ordering::Relaxed),
            doh_queries_total: self.doh_queries_total.load(Ordering::Relaxed),
            malformed_packets_total: self.malformed_packets_total.load(Ordering::Relaxed),
            formerr_responses_total: self.formerr_responses_total.load(Ordering::Relaxed),
            active_tcp_connections: self.active_tcp_connections.load(Ordering::Relaxed),
            active_dot_connections: self.active_dot_connections.load(Ordering::Relaxed),
            active_doh_connections: self.active_doh_connections.load(Ordering::Relaxed),
            tls_cert_reloads_total: self.tls_cert_reloads_total.load(Ordering::Relaxed),
            qtype_queries: std::array::from_fn(|i| self.qtype_queries[i].load(Ordering::Relaxed)),
            rcode_responses: std::array::from_fn(|i| {
                self.rcode_responses[i].load(Ordering::Relaxed)
            }),
            request_duration: self.request_duration.snapshot(),
        }
    }
}

/// Renders engine, transport, and `RRL` metrics in `Prometheus` text exposition format (`0.0.4`).
#[must_use]
pub fn render_prometheus_metrics(
    engine: &AuthoritativeEngine,
    server_metrics: &ServerMetrics,
    rrl: &ShardedRrlLimiter,
) -> String {
    render_prometheus_metrics_with_forward(engine, server_metrics, rrl, None)
}

/// Renders engine, transport, `RRL`, cluster DNS, and forwarder metrics in `Prometheus` format.
#[must_use]
#[allow(clippy::needless_pass_by_value)]
pub fn render_prometheus_metrics_with_forward(
    engine: &AuthoritativeEngine,
    server_metrics: &ServerMetrics,
    rrl: &ShardedRrlLimiter,
    forward: Option<ForwardMetricsSnapshot>,
) -> String {
    render_prometheus_metrics_full(engine, server_metrics, rrl, forward.as_ref(), None, None)
}

/// Renders full native `nozdormu_dns_*`, K8s Watch health, Linux `process_*`, and optional
/// `CoreDNS`-compatible `coredns_*` metrics in `Prometheus` exposition format (`0.0.4`).
#[must_use]
#[allow(clippy::too_many_lines)]
pub fn render_prometheus_metrics_full(
    engine: &AuthoritativeEngine,
    server_metrics: &ServerMetrics,
    rrl: &ShardedRrlLimiter,
    forward: Option<&ForwardMetricsSnapshot>,
    diagnostics: Option<&DiagnosticTracker>,
    k8s_view: Option<&K8sMetricsView>,
) -> String {
    let eng = engine.metrics().snapshot();
    let srv = server_metrics.snapshot();
    let cluster_records = engine
        .load_cluster_dns_snapshot()
        .as_ref()
        .as_ref()
        .map_or(0, |s| s.record_count() as u64);
    let mut out = String::with_capacity(8192);

    render_engine_metrics(
        &mut out,
        &eng,
        engine.revision().0,
        engine.zones_count(),
        cluster_records,
    );
    render_transport_metrics(&mut out, &srv, rrl.slipped_total(), rrl.dropped_total());
    render_qtype_rcode_and_histogram(&mut out, &srv);
    if let Some(fwd) = forward {
        render_forward_metrics(&mut out, fwd);
    }
    if let Some(diag) = diagnostics {
        write_metric(
            &mut out,
            "nozdormu_dns_slow_queries_total",
            "Total queries exceeding observability.slow_query_threshold_ms.",
            "counter",
            diag.slow_queries_total.load(Ordering::Relaxed),
        );
        write_metric(
            &mut out,
            "nozdormu_dns_suppressed_error_logs_total",
            "Total diagnostic log entries suppressed by the rate limiter.",
            "counter",
            diag.suppressed_logs_total.load(Ordering::Relaxed),
        );
        write_metric(
            &mut out,
            "nozdormu_dns_config_reloads_total",
            "Total successful live configuration reloads.",
            "counter",
            diag.config_reloads_total.load(Ordering::Relaxed),
        );
        write_metric(
            &mut out,
            "nozdormu_dns_config_reload_errors_total",
            "Total rejected live configuration reloads.",
            "counter",
            diag.config_reload_errors_total.load(Ordering::Relaxed),
        );
        write_metric(
            &mut out,
            "nozdormu_dns_config_last_reload_timestamp_seconds",
            "Unix timestamp of the last successful live configuration reload.",
            "gauge",
            diag.last_reload_unix_secs.load(Ordering::Relaxed),
        );
    }
    if let Some(k8s) = k8s_view {
        render_k8s_watch_metrics(&mut out, k8s);
    }
    render_process_metrics(&mut out);

    if diagnostics.is_none_or(DiagnosticTracker::compat_coredns_metrics) {
        render_coredns_compat_metrics(&mut out, &srv, forward);
    }
    out
}

fn render_qtype_rcode_and_histogram(out: &mut String, srv: &ServerMetricsSnapshot) {
    out.push_str(
        "# HELP nozdormu_dns_queries_by_type_total Total DNS queries received broken down by record type.\n\
         # TYPE nozdormu_dns_queries_by_type_total counter\n",
    );
    for (label, &val) in QTYPE_LABELS.iter().zip(&srv.qtype_queries) {
        let _ = writeln!(
            out,
            "nozdormu_dns_queries_by_type_total{{type=\"{label}\"}} {val}"
        );
    }
    out.push_str(
        "# HELP nozdormu_dns_responses_by_rcode_total Total DNS responses broken down by response code.\n\
         # TYPE nozdormu_dns_responses_by_rcode_total counter\n",
    );
    for (label, &val) in RCODE_LABELS.iter().zip(&srv.rcode_responses) {
        let _ = writeln!(
            out,
            "nozdormu_dns_responses_by_rcode_total{{rcode=\"{label}\"}} {val}"
        );
    }
    write_histogram(
        out,
        "nozdormu_dns_request_duration_seconds",
        "DNS request processing latency in seconds.",
        "",
        srv.request_duration,
    );
}

#[allow(clippy::too_many_lines)]
fn render_forward_metrics(out: &mut String, fwd: &ForwardMetricsSnapshot) {
    write_metric(
        out,
        "nozdormu_dns_forward_queries_total",
        "Total non-authoritative queries routed to the forwarder.",
        "counter",
        fwd.forward_queries_total,
    );
    write_metric(
        out,
        "nozdormu_dns_forward_cache_hits_total",
        "Total forwarded queries served from the TTL cache.",
        "counter",
        fwd.forward_cache_hits_total,
    );
    write_metric(
        out,
        "nozdormu_dns_forward_cache_misses_total",
        "Total forwarded cache lookups that missed or expired.",
        "counter",
        fwd.cache_stats.misses_total,
    );
    let _ = writeln!(
        out,
        "# HELP nozdormu_dns_forward_cache_entries Current resident entries in the forward TTL cache.\n\
         # TYPE nozdormu_dns_forward_cache_entries gauge\n\
         nozdormu_dns_forward_cache_entries{{type=\"positive\"}} {}\n\
         nozdormu_dns_forward_cache_entries{{type=\"negative\"}} {}",
        fwd.cache_stats.positive_entries, fwd.cache_stats.negative_entries
    );
    let _ = writeln!(
        out,
        "# HELP nozdormu_dns_forward_cache_hits_by_type_total Total forward cache hits by entry type.\n\
         # TYPE nozdormu_dns_forward_cache_hits_by_type_total counter\n\
         nozdormu_dns_forward_cache_hits_by_type_total{{type=\"positive\"}} {}\n\
         nozdormu_dns_forward_cache_hits_by_type_total{{type=\"negative\"}} {}",
        fwd.cache_stats.positive_hits_total, fwd.cache_stats.negative_hits_total
    );
    let _ = writeln!(
        out,
        "# HELP nozdormu_dns_forward_cache_evictions_total Total forward cache evictions due to capacity.\n\
         # TYPE nozdormu_dns_forward_cache_evictions_total counter\n\
         nozdormu_dns_forward_cache_evictions_total{{type=\"positive\"}} {}\n\
         nozdormu_dns_forward_cache_evictions_total{{type=\"negative\"}} {}",
        fwd.cache_stats.evictions_positive_total, fwd.cache_stats.evictions_negative_total
    );
    write_metric(
        out,
        "nozdormu_dns_forward_cache_expired_total",
        "Total expired forward cache entries purged on lookup.",
        "counter",
        fwd.cache_stats.expired_total,
    );
    write_metric(
        out,
        "nozdormu_dns_forward_upstream_queries_total",
        "Total upstream recursive queries dispatched.",
        "counter",
        fwd.forward_upstream_queries_total,
    );
    write_metric(
        out,
        "nozdormu_dns_forward_upstream_errors_total",
        "Total upstream recursive query errors or timeouts.",
        "counter",
        fwd.forward_upstream_errors_total,
    );
    write_metric(
        out,
        "nozdormu_dns_forward_coalesced_total",
        "Total concurrent cache misses coalesced via Singleflight.",
        "counter",
        fwd.forward_coalesced_total,
    );
    write_metric(
        out,
        "nozdormu_dns_forward_tc_fallbacks_total",
        "Total TC=1 UDP to TCP upstream fallback retries.",
        "counter",
        fwd.forward_tc_fallbacks_total,
    );
    write_histogram(
        out,
        "nozdormu_dns_forward_upstream_duration_seconds",
        "Aggregate upstream recursive query RTT in seconds.",
        "",
        fwd.upstream_duration,
    );
    if !fwd.per_upstream.is_empty() {
        out.push_str(
            "# HELP nozdormu_dns_upstream_requests_total Total queries dispatched per upstream target.\n\
             # TYPE nozdormu_dns_upstream_requests_total counter\n",
        );
        for u in &fwd.per_upstream {
            let _ = writeln!(
                out,
                "nozdormu_dns_upstream_requests_total{{to=\"{}\",proto=\"{}\"}} {}",
                u.label, u.protocol, u.requests_total
            );
        }
        out.push_str(
            "# HELP nozdormu_dns_upstream_errors_total Total errors and timeouts per upstream target.\n\
             # TYPE nozdormu_dns_upstream_errors_total counter\n",
        );
        for u in &fwd.per_upstream {
            let _ = writeln!(
                out,
                "nozdormu_dns_upstream_errors_total{{to=\"{}\",kind=\"timeout\"}} {}\n\
                 nozdormu_dns_upstream_errors_total{{to=\"{}\",kind=\"error\"}} {}",
                u.label, u.timeouts_total, u.label, u.errors_total
            );
        }
        out.push_str(
            "# HELP nozdormu_dns_upstream_duration_seconds Per-upstream recursive query RTT in seconds.\n\
             # TYPE nozdormu_dns_upstream_duration_seconds histogram\n",
        );
        for u in &fwd.per_upstream {
            let labels = format!("to=\"{}\"", u.label);
            write_histogram_series(
                out,
                "nozdormu_dns_upstream_duration_seconds",
                &labels,
                u.duration,
            );
        }
    }
}

fn render_k8s_watch_metrics(out: &mut String, k8s: &K8sMetricsView) {
    if !k8s.resources.is_empty() {
        out.push_str(
            "# HELP nozdormu_dns_k8s_resource_synced Whether initial Kubernetes List sync completed (1=synced).\n\
             # TYPE nozdormu_dns_k8s_resource_synced gauge\n",
        );
        for r in &k8s.resources {
            let _ = writeln!(
                out,
                "nozdormu_dns_k8s_resource_synced{{kind=\"{}\"}} {}",
                r.kind,
                u8::from(r.synced)
            );
        }
        out.push_str(
            "# HELP nozdormu_dns_k8s_resource_items Cached Kubernetes objects per watched resource kind.\n\
             # TYPE nozdormu_dns_k8s_resource_items gauge\n",
        );
        for r in &k8s.resources {
            let _ = writeln!(
                out,
                "nozdormu_dns_k8s_resource_items{{kind=\"{}\"}} {}",
                r.kind, r.items
            );
        }
        out.push_str(
            "# HELP nozdormu_dns_k8s_relists_total Full List / 410 Gone relists per Kubernetes resource kind.\n\
             # TYPE nozdormu_dns_k8s_relists_total counter\n",
        );
        for r in &k8s.resources {
            let _ = writeln!(
                out,
                "nozdormu_dns_k8s_relists_total{{kind=\"{}\"}} {}",
                r.kind, r.relists_total
            );
        }
        out.push_str(
            "# HELP nozdormu_dns_k8s_watch_events_total Incremental Watch events per Kubernetes resource kind.\n\
             # TYPE nozdormu_dns_k8s_watch_events_total counter\n",
        );
        for r in &k8s.resources {
            let _ = writeln!(
                out,
                "nozdormu_dns_k8s_watch_events_total{{kind=\"{}\"}} {}",
                r.kind, r.watch_events_total
            );
        }
    }
    write_metric(
        out,
        "nozdormu_dns_k8s_last_sync_timestamp_seconds",
        "Unix timestamp of the last compiled Kubernetes DNS snapshot.",
        "gauge",
        k8s.last_sync_unix_secs,
    );
}

#[allow(clippy::cast_precision_loss)]
fn render_process_metrics(out: &mut String) {
    let fds = current_open_fds();
    write_metric(
        out,
        "process_open_fds",
        "Number of open file descriptors.",
        "gauge",
        fds,
    );
    if let Ok(limits) = fs::read_to_string("/proc/self/limits") {
        for line in limits.lines() {
            if line.starts_with("Max open files")
                && let Some(val) = line.split_whitespace().nth(3)
                && let Ok(max_fds) = val.parse::<u64>()
            {
                write_metric(
                    out,
                    "process_max_fds",
                    "Maximum number of open file descriptors.",
                    "gauge",
                    max_fds,
                );
                break;
            }
        }
    }
    if let Ok(stat) = fs::read_to_string("/proc/self/stat")
        && let Some(rparen) = stat.rfind(')')
    {
        let fields: Vec<&str> = stat[rparen + 1..].split_whitespace().collect();
        // After ')': index 11=utime, 12=stime, 19=starttime, 20=vsize(bytes), 21=rss(pages).
        if fields.len() > 21 {
            let utime = fields[11].parse::<u64>().unwrap_or(0);
            let stime = fields[12].parse::<u64>().unwrap_or(0);
            let cpu_secs = (utime.saturating_add(stime)) as f64 / 100.0;
            let _ = writeln!(
                out,
                "# HELP process_cpu_seconds_total Total user and system CPU time spent in seconds.\n\
                 # TYPE process_cpu_seconds_total counter\n\
                 process_cpu_seconds_total {cpu_secs:.3}"
            );
            let vsize = fields[20].parse::<u64>().unwrap_or(0);
            write_metric(
                out,
                "process_virtual_memory_bytes",
                "Virtual memory size in bytes.",
                "gauge",
                vsize,
            );
            let rss_pages = fields[21].parse::<u64>().unwrap_or(0);
            write_metric(
                out,
                "process_resident_memory_bytes",
                "Resident memory size in bytes.",
                "gauge",
                rss_pages.saturating_mul(4096),
            );
        }
    }
}

#[allow(clippy::too_many_lines)]
fn render_coredns_compat_metrics(
    out: &mut String,
    srv: &ServerMetricsSnapshot,
    forward: Option<&ForwardMetricsSnapshot>,
) {
    let ver = env!("CARGO_PKG_VERSION");
    let _ = writeln!(
        out,
        "# HELP coredns_build_info Build info compatibility gauge for CoreDNS dashboards.\n\
         # TYPE coredns_build_info gauge\n\
         coredns_build_info{{version=\"nozdormu-{ver}\"}} 1"
    );
    write_metric(
        out,
        "coredns_panics_total",
        "Total number of panics (always 0 in nozdormu-dns).",
        "counter",
        0,
    );
    let _ = writeln!(
        out,
        "# HELP coredns_dns_requests_total CoreDNS-compatible total DNS requests by protocol.\n\
         # TYPE coredns_dns_requests_total counter\n\
         coredns_dns_requests_total{{server=\"dns://:53\",zone=\".\",proto=\"udp\"}} {}\n\
         coredns_dns_requests_total{{server=\"dns://:53\",zone=\".\",proto=\"tcp\"}} {}",
        srv.udp_queries_total, srv.tcp_queries_total
    );
    out.push_str(
        "# HELP coredns_dns_responses_total CoreDNS-compatible total DNS responses by rcode.\n\
         # TYPE coredns_dns_responses_total counter\n",
    );
    let noerror_sum = srv.rcode_responses[0].saturating_add(srv.rcode_responses[1]);
    let _ = writeln!(
        out,
        "coredns_dns_responses_total{{server=\"dns://:53\",zone=\".\",rcode=\"NOERROR\"}} {noerror_sum}\n\
         coredns_dns_responses_total{{server=\"dns://:53\",zone=\".\",rcode=\"NXDOMAIN\"}} {}\n\
         coredns_dns_responses_total{{server=\"dns://:53\",zone=\".\",rcode=\"SERVFAIL\"}} {}\n\
         coredns_dns_responses_total{{server=\"dns://:53\",zone=\".\",rcode=\"REFUSED\"}} {}\n\
         coredns_dns_responses_total{{server=\"dns://:53\",zone=\".\",rcode=\"FORMERR\"}} {}",
        srv.rcode_responses[2],
        srv.rcode_responses[3],
        srv.rcode_responses[4],
        srv.rcode_responses[5]
    );
    write_histogram(
        out,
        "coredns_dns_request_duration_seconds",
        "CoreDNS-compatible DNS request duration in seconds.",
        "server=\"dns://:53\",zone=\".\"",
        srv.request_duration,
    );
    if let Some(fwd) = forward {
        let _ = writeln!(
            out,
            "# HELP coredns_cache_entries CoreDNS-compatible forward cache entries.\n\
             # TYPE coredns_cache_entries gauge\n\
             coredns_cache_entries{{server=\"dns://:53\",type=\"success\"}} {}\n\
             coredns_cache_entries{{server=\"dns://:53\",type=\"denial\"}} {}",
            fwd.cache_stats.positive_entries, fwd.cache_stats.negative_entries
        );
        let _ = writeln!(
            out,
            "# HELP coredns_cache_hits_total CoreDNS-compatible forward cache hits.\n\
             # TYPE coredns_cache_hits_total counter\n\
             coredns_cache_hits_total{{server=\"dns://:53\",type=\"success\"}} {}\n\
             coredns_cache_hits_total{{server=\"dns://:53\",type=\"denial\"}} {}",
            fwd.cache_stats.positive_hits_total, fwd.cache_stats.negative_hits_total
        );
        write_metric(
            out,
            "coredns_cache_misses_total",
            "CoreDNS-compatible forward cache misses.",
            "counter",
            fwd.cache_stats.misses_total,
        );
        if !fwd.per_upstream.is_empty() {
            out.push_str(
                "# HELP coredns_forward_requests_total CoreDNS-compatible requests forwarded per upstream.\n\
                 # TYPE coredns_forward_requests_total counter\n",
            );
            for u in &fwd.per_upstream {
                let _ = writeln!(
                    out,
                    "coredns_forward_requests_total{{to=\"{}\"}} {}",
                    u.label, u.requests_total
                );
            }
            out.push_str(
                "# HELP coredns_forward_responses_total CoreDNS-compatible responses per upstream and rcode.\n\
                 # TYPE coredns_forward_responses_total counter\n",
            );
            for u in &fwd.per_upstream {
                let _ = writeln!(
                    out,
                    "coredns_forward_responses_total{{to=\"{}\",rcode=\"NOERROR\"}} {}\n\
                     coredns_forward_responses_total{{to=\"{}\",rcode=\"NXDOMAIN\"}} {}\n\
                     coredns_forward_responses_total{{to=\"{}\",rcode=\"SERVFAIL\"}} {}",
                    u.label, u.rcode_noerror, u.label, u.rcode_nxdomain, u.label, u.rcode_servfail
                );
            }
            out.push_str(
                "# HELP coredns_forward_request_duration_seconds CoreDNS-compatible upstream RTT histogram.\n\
                 # TYPE coredns_forward_request_duration_seconds histogram\n",
            );
            for u in &fwd.per_upstream {
                let labels = format!("to=\"{}\"", u.label);
                write_histogram_series(
                    out,
                    "coredns_forward_request_duration_seconds",
                    &labels,
                    u.duration,
                );
            }
        }
    }
}

fn write_histogram(
    out: &mut String,
    name: &str,
    help: &str,
    base_labels: &str,
    snap: LatencyHistogramSnapshot,
) {
    let _ = writeln!(out, "# HELP {name} {help}\n# TYPE {name} histogram");
    write_histogram_series(out, name, base_labels, snap);
}

#[allow(clippy::cast_precision_loss)]
fn write_histogram_series(
    out: &mut String,
    name: &str,
    base_labels: &str,
    snap: LatencyHistogramSnapshot,
) {
    let cum = snap.cumulative_buckets();
    let sep = if base_labels.is_empty() { "" } else { "," };
    for (le, &val) in LATENCY_BOUND_LABELS_SECS.iter().zip(&cum[..12]) {
        let _ = writeln!(out, "{name}_bucket{{{base_labels}{sep}le=\"{le}\"}} {val}");
    }
    let _ = writeln!(
        out,
        "{name}_bucket{{{base_labels}{sep}le=\"+Inf\"}} {}",
        cum[12]
    );
    let sum_secs = snap.sum_us as f64 / 1_000_000.0;
    if base_labels.is_empty() {
        let _ = writeln!(out, "{name}_sum {sum_secs:.6}\n{name}_count {}", snap.count);
    } else {
        let _ = writeln!(
            out,
            "{name}_sum{{{base_labels}}} {sum_secs:.6}\n{name}_count{{{base_labels}}} {}",
            snap.count
        );
    }
}

#[allow(clippy::too_many_lines)]
fn render_engine_metrics(
    out: &mut String,
    eng: &nozdormu_dns_gslb::EngineMetricsSnapshot,
    revision: u64,
    zones_count: usize,
    cluster_records: u64,
) {
    write_metric(
        out,
        "nozdormu_dns_queries_total",
        "Total authoritative DNS queries resolved.",
        "counter",
        eng.queries_total,
    );
    write_metric(
        out,
        "nozdormu_dns_nxdomain_total",
        "Total queries answered with RCODE=NXDOMAIN.",
        "counter",
        eng.nxdomain_total,
    );
    write_metric(
        out,
        "nozdormu_dns_nodata_total",
        "Total authoritative queries answered with NODATA.",
        "counter",
        eng.nodata_total,
    );
    write_metric(
        out,
        "nozdormu_dns_refused_total",
        "Total queries answered with RCODE=REFUSED.",
        "counter",
        eng.refused_total,
    );
    write_metric(
        out,
        "nozdormu_dns_servfail_total",
        "Total queries answered with RCODE=SERVFAIL.",
        "counter",
        eng.servfail_total,
    );
    write_metric(
        out,
        "nozdormu_dns_rrsig_cache_hits_total",
        "Total DNSSEC RRSIG micro-cache hits.",
        "counter",
        eng.rrsig_cache_hits,
    );
    write_metric(
        out,
        "nozdormu_dns_rrsig_cache_misses_total",
        "Total DNSSEC RRSIG micro-cache misses.",
        "counter",
        eng.rrsig_cache_misses,
    );
    write_metric(
        out,
        "nozdormu_dns_gslb_backup_fallback_total",
        "Total GSLB dispatches that fell back to backup pools.",
        "counter",
        eng.gslb_backup_fallback_total,
    );
    write_metric(
        out,
        "nozdormu_dns_gslb_fail_open_total",
        "Total GSLB dispatches that entered fail-open degradation.",
        "counter",
        eng.gslb_fail_open_total,
    );
    write_metric(
        out,
        "nozdormu_dns_acme_challenge_hits_total",
        "Total queries served from the ACME DNS-01 TXT overlay.",
        "counter",
        eng.acme_challenge_hits_total,
    );
    write_metric(
        out,
        "nozdormu_dns_revision",
        "Current applied control-plane DNS revision.",
        "gauge",
        revision,
    );
    write_metric(
        out,
        "nozdormu_dns_zones_count",
        "Number of enabled authoritative zones loaded.",
        "gauge",
        zones_count as u64,
    );
    write_metric(
        out,
        "nozdormu_dns_cluster_queries_total",
        "Total queries answered by Kubernetes Cluster DNS.",
        "counter",
        eng.cluster_queries_total,
    );
    write_metric(
        out,
        "nozdormu_dns_cluster_nxdomain_total",
        "Total NXDOMAIN answers returned by Kubernetes Cluster DNS.",
        "counter",
        eng.cluster_nxdomain_total,
    );
    write_metric(
        out,
        "nozdormu_dns_cluster_records",
        "Total compiled records in the active ClusterDnsSnapshot.",
        "gauge",
        cluster_records,
    );
}

fn render_transport_metrics(
    out: &mut String,
    srv: &ServerMetricsSnapshot,
    slipped: u64,
    dropped: u64,
) {
    let _ = writeln!(
        out,
        "# HELP nozdormu_dns_protocol_queries_total Total DNS queries received per transport protocol.\n\
         # TYPE nozdormu_dns_protocol_queries_total counter\n\
         nozdormu_dns_protocol_queries_total{{protocol=\"udp\"}} {}\n\
         nozdormu_dns_protocol_queries_total{{protocol=\"tcp\"}} {}\n\
         nozdormu_dns_protocol_queries_total{{protocol=\"dot\"}} {}\n\
         nozdormu_dns_protocol_queries_total{{protocol=\"doh\"}} {}",
        srv.udp_queries_total, srv.tcp_queries_total, srv.dot_queries_total, srv.doh_queries_total
    );
    write_metric(
        out,
        "nozdormu_dns_rrl_slipped_total",
        "Total RRL over-limit queries answered with TC=1 Slip.",
        "counter",
        slipped,
    );
    write_metric(
        out,
        "nozdormu_dns_rrl_dropped_total",
        "Total RRL over-limit queries silently dropped.",
        "counter",
        dropped,
    );
    write_metric(
        out,
        "nozdormu_dns_malformed_packets_total",
        "Total malformed DNS packets or frames received.",
        "counter",
        srv.malformed_packets_total,
    );
    write_metric(
        out,
        "nozdormu_dns_formerr_responses_total",
        "Total FormErr responses sent for malformed DNS queries.",
        "counter",
        srv.formerr_responses_total,
    );
    let _ = writeln!(
        out,
        "# HELP nozdormu_dns_active_connections Current active stream connections by protocol.\n\
         # TYPE nozdormu_dns_active_connections gauge\n\
         nozdormu_dns_active_connections{{protocol=\"tcp\"}} {}\n\
         nozdormu_dns_active_connections{{protocol=\"dot\"}} {}\n\
         nozdormu_dns_active_connections{{protocol=\"doh\"}} {}",
        srv.active_tcp_connections, srv.active_dot_connections, srv.active_doh_connections
    );
    write_metric(
        out,
        "nozdormu_dns_tls_cert_reloads_total",
        "Total live TLS certificate reloads.",
        "counter",
        srv.tls_cert_reloads_total,
    );
}

fn write_metric(out: &mut String, name: &str, help: &str, kind: &str, value: u64) {
    let _ = writeln!(
        out,
        "# HELP {name} {help}\n# TYPE {name} {kind}\n{name} {value}"
    );
}
