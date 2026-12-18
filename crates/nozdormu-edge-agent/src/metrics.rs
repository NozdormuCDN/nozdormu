//! Lock-free atomic Prometheus metrics registry and `ProxyTelemetry` bridge.

use std::collections::HashMap;
use std::fmt::Write as _;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, OnceLock};

use arc_swap::ArcSwap;
use nozdormu_edge_cache::CacheStatus;
use nozdormu_edge_proxy::{
    IngressProtocol, ProxyTelemetry, RequestOutcomeKind, RequestTelemetryEvent,
};
use nozdormu_proto::{ObservationSessionRegistry, SiteId, SiteMetricsSummary, current_open_fds};
use parking_lot::Mutex;

use crate::access_log::{AccessLogEntry, AccessLogWriter, unix_now_ms};

/// Per-site lock-free atomic traffic, cache, and security counters.
#[derive(Debug, Default)]
pub struct SiteCounters {
    /// Total requests handled for this site.
    pub requests_total: AtomicU64,
    /// Cache hits (`X-Cache: HIT`).
    pub cache_hits: AtomicU64,
    /// Cache misses (`X-Cache: MISS`).
    pub cache_misses: AtomicU64,
    /// Cache stale responses (`X-Cache: STALE`).
    pub cache_stale: AtomicU64,
    /// Conditional `304 Not Modified` revalidations.
    pub cache_revalidated: AtomicU64,
    /// Total ingress bytes.
    pub bytes_in: AtomicU64,
    /// Total egress bytes.
    pub bytes_out: AtomicU64,
    /// Count of `2xx` responses.
    pub status_2xx: AtomicU64,
    /// Count of `3xx` responses.
    pub status_3xx: AtomicU64,
    /// Count of `4xx` responses.
    pub status_4xx: AtomicU64,
    /// Count of `5xx` responses.
    pub status_5xx: AtomicU64,
    /// Requests blocked by WAF.
    pub waf_blocked: AtomicU64,
    /// Requests flagged by WAF in `DetectionOnly` mode.
    pub waf_detected: AtomicU64,
    /// Requests rejected by GCRA rate limiting.
    pub rate_limited: AtomicU64,
    /// Requests denied by IP CIDR ACL.
    pub acl_denied: AtomicU64,
    /// Upstream connection/pool errors.
    pub upstream_errors: AtomicU64,
    /// Cumulative request latency in microseconds.
    pub latency_sum_us: AtomicU64,
}

impl SiteCounters {
    fn to_summary(&self, site_id: &SiteId) -> SiteMetricsSummary {
        SiteMetricsSummary {
            site_id: site_id.clone(),
            requests_total: self.requests_total.load(Ordering::Relaxed),
            cache_hits: self.cache_hits.load(Ordering::Relaxed),
            cache_misses: self.cache_misses.load(Ordering::Relaxed),
            cache_revalidated: self.cache_revalidated.load(Ordering::Relaxed),
            bytes_in: self.bytes_in.load(Ordering::Relaxed),
            bytes_out: self.bytes_out.load(Ordering::Relaxed),
            status_2xx: self.status_2xx.load(Ordering::Relaxed),
            status_3xx: self.status_3xx.load(Ordering::Relaxed),
            status_4xx: self.status_4xx.load(Ordering::Relaxed),
            status_5xx: self.status_5xx.load(Ordering::Relaxed),
            waf_blocked: self.waf_blocked.load(Ordering::Relaxed),
            waf_detected: self.waf_detected.load(Ordering::Relaxed),
            rate_limited: self.rate_limited.load(Ordering::Relaxed),
            acl_denied: self.acl_denied.load(Ordering::Relaxed),
        }
    }
}

/// Lock-free atomic Prometheus metrics registry for `nozdormu-edge`.
pub struct MetricsRegistry {
    /// Total proxied requests across all sites.
    pub requests_total: AtomicU64,
    /// Total L1/L2 cache hits (`X-Cache: HIT`).
    pub cache_hits_total: AtomicU64,
    /// Total cache misses (`X-Cache: MISS`).
    pub cache_misses_total: AtomicU64,
    /// Total stale responses served (`SWR`/`SIE`, `X-Cache: STALE`).
    pub cache_stale_total: AtomicU64,
    /// Total conditional `304 Not Modified` cache revalidations.
    pub cache_revalidated_total: AtomicU64,
    /// Total requests blocked by WAF.
    pub waf_blocks_total: AtomicU64,
    /// Total requests flagged by WAF in `DetectionOnly` mode.
    pub waf_detections_total: AtomicU64,
    /// Total requests rejected by GCRA rate limiting.
    pub rate_limited_total: AtomicU64,
    /// Total requests denied by IP CIDR ACL.
    pub acl_denied_total: AtomicU64,
    /// Total requests rejected by URL Auth.
    pub url_auth_denied_total: AtomicU64,
    /// Total upstream failures (`502`/`503`/`504`).
    pub upstream_errors_total: AtomicU64,
    /// Current active downstream connections.
    pub active_connections: AtomicU64,
    /// Current queued requests/handover items waiting on readiness or upstream dispatch.
    pub queue_depth: AtomicU64,
    /// Total access log entries dropped due to bounded queue saturation.
    pub access_log_drops_total: AtomicU64,
    /// Total ingress bytes.
    pub bytes_in_total: AtomicU64,
    /// Total egress bytes.
    pub bytes_out_total: AtomicU64,
    /// Cumulative request latency in microseconds.
    pub latency_sum_us: AtomicU64,
    /// Total latency observations.
    pub latency_count: AtomicU64,
    obs: OnceLock<Arc<ObservationSessionRegistry>>,
    sites: ArcSwap<HashMap<SiteId, Arc<SiteCounters>>>,
    site_insert_lock: Mutex<()>,
}

impl std::fmt::Debug for MetricsRegistry {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("MetricsRegistry")
            .field(
                "requests_total",
                &self.requests_total.load(Ordering::Relaxed),
            )
            .field(
                "active_connections",
                &self.active_connections.load(Ordering::Relaxed),
            )
            .finish_non_exhaustive()
    }
}

impl Default for MetricsRegistry {
    fn default() -> Self {
        Self::new()
    }
}

impl MetricsRegistry {
    /// Creates an empty [`MetricsRegistry`].
    #[must_use]
    pub fn new() -> Self {
        Self {
            requests_total: AtomicU64::new(0),
            cache_hits_total: AtomicU64::new(0),
            cache_misses_total: AtomicU64::new(0),
            cache_stale_total: AtomicU64::new(0),
            cache_revalidated_total: AtomicU64::new(0),
            waf_blocks_total: AtomicU64::new(0),
            waf_detections_total: AtomicU64::new(0),
            rate_limited_total: AtomicU64::new(0),
            acl_denied_total: AtomicU64::new(0),
            url_auth_denied_total: AtomicU64::new(0),
            upstream_errors_total: AtomicU64::new(0),
            active_connections: AtomicU64::new(0),
            queue_depth: AtomicU64::new(0),
            access_log_drops_total: AtomicU64::new(0),
            bytes_in_total: AtomicU64::new(0),
            bytes_out_total: AtomicU64::new(0),
            latency_sum_us: AtomicU64::new(0),
            latency_count: AtomicU64::new(0),
            obs: OnceLock::new(),
            sites: ArcSwap::from_pointee(HashMap::new()),
            site_insert_lock: Mutex::new(()),
        }
    }

    /// Attaches the shared read-only `observation_session_id` registry (`D4`).
    pub fn attach_obs(&self, obs: Arc<ObservationSessionRegistry>) {
        let _ = self.obs.set(obs);
    }

    /// Pushes live data-plane metric values into any active observation sessions (`D4`).
    pub fn observe_live_gauges(&self) {
        if let Some(obs) = self.obs.get()
            && obs.has_active()
        {
            obs.observe_all(&[
                (
                    "requests_total",
                    self.requests_total.load(Ordering::Relaxed),
                ),
                (
                    "active_connections",
                    self.active_connections.load(Ordering::Relaxed),
                ),
                ("queue_depth", self.queue_depth.load(Ordering::Relaxed)),
                ("open_fds", current_open_fds()),
            ]);
        }
    }

    /// Increments the queued work depth gauge and records any active session peak.
    pub fn on_queue_enter(&self) {
        self.queue_depth.fetch_add(1, Ordering::Relaxed);
        self.observe_live_gauges();
    }

    /// Decrements the queued work depth gauge cleanly.
    pub fn on_queue_exit(&self) {
        let _ = self
            .queue_depth
            .try_update(Ordering::Relaxed, Ordering::Relaxed, |v| {
                Some(v.saturating_sub(1))
            });
        self.observe_live_gauges();
    }

    /// Increments the dropped access log counter.
    pub fn inc_access_log_drop(&self) {
        self.access_log_drops_total.fetch_add(1, Ordering::Relaxed);
    }

    /// Increments the active connections gauge.
    pub fn on_connection_open(&self) {
        self.active_connections.fetch_add(1, Ordering::Relaxed);
        self.observe_live_gauges();
    }

    /// Decrements the active connections gauge.
    pub fn on_connection_close(&self) {
        let _ = self
            .active_connections
            .try_update(Ordering::Relaxed, Ordering::Relaxed, |v| {
                Some(v.saturating_sub(1))
            });
        self.observe_live_gauges();
    }

    /// Records a completed [`RequestTelemetryEvent`] using lock-free atomic increments.
    pub fn record_event(&self, ev: &RequestTelemetryEvent) {
        self.requests_total.fetch_add(1, Ordering::Relaxed);
        self.bytes_in_total
            .fetch_add(ev.bytes_in, Ordering::Relaxed);
        self.bytes_out_total
            .fetch_add(ev.bytes_out, Ordering::Relaxed);
        self.latency_sum_us
            .fetch_add(ev.duration_us, Ordering::Relaxed);
        self.latency_count.fetch_add(1, Ordering::Relaxed);

        let site = self.get_or_create_site(&ev.site_id);
        site.requests_total.fetch_add(1, Ordering::Relaxed);
        site.bytes_in.fetch_add(ev.bytes_in, Ordering::Relaxed);
        site.bytes_out.fetch_add(ev.bytes_out, Ordering::Relaxed);
        site.latency_sum_us
            .fetch_add(ev.duration_us, Ordering::Relaxed);

        match ev.status.as_u16() {
            200..=299 => {
                site.status_2xx.fetch_add(1, Ordering::Relaxed);
            }
            300..=399 => {
                site.status_3xx.fetch_add(1, Ordering::Relaxed);
            }
            400..=499 => {
                site.status_4xx.fetch_add(1, Ordering::Relaxed);
            }
            500..=599 => {
                site.status_5xx.fetch_add(1, Ordering::Relaxed);
            }
            _ => {}
        }

        if let Some(cs) = ev.cache_status {
            match cs {
                CacheStatus::Hit => {
                    self.cache_hits_total.fetch_add(1, Ordering::Relaxed);
                    site.cache_hits.fetch_add(1, Ordering::Relaxed);
                }
                CacheStatus::Miss => {
                    self.cache_misses_total.fetch_add(1, Ordering::Relaxed);
                    site.cache_misses.fetch_add(1, Ordering::Relaxed);
                }
                CacheStatus::Stale => {
                    self.cache_stale_total.fetch_add(1, Ordering::Relaxed);
                    site.cache_stale.fetch_add(1, Ordering::Relaxed);
                }
                CacheStatus::Expired => {
                    if !ev.cache_revalidated {
                        self.cache_misses_total.fetch_add(1, Ordering::Relaxed);
                        site.cache_misses.fetch_add(1, Ordering::Relaxed);
                    }
                }
                CacheStatus::Bypass => {}
            }
        }
        if ev.cache_revalidated {
            self.cache_revalidated_total.fetch_add(1, Ordering::Relaxed);
            site.cache_revalidated.fetch_add(1, Ordering::Relaxed);
        }

        match ev.outcome {
            RequestOutcomeKind::WafBlocked => {
                self.waf_blocks_total.fetch_add(1, Ordering::Relaxed);
                site.waf_blocked.fetch_add(1, Ordering::Relaxed);
            }
            RequestOutcomeKind::WafDetected => {
                self.waf_detections_total.fetch_add(1, Ordering::Relaxed);
                site.waf_detected.fetch_add(1, Ordering::Relaxed);
            }
            RequestOutcomeKind::RateLimited => {
                self.rate_limited_total.fetch_add(1, Ordering::Relaxed);
                site.rate_limited.fetch_add(1, Ordering::Relaxed);
            }
            RequestOutcomeKind::AclDenied => {
                self.acl_denied_total.fetch_add(1, Ordering::Relaxed);
                site.acl_denied.fetch_add(1, Ordering::Relaxed);
            }
            RequestOutcomeKind::UrlAuthDenied => {
                self.url_auth_denied_total.fetch_add(1, Ordering::Relaxed);
            }
            RequestOutcomeKind::UpstreamError => {
                self.upstream_errors_total.fetch_add(1, Ordering::Relaxed);
                site.upstream_errors.fetch_add(1, Ordering::Relaxed);
            }
            RequestOutcomeKind::Normal
            | RequestOutcomeKind::RuleRedirect
            | RequestOutcomeKind::UnknownSite
            | RequestOutcomeKind::Http01Challenge => {}
        }
        self.observe_live_gauges();
    }

    /// Returns a snapshot of per-site [`SiteMetricsSummary`] entries sorted by `site_id`
    /// (excluding internal `_unknown` / `_acme` pseudo-sites).
    #[must_use]
    pub fn snapshot_site_summaries(&self) -> Vec<SiteMetricsSummary> {
        let guard = self.sites.load();
        let mut out: Vec<SiteMetricsSummary> = guard
            .iter()
            .filter(|(id, _)| !id.as_str().starts_with('_'))
            .map(|(id, counters)| counters.to_summary(id))
            .collect();
        out.sort_by(|a, b| a.site_id.cmp(&b.site_id));
        out
    }

    /// Renders all global and per-site counters in Prometheus text exposition format (`0.0.4`).
    #[must_use]
    #[allow(clippy::too_many_lines)]
    pub fn render_prometheus(&self) -> String {
        let mut out = String::with_capacity(2048);

        write_counter(
            &mut out,
            "nozdormu_edge_requests_total",
            "Total HTTP/HTTPS/H3 requests handled by the edge node.",
            self.requests_total.load(Ordering::Relaxed),
        );
        write_counter(
            &mut out,
            "nozdormu_edge_cache_hits_total",
            "Total requests served directly from fresh edge cache.",
            self.cache_hits_total.load(Ordering::Relaxed),
        );
        write_counter(
            &mut out,
            "nozdormu_edge_cache_misses_total",
            "Total cache misses fetched from origin.",
            self.cache_misses_total.load(Ordering::Relaxed),
        );
        write_counter(
            &mut out,
            "nozdormu_edge_cache_stale_total",
            "Total stale cache responses served under SWR or SIE.",
            self.cache_stale_total.load(Ordering::Relaxed),
        );
        write_counter(
            &mut out,
            "nozdormu_edge_cache_revalidated_total",
            "Total conditional 304 Not Modified cache revalidations.",
            self.cache_revalidated_total.load(Ordering::Relaxed),
        );
        write_counter(
            &mut out,
            "nozdormu_edge_waf_blocks_total",
            "Total requests blocked by WAF.",
            self.waf_blocks_total.load(Ordering::Relaxed),
        );
        write_counter(
            &mut out,
            "nozdormu_edge_waf_detections_total",
            "Total requests flagged by WAF in DetectionOnly mode.",
            self.waf_detections_total.load(Ordering::Relaxed),
        );
        write_counter(
            &mut out,
            "nozdormu_edge_rate_limited_total",
            "Total requests rejected by GCRA rate limiting.",
            self.rate_limited_total.load(Ordering::Relaxed),
        );
        write_counter(
            &mut out,
            "nozdormu_edge_acl_denied_total",
            "Total requests denied by IP CIDR ACL.",
            self.acl_denied_total.load(Ordering::Relaxed),
        );
        write_counter(
            &mut out,
            "nozdormu_edge_url_auth_denied_total",
            "Total requests rejected by URL Auth signature verification.",
            self.url_auth_denied_total.load(Ordering::Relaxed),
        );
        write_counter(
            &mut out,
            "nozdormu_edge_upstream_errors_total",
            "Total upstream connection or pool failures.",
            self.upstream_errors_total.load(Ordering::Relaxed),
        );
        write_gauge(
            &mut out,
            "nozdormu_edge_active_connections",
            "Current number of active downstream connections.",
            self.active_connections.load(Ordering::Relaxed),
        );
        write_counter(
            &mut out,
            "nozdormu_edge_access_log_drops_total",
            "Total access log entries dropped due to bounded queue saturation.",
            self.access_log_drops_total.load(Ordering::Relaxed),
        );
        write_counter(
            &mut out,
            "nozdormu_edge_bytes_in_total",
            "Total ingress request payload bytes.",
            self.bytes_in_total.load(Ordering::Relaxed),
        );
        write_counter(
            &mut out,
            "nozdormu_edge_bytes_out_total",
            "Total egress response payload bytes.",
            self.bytes_out_total.load(Ordering::Relaxed),
        );
        write_counter(
            &mut out,
            "nozdormu_edge_request_duration_microseconds_sum",
            "Cumulative request processing latency in microseconds.",
            self.latency_sum_us.load(Ordering::Relaxed),
        );
        write_counter(
            &mut out,
            "nozdormu_edge_request_duration_microseconds_count",
            "Total request latency observations.",
            self.latency_count.load(Ordering::Relaxed),
        );

        let guard = self.sites.load();
        if !guard.is_empty() {
            let mut entries: Vec<(&SiteId, &Arc<SiteCounters>)> = guard.iter().collect();
            entries.sort_by(|a, b| a.0.cmp(b.0));

            out.push_str("# HELP nozdormu_edge_site_requests_total Per-site request count.\n");
            out.push_str("# TYPE nozdormu_edge_site_requests_total counter\n");
            for (site_id, c) in &entries {
                let esc = escape_prom_label(site_id.as_str());
                let _ = writeln!(
                    out,
                    "nozdormu_edge_site_requests_total{{site=\"{esc}\"}} {}",
                    c.requests_total.load(Ordering::Relaxed)
                );
            }

            out.push_str("# HELP nozdormu_edge_site_cache_hits_total Per-site cache hit count.\n");
            out.push_str("# TYPE nozdormu_edge_site_cache_hits_total counter\n");
            for (site_id, c) in &entries {
                let esc = escape_prom_label(site_id.as_str());
                let _ = writeln!(
                    out,
                    "nozdormu_edge_site_cache_hits_total{{site=\"{esc}\"}} {}",
                    c.cache_hits.load(Ordering::Relaxed)
                );
            }

            out.push_str(
                "# HELP nozdormu_edge_site_cache_misses_total Per-site cache miss count.\n",
            );
            out.push_str("# TYPE nozdormu_edge_site_cache_misses_total counter\n");
            for (site_id, c) in &entries {
                let esc = escape_prom_label(site_id.as_str());
                let _ = writeln!(
                    out,
                    "nozdormu_edge_site_cache_misses_total{{site=\"{esc}\"}} {}",
                    c.cache_misses.load(Ordering::Relaxed)
                );
            }

            out.push_str("# HELP nozdormu_edge_site_waf_blocks_total Per-site WAF block count.\n");
            out.push_str("# TYPE nozdormu_edge_site_waf_blocks_total counter\n");
            for (site_id, c) in &entries {
                let esc = escape_prom_label(site_id.as_str());
                let _ = writeln!(
                    out,
                    "nozdormu_edge_site_waf_blocks_total{{site=\"{esc}\"}} {}",
                    c.waf_blocked.load(Ordering::Relaxed)
                );
            }

            out.push_str("# HELP nozdormu_edge_site_request_duration_microseconds_sum Per-site cumulative latency in microseconds.\n");
            out.push_str("# TYPE nozdormu_edge_site_request_duration_microseconds_sum counter\n");
            for (site_id, c) in &entries {
                let esc = escape_prom_label(site_id.as_str());
                let _ = writeln!(
                    out,
                    "nozdormu_edge_site_request_duration_microseconds_sum{{site=\"{esc}\"}} {}",
                    c.latency_sum_us.load(Ordering::Relaxed)
                );
            }
        }

        out
    }

    fn get_or_create_site(&self, site_id: &SiteId) -> Arc<SiteCounters> {
        let current = self.sites.load();
        if let Some(found) = current.get(site_id) {
            return Arc::clone(found);
        }

        let _lock = self.site_insert_lock.lock();
        let current = self.sites.load();
        if let Some(found) = current.get(site_id) {
            return Arc::clone(found);
        }
        let mut next = (**current).clone();
        let inserted = Arc::new(SiteCounters::default());
        next.insert(site_id.clone(), Arc::clone(&inserted));
        self.sites.store(Arc::new(next));
        inserted
    }
}

/// [`ProxyTelemetry`] implementation connecting [`ProxyPipeline`](nozdormu_edge_proxy::ProxyPipeline)
/// to [`MetricsRegistry`] and an optional [`AccessLogWriter`].
#[derive(Debug, Clone)]
pub struct EdgeTelemetrySink {
    metrics: Arc<MetricsRegistry>,
    access_log: Option<AccessLogWriter>,
}

impl EdgeTelemetrySink {
    /// Creates a new [`EdgeTelemetrySink`] backed by `metrics` and optional `access_log`.
    #[must_use]
    pub fn new(metrics: Arc<MetricsRegistry>, access_log: Option<AccessLogWriter>) -> Self {
        Self {
            metrics,
            access_log,
        }
    }
}

impl ProxyTelemetry for EdgeTelemetrySink {
    fn record_request(&self, event: RequestTelemetryEvent) {
        self.metrics.record_event(&event);

        if let Some(writer) = &self.access_log {
            let waf_action = match event.outcome {
                RequestOutcomeKind::WafBlocked => Some("blocked".to_owned()),
                RequestOutcomeKind::WafDetected => Some("detected".to_owned()),
                _ => None,
            };
            let entry = AccessLogEntry {
                timestamp_ms: unix_now_ms(),
                site_id: event.site_id.as_str().to_owned(),
                client_ip: event.client_ip.to_string(),
                method: event.method.as_str().to_owned(),
                host: event.host,
                path: event.path,
                protocol: protocol_label(event.protocol).to_owned(),
                status: event.status.as_u16(),
                cache_status: event.cache_status.map(|cs| cs.as_str().to_owned()),
                bytes_in: event.bytes_in,
                bytes_out: event.bytes_out,
                duration_us: event.duration_us,
                waf_action,
            };
            if !writer.try_log(entry) {
                self.metrics.inc_access_log_drop();
            }
        }
    }

    fn on_connection_open(&self) {
        self.metrics.on_connection_open();
    }

    fn on_connection_close(&self) {
        self.metrics.on_connection_close();
    }
}

const fn protocol_label(proto: IngressProtocol) -> &'static str {
    match proto {
        IngressProtocol::Http1 => "HTTP/1.1",
        IngressProtocol::Http2 => "HTTP/2",
        IngressProtocol::Http3 => "HTTP/3",
    }
}

fn write_counter(out: &mut String, name: &str, help: &str, value: u64) {
    let _ = writeln!(out, "# HELP {name} {help}");
    let _ = writeln!(out, "# TYPE {name} counter");
    let _ = writeln!(out, "{name} {value}");
}

fn write_gauge(out: &mut String, name: &str, help: &str, value: u64) {
    let _ = writeln!(out, "# HELP {name} {help}");
    let _ = writeln!(out, "# TYPE {name} gauge");
    let _ = writeln!(out, "{name} {value}");
}

fn escape_prom_label(raw: &str) -> String {
    let mut escaped = String::with_capacity(raw.len());
    for ch in raw.chars() {
        match ch {
            '\\' => escaped.push_str("\\\\"),
            '"' => escaped.push_str("\\\""),
            '\n' => escaped.push_str("\\n"),
            other => escaped.push(other),
        }
    }
    escaped
}
