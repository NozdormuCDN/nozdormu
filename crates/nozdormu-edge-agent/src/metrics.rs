//! Lock-free atomic Prometheus metrics registry and `ProxyTelemetry` bridge.

use std::cell::RefCell;
use std::fmt::Write as _;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, OnceLock};

use arc_swap::ArcSwap;
use nozdormu_edge_cache::CacheStatus;
use nozdormu_edge_proxy::{
    IngressProtocol, ProxyTelemetry, RequestOutcomeKind, RequestTelemetryEvent,
};
use nozdormu_proto::{ObservationSessionRegistry, SiteId, SiteMetricsSummary, current_open_fds};
use parking_lot::Mutex;
use rustc_hash::FxHashMap;

use crate::access_log::{AccessLogEntry, AccessLogWriter, unix_now_ms};

const METRIC_SHARDS: usize = 128;

static NEXT_METRIC_SHARD: AtomicUsize = AtomicUsize::new(0);
static NEXT_REGISTRY_ID: AtomicU64 = AtomicU64::new(1);

fn current_metric_shard() -> usize {
    thread_local! {
        static SHARD_IDX: usize = NEXT_METRIC_SHARD.fetch_add(1, Ordering::Relaxed) & (METRIC_SHARDS - 1);
    }
    SHARD_IDX.with(|&idx| idx)
}

#[repr(align(128))]
#[derive(Debug, Default)]
struct GlobalMetricShard {
    requests_total: AtomicU64,
    bytes_in_total: AtomicU64,
    bytes_out_total: AtomicU64,
    latency_sum_us: AtomicU64,
    latency_count: AtomicU64,
    cache_hits_total: AtomicU64,
    cache_misses_total: AtomicU64,
    cache_stale_total: AtomicU64,
    cache_revalidated_total: AtomicU64,
    waf_blocks_total: AtomicU64,
    waf_detections_total: AtomicU64,
    rate_limited_total: AtomicU64,
    acl_denied_total: AtomicU64,
    url_auth_denied_total: AtomicU64,
    upstream_errors_total: AtomicU64,
}

#[repr(align(128))]
#[derive(Debug, Default)]
struct SiteMetricShard {
    requests_total: AtomicU64,
    cache_hits: AtomicU64,
    cache_misses: AtomicU64,
    cache_stale: AtomicU64,
    cache_revalidated: AtomicU64,
    bytes_in: AtomicU64,
    bytes_out: AtomicU64,
    status_2xx: AtomicU64,
    status_3xx: AtomicU64,
    status_4xx: AtomicU64,
    status_5xx: AtomicU64,
    waf_blocked: AtomicU64,
    waf_detected: AtomicU64,
    rate_limited: AtomicU64,
    acl_denied: AtomicU64,
    upstream_errors: AtomicU64,
    latency_sum_us: AtomicU64,
}

/// Per-site lock-free atomic traffic, cache, and security counters.
#[derive(Debug)]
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
    shards: [SiteMetricShard; METRIC_SHARDS],
}

impl Default for SiteCounters {
    fn default() -> Self {
        Self {
            requests_total: AtomicU64::new(0),
            cache_hits: AtomicU64::new(0),
            cache_misses: AtomicU64::new(0),
            cache_stale: AtomicU64::new(0),
            cache_revalidated: AtomicU64::new(0),
            bytes_in: AtomicU64::new(0),
            bytes_out: AtomicU64::new(0),
            status_2xx: AtomicU64::new(0),
            status_3xx: AtomicU64::new(0),
            status_4xx: AtomicU64::new(0),
            status_5xx: AtomicU64::new(0),
            waf_blocked: AtomicU64::new(0),
            waf_detected: AtomicU64::new(0),
            rate_limited: AtomicU64::new(0),
            acl_denied: AtomicU64::new(0),
            upstream_errors: AtomicU64::new(0),
            latency_sum_us: AtomicU64::new(0),
            shards: std::array::from_fn(|_| SiteMetricShard::default()),
        }
    }
}

macro_rules! sum_site_field {
    ($self:expr, $field:ident) => {{
        let mut acc = $self.$field.load(Ordering::Relaxed);
        for s in &$self.shards {
            acc = acc.saturating_add(s.$field.load(Ordering::Relaxed));
        }
        acc
    }};
}

impl SiteCounters {
    /// Returns total requests handled for this site across all shards.
    #[must_use]
    pub fn total_requests(&self) -> u64 {
        sum_site_field!(self, requests_total)
    }

    /// Returns total cache hits for this site across all shards.
    #[must_use]
    pub fn total_cache_hits(&self) -> u64 {
        sum_site_field!(self, cache_hits)
    }

    /// Returns total cache misses for this site across all shards.
    #[must_use]
    pub fn total_cache_misses(&self) -> u64 {
        sum_site_field!(self, cache_misses)
    }

    /// Returns total WAF blocks for this site across all shards.
    #[must_use]
    pub fn total_waf_blocked(&self) -> u64 {
        sum_site_field!(self, waf_blocked)
    }

    /// Returns cumulative request latency in microseconds across all shards.
    #[must_use]
    pub fn total_latency_sum_us(&self) -> u64 {
        sum_site_field!(self, latency_sum_us)
    }

    fn to_summary(&self, site_id: &SiteId) -> SiteMetricsSummary {
        SiteMetricsSummary {
            site_id: site_id.clone(),
            requests_total: sum_site_field!(self, requests_total),
            cache_hits: sum_site_field!(self, cache_hits),
            cache_misses: sum_site_field!(self, cache_misses),
            cache_revalidated: sum_site_field!(self, cache_revalidated),
            bytes_in: sum_site_field!(self, bytes_in),
            bytes_out: sum_site_field!(self, bytes_out),
            status_2xx: sum_site_field!(self, status_2xx),
            status_3xx: sum_site_field!(self, status_3xx),
            status_4xx: sum_site_field!(self, status_4xx),
            status_5xx: sum_site_field!(self, status_5xx),
            waf_blocked: sum_site_field!(self, waf_blocked),
            waf_detected: sum_site_field!(self, waf_detected),
            rate_limited: sum_site_field!(self, rate_limited),
            acl_denied: sum_site_field!(self, acl_denied),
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
    /// Current active directional mesh relay streams/flows.
    pub mesh_active_relays: AtomicU64,
    /// Total committed directional mesh route switches.
    pub mesh_reroutes_total: AtomicU64,
    /// Latest estimated one-way delay shift in microseconds from mesh attribution.
    pub mesh_owd_shift_us: AtomicU64,
    /// Total times `DataLiveness` suppressed a false mesh/origin failover.
    pub mesh_data_liveness_saves_total: AtomicU64,
    /// Total ingress bytes.
    pub bytes_in_total: AtomicU64,
    /// Total egress bytes.
    pub bytes_out_total: AtomicU64,
    /// Cumulative request latency in microseconds.
    pub latency_sum_us: AtomicU64,
    /// Total latency observations.
    pub latency_count: AtomicU64,
    obs: OnceLock<Arc<ObservationSessionRegistry>>,
    registry_id: u64,
    h3_congestion_algo: std::sync::atomic::AtomicU8,
    sites_epoch: AtomicU64,
    sites: ArcSwap<FxHashMap<SiteId, Arc<SiteCounters>>>,
    site_insert_lock: Mutex<()>,
    shards: [GlobalMetricShard; METRIC_SHARDS],
}

macro_rules! sum_global_field {
    ($self:expr, $field:ident) => {{
        let mut acc = $self.$field.load(Ordering::Relaxed);
        for s in &$self.shards {
            acc = acc.saturating_add(s.$field.load(Ordering::Relaxed));
        }
        acc
    }};
}

impl std::fmt::Debug for MetricsRegistry {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("MetricsRegistry")
            .field("requests_total", &self.total_requests())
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
            mesh_active_relays: AtomicU64::new(0),
            mesh_reroutes_total: AtomicU64::new(0),
            mesh_owd_shift_us: AtomicU64::new(0),
            mesh_data_liveness_saves_total: AtomicU64::new(0),
            bytes_in_total: AtomicU64::new(0),
            bytes_out_total: AtomicU64::new(0),
            latency_sum_us: AtomicU64::new(0),
            latency_count: AtomicU64::new(0),
            obs: OnceLock::new(),
            registry_id: NEXT_REGISTRY_ID.fetch_add(1, Ordering::Relaxed),
            h3_congestion_algo: std::sync::atomic::AtomicU8::new(0),
            sites_epoch: AtomicU64::new(0),
            sites: ArcSwap::from_pointee(FxHashMap::default()),
            site_insert_lock: Mutex::new(()),
            shards: std::array::from_fn(|_| GlobalMetricShard::default()),
        }
    }

    /// Records the configured HTTP/3 QUIC congestion control algorithm label.
    pub fn set_h3_congestion_algo(&self, algo: &str) {
        let code = match algo {
            "bbr" => 1,
            "cubic" => 2,
            "new-reno" | "newreno" => 3,
            _ => 0,
        };
        self.h3_congestion_algo.store(code, Ordering::Relaxed);
    }

    /// Returns total requests handled across all shards.
    #[must_use]
    pub fn total_requests(&self) -> u64 {
        sum_global_field!(self, requests_total)
    }

    /// Returns total cache hits across all shards.
    #[must_use]
    pub fn total_cache_hits(&self) -> u64 {
        sum_global_field!(self, cache_hits_total)
    }

    /// Returns total cache misses across all shards.
    #[must_use]
    pub fn total_cache_misses(&self) -> u64 {
        sum_global_field!(self, cache_misses_total)
    }

    /// Returns total stale cache responses across all shards.
    #[must_use]
    pub fn total_cache_stale(&self) -> u64 {
        sum_global_field!(self, cache_stale_total)
    }

    /// Returns total conditional cache revalidations across all shards.
    #[must_use]
    pub fn total_cache_revalidated(&self) -> u64 {
        sum_global_field!(self, cache_revalidated_total)
    }

    /// Returns total WAF blocks across all shards.
    #[must_use]
    pub fn total_waf_blocks(&self) -> u64 {
        sum_global_field!(self, waf_blocks_total)
    }

    /// Returns total WAF detections across all shards.
    #[must_use]
    pub fn total_waf_detections(&self) -> u64 {
        sum_global_field!(self, waf_detections_total)
    }

    /// Returns total rate-limited requests across all shards.
    #[must_use]
    pub fn total_rate_limited(&self) -> u64 {
        sum_global_field!(self, rate_limited_total)
    }

    /// Returns total ACL-denied requests across all shards.
    #[must_use]
    pub fn total_acl_denied(&self) -> u64 {
        sum_global_field!(self, acl_denied_total)
    }

    /// Returns total URL-auth-denied requests across all shards.
    #[must_use]
    pub fn total_url_auth_denied(&self) -> u64 {
        sum_global_field!(self, url_auth_denied_total)
    }

    /// Returns total upstream errors across all shards.
    #[must_use]
    pub fn total_upstream_errors(&self) -> u64 {
        sum_global_field!(self, upstream_errors_total)
    }

    /// Returns total ingress bytes across all shards.
    #[must_use]
    pub fn total_bytes_in(&self) -> u64 {
        sum_global_field!(self, bytes_in_total)
    }

    /// Returns total egress bytes across all shards.
    #[must_use]
    pub fn total_bytes_out(&self) -> u64 {
        sum_global_field!(self, bytes_out_total)
    }

    /// Returns cumulative request latency in microseconds across all shards.
    #[must_use]
    pub fn total_latency_sum_us(&self) -> u64 {
        sum_global_field!(self, latency_sum_us)
    }

    /// Returns total latency observations across all shards.
    #[must_use]
    pub fn total_latency_count(&self) -> u64 {
        sum_global_field!(self, latency_count)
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
                ("requests_total", self.total_requests()),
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

    /// Records a completed [`RequestTelemetryEvent`] using cache-line-sharded atomic increments.
    pub fn record_event(&self, ev: &RequestTelemetryEvent) {
        self.record_borrowed(
            &ev.site_id,
            ev.status.as_u16(),
            ev.cache_status,
            ev.cache_revalidated,
            ev.outcome,
            ev.bytes_in,
            ev.bytes_out,
            ev.duration_us,
        );
    }

    /// Records a completed request using borrowed metadata and cache-line-sharded atomics.
    #[allow(clippy::too_many_arguments)]
    pub fn record_borrowed(
        &self,
        site_id: &SiteId,
        status_code: u16,
        cache_status: Option<CacheStatus>,
        cache_revalidated: bool,
        outcome: RequestOutcomeKind,
        bytes_in: u64,
        bytes_out: u64,
        duration_us: u64,
    ) {
        self.record_borrowed_sampled(
            site_id,
            status_code,
            cache_status,
            cache_revalidated,
            outcome,
            bytes_in,
            bytes_out,
            Some(duration_us),
        );
    }

    /// Records a completed request with optional sampled latency observation (`Some(us)` updates
    /// `latency_sum_us` and `latency_count`; `None` skips latency counters while keeping request,
    /// byte, and status counters 100% exact).
    #[allow(clippy::too_many_arguments)]
    pub fn record_borrowed_sampled(
        &self,
        site_id: &SiteId,
        status_code: u16,
        cache_status: Option<CacheStatus>,
        cache_revalidated: bool,
        outcome: RequestOutcomeKind,
        bytes_in: u64,
        bytes_out: u64,
        duration_us: Option<u64>,
    ) {
        let shard_idx = current_metric_shard();
        let g = &self.shards[shard_idx];
        g.requests_total.fetch_add(1, Ordering::Relaxed);
        g.bytes_in_total.fetch_add(bytes_in, Ordering::Relaxed);
        g.bytes_out_total.fetch_add(bytes_out, Ordering::Relaxed);
        if let Some(us) = duration_us {
            g.latency_sum_us.fetch_add(us, Ordering::Relaxed);
            g.latency_count.fetch_add(1, Ordering::Relaxed);
        }

        self.with_site_counters(site_id, |site| {
            let s = &site.shards[shard_idx];
            s.requests_total.fetch_add(1, Ordering::Relaxed);
            s.bytes_in.fetch_add(bytes_in, Ordering::Relaxed);
            s.bytes_out.fetch_add(bytes_out, Ordering::Relaxed);
            if let Some(us) = duration_us {
                s.latency_sum_us.fetch_add(us, Ordering::Relaxed);
            }

            match status_code {
                200..=299 => {
                    s.status_2xx.fetch_add(1, Ordering::Relaxed);
                }
                300..=399 => {
                    s.status_3xx.fetch_add(1, Ordering::Relaxed);
                }
                400..=499 => {
                    s.status_4xx.fetch_add(1, Ordering::Relaxed);
                }
                500..=599 => {
                    s.status_5xx.fetch_add(1, Ordering::Relaxed);
                }
                _ => {}
            }

            if let Some(cs) = cache_status {
                match cs {
                    CacheStatus::Hit => {
                        g.cache_hits_total.fetch_add(1, Ordering::Relaxed);
                        s.cache_hits.fetch_add(1, Ordering::Relaxed);
                    }
                    CacheStatus::Miss => {
                        g.cache_misses_total.fetch_add(1, Ordering::Relaxed);
                        s.cache_misses.fetch_add(1, Ordering::Relaxed);
                    }
                    CacheStatus::Stale => {
                        g.cache_stale_total.fetch_add(1, Ordering::Relaxed);
                        s.cache_stale.fetch_add(1, Ordering::Relaxed);
                    }
                    CacheStatus::Expired => {
                        if !cache_revalidated {
                            g.cache_misses_total.fetch_add(1, Ordering::Relaxed);
                            s.cache_misses.fetch_add(1, Ordering::Relaxed);
                        }
                    }
                    CacheStatus::Bypass => {}
                }
            }
            if cache_revalidated {
                g.cache_revalidated_total.fetch_add(1, Ordering::Relaxed);
                s.cache_revalidated.fetch_add(1, Ordering::Relaxed);
            }

            match outcome {
                RequestOutcomeKind::WafBlocked => {
                    g.waf_blocks_total.fetch_add(1, Ordering::Relaxed);
                    s.waf_blocked.fetch_add(1, Ordering::Relaxed);
                }
                RequestOutcomeKind::WafDetected => {
                    g.waf_detections_total.fetch_add(1, Ordering::Relaxed);
                    s.waf_detected.fetch_add(1, Ordering::Relaxed);
                }
                RequestOutcomeKind::RateLimited => {
                    g.rate_limited_total.fetch_add(1, Ordering::Relaxed);
                    s.rate_limited.fetch_add(1, Ordering::Relaxed);
                }
                RequestOutcomeKind::AclDenied => {
                    g.acl_denied_total.fetch_add(1, Ordering::Relaxed);
                    s.acl_denied.fetch_add(1, Ordering::Relaxed);
                }
                RequestOutcomeKind::UrlAuthDenied => {
                    g.url_auth_denied_total.fetch_add(1, Ordering::Relaxed);
                }
                RequestOutcomeKind::UpstreamError => {
                    g.upstream_errors_total.fetch_add(1, Ordering::Relaxed);
                    s.upstream_errors.fetch_add(1, Ordering::Relaxed);
                }
                RequestOutcomeKind::Normal
                | RequestOutcomeKind::RuleRedirect
                | RequestOutcomeKind::UnknownSite
                | RequestOutcomeKind::Http01Challenge => {}
            }
        });

        if self.obs.get().is_some_and(|obs| obs.has_active()) {
            self.observe_live_gauges();
        }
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
            self.total_requests(),
        );
        write_counter(
            &mut out,
            "nozdormu_edge_cache_hits_total",
            "Total requests served directly from fresh edge cache.",
            self.total_cache_hits(),
        );
        write_counter(
            &mut out,
            "nozdormu_edge_cache_misses_total",
            "Total cache misses fetched from origin.",
            self.total_cache_misses(),
        );
        write_counter(
            &mut out,
            "nozdormu_edge_cache_stale_total",
            "Total stale cache responses served under SWR or SIE.",
            self.total_cache_stale(),
        );
        write_counter(
            &mut out,
            "nozdormu_edge_cache_revalidated_total",
            "Total conditional 304 Not Modified cache revalidations.",
            self.total_cache_revalidated(),
        );
        write_counter(
            &mut out,
            "nozdormu_edge_waf_blocks_total",
            "Total requests blocked by WAF.",
            self.total_waf_blocks(),
        );
        write_counter(
            &mut out,
            "nozdormu_edge_waf_detections_total",
            "Total requests flagged by WAF in DetectionOnly mode.",
            self.total_waf_detections(),
        );
        write_counter(
            &mut out,
            "nozdormu_edge_rate_limited_total",
            "Total requests rejected by GCRA rate limiting.",
            self.total_rate_limited(),
        );
        write_counter(
            &mut out,
            "nozdormu_edge_acl_denied_total",
            "Total requests denied by IP CIDR ACL.",
            self.total_acl_denied(),
        );
        write_counter(
            &mut out,
            "nozdormu_edge_url_auth_denied_total",
            "Total requests rejected by URL Auth signature verification.",
            self.total_url_auth_denied(),
        );
        write_counter(
            &mut out,
            "nozdormu_edge_upstream_errors_total",
            "Total upstream connection or pool failures.",
            self.total_upstream_errors(),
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
            self.total_bytes_in(),
        );
        write_counter(
            &mut out,
            "nozdormu_edge_bytes_out_total",
            "Total egress response payload bytes.",
            self.total_bytes_out(),
        );
        write_counter(
            &mut out,
            "nozdormu_edge_request_duration_microseconds_sum",
            "Cumulative request processing latency in microseconds.",
            self.total_latency_sum_us(),
        );
        write_counter(
            &mut out,
            "nozdormu_edge_request_duration_microseconds_count",
            "Total request latency observations.",
            self.total_latency_count(),
        );

        let cc_label = match self.h3_congestion_algo.load(Ordering::Relaxed) {
            1 => "bbr",
            2 => "cubic",
            3 => "new-reno",
            _ => "prob",
        };
        out.push_str("# HELP nozdormu_edge_h3_congestion_info Configured HTTP/3 QUIC congestion control algorithm.\n");
        out.push_str("# TYPE nozdormu_edge_h3_congestion_info gauge\n");
        let _ = writeln!(
            out,
            "nozdormu_edge_h3_congestion_info{{algorithm=\"{cc_label}\"}} 1"
        );
        write_gauge(
            &mut out,
            "nozdormu_mesh_active_relays",
            "Current number of active directional mesh L7/L4 relay streams and flows.",
            self.mesh_active_relays.load(Ordering::Relaxed),
        );
        write_counter(
            &mut out,
            "nozdormu_mesh_reroutes_total",
            "Total committed directional mesh route switches.",
            self.mesh_reroutes_total.load(Ordering::Relaxed),
        );
        write_gauge(
            &mut out,
            "nozdormu_mesh_owd_shift_us",
            "Estimated directional one-way delay savings/shift in microseconds.",
            self.mesh_owd_shift_us.load(Ordering::Relaxed),
        );
        write_counter(
            &mut out,
            "nozdormu_mesh_data_liveness_saves_total",
            "Total false link-down failovers suppressed by DataLiveness.",
            self.mesh_data_liveness_saves_total.load(Ordering::Relaxed),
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
                    c.total_requests()
                );
            }

            out.push_str("# HELP nozdormu_edge_site_cache_hits_total Per-site cache hit count.\n");
            out.push_str("# TYPE nozdormu_edge_site_cache_hits_total counter\n");
            for (site_id, c) in &entries {
                let esc = escape_prom_label(site_id.as_str());
                let _ = writeln!(
                    out,
                    "nozdormu_edge_site_cache_hits_total{{site=\"{esc}\"}} {}",
                    c.total_cache_hits()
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
                    c.total_cache_misses()
                );
            }

            out.push_str("# HELP nozdormu_edge_site_waf_blocks_total Per-site WAF block count.\n");
            out.push_str("# TYPE nozdormu_edge_site_waf_blocks_total counter\n");
            for (site_id, c) in &entries {
                let esc = escape_prom_label(site_id.as_str());
                let _ = writeln!(
                    out,
                    "nozdormu_edge_site_waf_blocks_total{{site=\"{esc}\"}} {}",
                    c.total_waf_blocked()
                );
            }

            out.push_str("# HELP nozdormu_edge_site_request_duration_microseconds_sum Per-site cumulative latency in microseconds.\n");
            out.push_str("# TYPE nozdormu_edge_site_request_duration_microseconds_sum counter\n");
            for (site_id, c) in &entries {
                let esc = escape_prom_label(site_id.as_str());
                let _ = writeln!(
                    out,
                    "nozdormu_edge_site_request_duration_microseconds_sum{{site=\"{esc}\"}} {}",
                    c.total_latency_sum_us()
                );
            }

            out.push_str("# HELP nozdormu_gateway_requests_total Gateway route request count labeled by namespace and route.\n");
            out.push_str("# TYPE nozdormu_gateway_requests_total counter\n");
            for (site_id, c) in &entries {
                let raw = site_id.as_str();
                let (ns, route) = parse_gateway_site_labels(raw);
                let _ = writeln!(
                    out,
                    "nozdormu_gateway_requests_total{{namespace=\"{}\",route=\"{}\",protocol=\"http\"}} {}",
                    escape_prom_label(ns),
                    escape_prom_label(route),
                    c.total_requests()
                );
            }
        }

        out
    }

    fn with_site_counters(&self, site_id: &SiteId, f: impl FnOnce(&SiteCounters)) {
        type SiteCache = (u64, u64, Arc<FxHashMap<SiteId, Arc<SiteCounters>>>);
        thread_local! {
            static TL_SITES: RefCell<Option<SiteCache>> = const { RefCell::new(None) };
        }
        let epoch = self.sites_epoch.load(Ordering::Acquire);
        let mut f_opt = Some(f);
        let hit = TL_SITES.with(|cell| {
            let borrow = cell.borrow();
            let Some((reg_id, cached_epoch, map)) = borrow.as_ref() else {
                return false;
            };
            if *reg_id == self.registry_id
                && *cached_epoch == epoch
                && let Some(site) = map.get(site_id)
                && let Some(func) = f_opt.take()
            {
                func(site);
                return true;
            }
            false
        });
        if hit {
            return;
        }
        let site = self.get_or_create_site(site_id);
        let fresh_epoch = self.sites_epoch.load(Ordering::Acquire);
        let fresh_map = self.sites.load_full();
        TL_SITES.with(|cell| {
            *cell.borrow_mut() = Some((self.registry_id, fresh_epoch, fresh_map));
        });
        if let Some(func) = f_opt {
            func(&site);
        }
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
        self.sites_epoch.fetch_add(1, Ordering::Release);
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
    fn needs_request_path(&self) -> bool {
        self.access_log.is_some()
    }

    fn record_request_borrowed_sampled(
        &self,
        site_id: &SiteId,
        client_ip: std::net::IpAddr,
        method: &http::Method,
        protocol: IngressProtocol,
        status: http::StatusCode,
        cache_status: Option<CacheStatus>,
        cache_revalidated: bool,
        outcome: RequestOutcomeKind,
        bytes_in: u64,
        bytes_out: u64,
        duration_us: Option<u64>,
    ) {
        if self.access_log.is_none() {
            self.metrics.record_borrowed_sampled(
                site_id,
                status.as_u16(),
                cache_status,
                cache_revalidated,
                outcome,
                bytes_in,
                bytes_out,
                duration_us,
            );
            return;
        }
        self.record_request(RequestTelemetryEvent {
            site_id: site_id.clone(),
            client_ip,
            method: method.clone(),
            host: String::new(),
            path: String::new(),
            protocol,
            status,
            cache_status,
            cache_revalidated,
            outcome,
            bytes_in,
            bytes_out,
            duration_us: duration_us.unwrap_or(0),
            trace_id: None,
        });
    }

    fn record_request_borrowed(
        &self,
        site_id: &SiteId,
        client_ip: std::net::IpAddr,
        method: &http::Method,
        protocol: IngressProtocol,
        status: http::StatusCode,
        cache_status: Option<CacheStatus>,
        cache_revalidated: bool,
        outcome: RequestOutcomeKind,
        bytes_in: u64,
        bytes_out: u64,
        duration_us: u64,
    ) {
        self.record_request_borrowed_sampled(
            site_id,
            client_ip,
            method,
            protocol,
            status,
            cache_status,
            cache_revalidated,
            outcome,
            bytes_in,
            bytes_out,
            Some(duration_us),
        );
    }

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
                trace_id: event.trace_id,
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

fn parse_gateway_site_labels(raw: &str) -> (&str, &str) {
    let stripped = raw
        .strip_prefix("http:")
        .or_else(|| raw.strip_prefix("grpc:"))
        .unwrap_or(raw);
    let without_rule = stripped
        .split_once(':')
        .map_or(stripped, |(prefix, _)| prefix);
    without_rule
        .split_once('/')
        .unwrap_or(("default", without_rule))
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
