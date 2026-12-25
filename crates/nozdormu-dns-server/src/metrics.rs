//! Atomic server-layer metrics and Prometheus exposition formatter.

use std::fmt::Write as _;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, OnceLock};

use nozdormu_dns_gslb::AuthoritativeEngine;
use nozdormu_proto::{ObservationSessionRegistry, current_open_fds};

use crate::forward::ForwardMetricsSnapshot;
use crate::rrl::ShardedRrlLimiter;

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
}

impl ServerMetrics {
    /// Creates zero-initialized [`ServerMetrics`].
    #[must_use]
    pub const fn new() -> Self {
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
        }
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
pub fn render_prometheus_metrics_with_forward(
    engine: &AuthoritativeEngine,
    server_metrics: &ServerMetrics,
    rrl: &ShardedRrlLimiter,
    forward: Option<ForwardMetricsSnapshot>,
) -> String {
    let eng = engine.metrics().snapshot();
    let srv = server_metrics.snapshot();
    let cluster_records = engine
        .load_cluster_dns_snapshot()
        .as_ref()
        .as_ref()
        .map_or(0, |s| s.record_count() as u64);
    let mut out = String::with_capacity(3072);

    render_engine_metrics(
        &mut out,
        &eng,
        engine.revision().0,
        engine.zones_count(),
        cluster_records,
    );
    render_transport_metrics(&mut out, &srv, rrl.slipped_total(), rrl.dropped_total());
    if let Some(fwd) = forward {
        write_metric(
            &mut out,
            "nozdormu_dns_forward_queries_total",
            "Total non-authoritative queries routed to the forwarder.",
            "counter",
            fwd.forward_queries_total,
        );
        write_metric(
            &mut out,
            "nozdormu_dns_forward_cache_hits_total",
            "Total forwarded queries served from the TTL cache.",
            "counter",
            fwd.forward_cache_hits_total,
        );
        write_metric(
            &mut out,
            "nozdormu_dns_forward_upstream_queries_total",
            "Total upstream recursive queries dispatched.",
            "counter",
            fwd.forward_upstream_queries_total,
        );
        write_metric(
            &mut out,
            "nozdormu_dns_forward_upstream_errors_total",
            "Total upstream recursive query errors or timeouts.",
            "counter",
            fwd.forward_upstream_errors_total,
        );
        write_metric(
            &mut out,
            "nozdormu_dns_forward_coalesced_total",
            "Total concurrent cache misses coalesced via Singleflight.",
            "counter",
            fwd.forward_coalesced_total,
        );
    }
    out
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
