//! Lock-free atomic observability counters for [`crate::AuthoritativeEngine`].

use std::sync::atomic::{AtomicU64, Ordering};

/// Atomic counters updated on the authoritative `DNS` / `GSLB` query path.
#[derive(Debug, Default)]
pub struct EngineMetrics {
    /// Total DNS queries processed by [`crate::AuthoritativeEngine::resolve`].
    pub queries_total: AtomicU64,
    /// Total queries answered with `RCODE = NXDOMAIN`.
    pub nxdomain_total: AtomicU64,
    /// Total authoritative queries answered with `RCODE = NoError` and empty answers (`NODATA`).
    pub nodata_total: AtomicU64,
    /// Total queries answered with `RCODE = Refused` (no matching authoritative zone).
    pub refused_total: AtomicU64,
    /// Total queries answered with `RCODE = ServFail`.
    pub servfail_total: AtomicU64,
    /// Cumulative `RRSIG` micro-cache hits observed across DNSSEC signing calls.
    pub rrsig_cache_hits: AtomicU64,
    /// Cumulative `RRSIG` micro-cache misses observed across DNSSEC signing calls.
    pub rrsig_cache_misses: AtomicU64,
    /// Total `GSLB` dispatches that fell back to a configured `backup_pool_id`.
    pub gslb_backup_fallback_total: AtomicU64,
    /// Total `GSLB` dispatches that entered `fail_open` degradation mode.
    pub gslb_fail_open_total: AtomicU64,
    /// Total queries served from the ephemeral `ACME` `DNS-01` `_acme-challenge` `TXT` overlay.
    pub acme_challenge_hits_total: AtomicU64,
    /// Total queries answered by the Kubernetes Cluster DNS engine.
    pub cluster_queries_total: AtomicU64,
    /// Total `NXDOMAIN` responses returned by the Kubernetes Cluster DNS engine.
    pub cluster_nxdomain_total: AtomicU64,
}

/// Plain-value snapshot of [`EngineMetrics`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct EngineMetricsSnapshot {
    /// Total DNS queries processed.
    pub queries_total: u64,
    /// Total `NXDOMAIN` responses.
    pub nxdomain_total: u64,
    /// Total `NODATA` responses.
    pub nodata_total: u64,
    /// Total `REFUSED` responses.
    pub refused_total: u64,
    /// Total `SERVFAIL` responses.
    pub servfail_total: u64,
    /// Total `RRSIG` cache hits.
    pub rrsig_cache_hits: u64,
    /// Total `RRSIG` cache misses.
    pub rrsig_cache_misses: u64,
    /// Total `GSLB` backup pool fallbacks.
    pub gslb_backup_fallback_total: u64,
    /// Total `GSLB` fail-open activations.
    pub gslb_fail_open_total: u64,
    /// Total `ACME` `DNS-01` challenge hits.
    pub acme_challenge_hits_total: u64,
    /// Total queries answered by the Kubernetes Cluster DNS engine.
    pub cluster_queries_total: u64,
    /// Total `NXDOMAIN` responses returned by the Kubernetes Cluster DNS engine.
    pub cluster_nxdomain_total: u64,
}

impl EngineMetrics {
    /// Creates a zero-initialized [`EngineMetrics`] instance.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            queries_total: AtomicU64::new(0),
            nxdomain_total: AtomicU64::new(0),
            nodata_total: AtomicU64::new(0),
            refused_total: AtomicU64::new(0),
            servfail_total: AtomicU64::new(0),
            rrsig_cache_hits: AtomicU64::new(0),
            rrsig_cache_misses: AtomicU64::new(0),
            gslb_backup_fallback_total: AtomicU64::new(0),
            gslb_fail_open_total: AtomicU64::new(0),
            acme_challenge_hits_total: AtomicU64::new(0),
            cluster_queries_total: AtomicU64::new(0),
            cluster_nxdomain_total: AtomicU64::new(0),
        }
    }

    /// Reads a consistent point-in-time [`EngineMetricsSnapshot`].
    #[must_use]
    pub fn snapshot(&self) -> EngineMetricsSnapshot {
        EngineMetricsSnapshot {
            queries_total: self.queries_total.load(Ordering::Relaxed),
            nxdomain_total: self.nxdomain_total.load(Ordering::Relaxed),
            nodata_total: self.nodata_total.load(Ordering::Relaxed),
            refused_total: self.refused_total.load(Ordering::Relaxed),
            servfail_total: self.servfail_total.load(Ordering::Relaxed),
            rrsig_cache_hits: self.rrsig_cache_hits.load(Ordering::Relaxed),
            rrsig_cache_misses: self.rrsig_cache_misses.load(Ordering::Relaxed),
            gslb_backup_fallback_total: self.gslb_backup_fallback_total.load(Ordering::Relaxed),
            gslb_fail_open_total: self.gslb_fail_open_total.load(Ordering::Relaxed),
            acme_challenge_hits_total: self.acme_challenge_hits_total.load(Ordering::Relaxed),
            cluster_queries_total: self.cluster_queries_total.load(Ordering::Relaxed),
            cluster_nxdomain_total: self.cluster_nxdomain_total.load(Ordering::Relaxed),
        }
    }

    pub(crate) fn sync_rrsig_cache(&self, hits: u64, misses: u64) {
        self.rrsig_cache_hits.store(hits, Ordering::Relaxed);
        self.rrsig_cache_misses.store(misses, Ordering::Relaxed);
    }
}
