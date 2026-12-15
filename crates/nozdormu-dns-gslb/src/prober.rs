//! Active edge `VIP` liveness prober and concurrent [`ProberHealthMap`].

use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::time::{Duration, Instant};

use arc_swap::ArcSwap;
use nozdormu_proto::{GslbEndpoint, GslbPoolConfig, GslbPoolId};
use parking_lot::RwLock;
use rustc_hash::{FxHashMap, FxHashSet};
use tokio::net::TcpStream;
use tokio::sync::watch;
use tokio::task::JoinSet;

use crate::snapshot::ZoneSnapshot;

/// Per-endpoint liveness state maintained by [`ActiveVipProber`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ProberEndpointStatus {
    /// Whether the endpoint is currently considered healthy by active probing.
    pub healthy: bool,
    /// Number of consecutive failed probes since the last success.
    pub consecutive_failures: u32,
    /// Number of consecutive successful probes since the last failure.
    pub consecutive_successes: u32,
    /// Most recent successful probe round-trip latency in milliseconds.
    pub last_rtt_ms: Option<u32>,
}

impl Default for ProberEndpointStatus {
    fn default() -> Self {
        Self {
            healthy: true,
            consecutive_failures: 0,
            consecutive_successes: 0,
            last_rtt_ms: None,
        }
    }
}

/// Concurrent map tracking active `VIP` probe results keyed by `(GslbPoolId, endpoint_id)`.
///
/// Endpoints with no recorded probe results default to healthy (`true`).
#[derive(Debug, Default)]
pub struct ProberHealthMap {
    statuses: RwLock<FxHashMap<(GslbPoolId, String), ProberEndpointStatus>>,
}

impl ProberHealthMap {
    /// Creates an empty [`ProberHealthMap`].
    #[must_use]
    pub fn new() -> Self {
        Self {
            statuses: RwLock::new(FxHashMap::default()),
        }
    }

    /// Returns `true` if the endpoint has not been marked unhealthy by active probing.
    #[must_use]
    pub fn is_healthy(&self, pool_id: &GslbPoolId, endpoint_id: &str) -> bool {
        let guard = self.statuses.read();
        guard
            .get(&(pool_id.clone(), endpoint_id.to_owned()))
            .is_none_or(|s| s.healthy)
    }

    /// Returns the recorded [`ProberEndpointStatus`] for `(pool_id, endpoint_id)`, if any.
    #[must_use]
    pub fn get(&self, pool_id: &GslbPoolId, endpoint_id: &str) -> Option<ProberEndpointStatus> {
        self.statuses
            .read()
            .get(&(pool_id.clone(), endpoint_id.to_owned()))
            .copied()
    }

    /// Records a single probe outcome and applies `unhealthy_threshold` / `healthy_threshold`
    /// hysteresis, returning the resulting `healthy` boolean.
    pub fn record_probe(
        &self,
        pool_id: &GslbPoolId,
        endpoint_id: &str,
        ok: bool,
        rtt_ms: Option<u32>,
        unhealthy_threshold: u32,
        healthy_threshold: u32,
    ) -> bool {
        let unhealthy_thresh = unhealthy_threshold.max(1);
        let healthy_thresh = healthy_threshold.max(1);

        let mut guard = self.statuses.write();
        let entry = guard
            .entry((pool_id.clone(), endpoint_id.to_owned()))
            .or_default();

        if ok {
            entry.consecutive_failures = 0;
            entry.consecutive_successes = entry.consecutive_successes.saturating_add(1);
            entry.last_rtt_ms = rtt_ms;
            if !entry.healthy && entry.consecutive_successes >= healthy_thresh {
                entry.healthy = true;
            }
        } else {
            entry.consecutive_successes = 0;
            entry.consecutive_failures = entry.consecutive_failures.saturating_add(1);
            if entry.healthy && entry.consecutive_failures >= unhealthy_thresh {
                entry.healthy = false;
            }
        }

        entry.healthy
    }

    /// Explicitly marks an endpoint unhealthy (for example in tests or immediate circuit breaks).
    pub fn mark_unhealthy(&self, pool_id: &GslbPoolId, endpoint_id: &str) {
        let mut guard = self.statuses.write();
        let entry = guard
            .entry((pool_id.clone(), endpoint_id.to_owned()))
            .or_default();
        entry.healthy = false;
        entry.consecutive_successes = 0;
    }

    /// Explicitly marks an endpoint healthy.
    pub fn mark_healthy(&self, pool_id: &GslbPoolId, endpoint_id: &str) {
        let mut guard = self.statuses.write();
        let entry = guard
            .entry((pool_id.clone(), endpoint_id.to_owned()))
            .or_default();
        entry.healthy = true;
        entry.consecutive_failures = 0;
    }

    /// Removes probe entries for pools or endpoints no longer present in `snapshot`.
    pub fn prune_stale(&self, snapshot: &ZoneSnapshot) {
        let active_keys: FxHashSet<(GslbPoolId, String)> = snapshot
            .gslb_pools
            .values()
            .flat_map(|pool| {
                pool.endpoints
                    .iter()
                    .map(|ep| (pool.id.clone(), ep.id.clone()))
            })
            .collect();
        let mut guard = self.statuses.write();
        guard.retain(|k, _| active_keys.contains(k));
    }

    /// Clears all recorded probe states.
    pub fn clear(&self) {
        self.statuses.write().clear();
    }
}

/// Configuration overrides for [`ActiveVipProber`].
#[derive(Debug, Clone, Copy, Default)]
pub struct ActiveVipProberConfig {
    /// Optional override for probe interval (otherwise derived from pool `interval_secs`).
    pub interval_override: Option<Duration>,
    /// Optional override for per-probe TCP connect timeout (otherwise derived from pool `timeout_secs`).
    pub timeout_override: Option<Duration>,
}

/// Background asynchronous `TCP` prober for `GSLB` endpoint `VIP`s.
#[derive(Debug, Clone)]
pub struct ActiveVipProber {
    snapshot: Arc<ArcSwap<ZoneSnapshot>>,
    health_map: Arc<ProberHealthMap>,
    config: ActiveVipProberConfig,
}

impl ActiveVipProber {
    /// Creates a new [`ActiveVipProber`] observing `snapshot` and updating `health_map`.
    #[must_use]
    pub fn new(
        snapshot: Arc<ArcSwap<ZoneSnapshot>>,
        health_map: Arc<ProberHealthMap>,
        config: ActiveVipProberConfig,
    ) -> Self {
        Self {
            snapshot,
            health_map,
            config,
        }
    }

    /// Returns a reference to the shared [`ProberHealthMap`].
    #[must_use]
    pub const fn health_map(&self) -> &Arc<ProberHealthMap> {
        &self.health_map
    }

    /// Executes a single concurrent probe pass over all enabled endpoints with `probe_port` set.
    pub async fn probe_once(&self) {
        let snap = self.snapshot.load();
        self.health_map.prune_stale(&snap);

        let mut tasks = JoinSet::new();
        for pool in snap.gslb_pools.values() {
            if !pool.health_check.enabled {
                continue;
            }
            let timeout = self
                .config
                .timeout_override
                .unwrap_or_else(|| Duration::from_secs(pool.health_check.timeout_secs.max(1)));
            for endpoint in &pool.endpoints {
                if !endpoint.enabled {
                    continue;
                }
                let Some(port) = endpoint.probe_port else {
                    continue;
                };
                let addrs = endpoint_probe_addrs(endpoint, port);
                if addrs.is_empty() {
                    continue;
                }
                let pool_id = pool.id.clone();
                let endpoint_id = endpoint.id.clone();
                let unhealthy_thresh = pool.health_check.unhealthy_threshold;
                let healthy_thresh = pool.health_check.healthy_threshold;
                tasks.spawn(async move {
                    let (ok, rtt_ms) = probe_addrs(&addrs, timeout).await;
                    (
                        pool_id,
                        endpoint_id,
                        ok,
                        rtt_ms,
                        unhealthy_thresh,
                        healthy_thresh,
                    )
                });
            }
        }

        while let Some(joined) = tasks.join_next().await {
            if let Ok((pool_id, endpoint_id, ok, rtt_ms, unhealthy_thresh, healthy_thresh)) = joined
            {
                let became_healthy = self.health_map.record_probe(
                    &pool_id,
                    &endpoint_id,
                    ok,
                    rtt_ms,
                    unhealthy_thresh,
                    healthy_thresh,
                );
                if !ok && !became_healthy {
                    tracing::debug!(
                        pool_id = %pool_id,
                        endpoint_id = %endpoint_id,
                        "active VIP probe marked endpoint unhealthy"
                    );
                }
            }
        }
    }

    /// Runs periodic VIP probing until `shutdown` transitions to `true` or its sender drops.
    pub async fn run(&self, mut shutdown: watch::Receiver<bool>) {
        loop {
            if *shutdown.borrow() {
                break;
            }
            self.probe_once().await;

            let sleep_dur = self.next_interval();
            tokio::select! {
                () = tokio::time::sleep(sleep_dur) => {}
                changed = shutdown.changed() => {
                    if changed.is_err() || *shutdown.borrow() {
                        break;
                    }
                }
            }
        }
    }

    fn next_interval(&self) -> Duration {
        if let Some(override_dur) = self.config.interval_override {
            return override_dur.max(Duration::from_millis(10));
        }
        let snap = self.snapshot.load();
        let min_secs = snap
            .gslb_pools
            .values()
            .filter(|p| p.health_check.enabled)
            .map(|p| p.health_check.interval_secs.max(1))
            .min()
            .unwrap_or_else(default_interval_secs);
        Duration::from_secs(min_secs)
    }
}

const fn default_interval_secs() -> u64 {
    10
}

fn endpoint_probe_addrs(endpoint: &GslbEndpoint, port: u16) -> Vec<SocketAddr> {
    let mut addrs = Vec::with_capacity(2);
    if let Some(v4) = endpoint.ipv4 {
        addrs.push(SocketAddr::new(IpAddr::V4(v4), port));
    }
    if let Some(v6) = endpoint.ipv6 {
        addrs.push(SocketAddr::new(IpAddr::V6(v6), port));
    }
    addrs
}

async fn probe_addrs(addrs: &[SocketAddr], timeout: Duration) -> (bool, Option<u32>) {
    let mut max_rtt_ms = 0u32;
    for &addr in addrs {
        let start = Instant::now();
        match tokio::time::timeout(timeout, TcpStream::connect(addr)).await {
            Ok(Ok(_stream)) => {
                let rtt = u32::try_from(start.elapsed().as_millis()).unwrap_or(u32::MAX);
                max_rtt_ms = max_rtt_ms.max(rtt);
            }
            Ok(Err(_)) | Err(_) => return (false, None),
        }
    }
    (true, Some(max_rtt_ms))
}

/// Computes the pool's minimum configured probe interval (exposed for diagnostics).
#[must_use]
pub fn min_pool_probe_interval(pools: &[&GslbPoolConfig]) -> Duration {
    let secs = pools
        .iter()
        .filter(|p| p.health_check.enabled)
        .map(|p| p.health_check.interval_secs.max(1))
        .min()
        .unwrap_or(10);
    Duration::from_secs(secs)
}
