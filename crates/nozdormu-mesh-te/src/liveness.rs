//! Data-plane traffic liveness (`DataLiveness`) preventing false failover when active probes are
//! dropped during link saturation while real payload bytes continue arriving.

use std::collections::HashMap;
use std::hash::Hash;

/// Interval between consecutive RX-counter samples once probes become overdue (`70 ms`).
pub const SAMPLE_INTERVAL_NS: u64 = 70_000_000;
/// Minimum RX-byte growth between two samples that proves live payload delivery (`512 B`).
pub const MIN_GROWTH_BYTES: u64 = 512;
/// Evidence freshness horizon (`250 ms`).
pub const EVIDENCE_TTL_NS: u64 = 250_000_000;
/// Probe-overdue multiplier (`1.3x` probe interval).
pub const OVERDUE_NUM: u64 = 13;
/// Probe-overdue denominator (`10`).
pub const OVERDUE_DEN: u64 = 10;
/// Full probe-silence cutoff (`3.5x` probe interval, or `270 ms` for fast `50 ms` probing).
pub const FAST_SILENCE_NS: u64 = 270_000_000;

/// Verdict returned by [`DataLivenessTracker::evaluate`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LivenessVerdict {
    /// Active probes are arriving within budget.
    ProbeHealthy,
    /// Probes are overdue/lost, but recent payload RX growth proved the link is alive.
    SavedByData,
    /// Both active probes and payload RX bytes stalled; declare the link down.
    LinkDown,
}

#[derive(Debug, Clone, Copy)]
struct RxSample {
    bytes: u64,
    sample_mono_ns: u64,
    last_growth_mono_ns: Option<u64>,
}

/// Generic payload-RX liveness tracker keyed by peer `NodeId` or `UpstreamPoolId`.
#[derive(Debug, Clone)]
pub struct DataLivenessTracker<K> {
    samples: HashMap<K, RxSample>,
    sample_interval_ns: u64,
    min_growth_bytes: u64,
    evidence_ttl_ns: u64,
    saves_total: u64,
}

impl<K: Eq + Hash> Default for DataLivenessTracker<K> {
    fn default() -> Self {
        Self::new()
    }
}

impl<K: Eq + Hash> DataLivenessTracker<K> {
    /// Creates a [`DataLivenessTracker`] with default `70 ms` / `512 B` / `250 ms` thresholds.
    #[must_use]
    pub fn new() -> Self {
        Self {
            samples: HashMap::new(),
            sample_interval_ns: SAMPLE_INTERVAL_NS,
            min_growth_bytes: MIN_GROWTH_BYTES,
            evidence_ttl_ns: EVIDENCE_TTL_NS,
            saves_total: 0,
        }
    }

    /// Total times payload RX growth suppressed a false `LinkDown` verdict.
    #[must_use]
    pub const fn saves_total(&self) -> u64 {
        self.saves_total
    }

    /// Records a monotonic `rx_bytes` counter observation for `key` at `now_mono_ns`.
    pub fn observe_rx_bytes(&mut self, key: K, rx_bytes: u64, now_mono_ns: u64) {
        if let Some(entry) = self.samples.get_mut(&key) {
            let elapsed = now_mono_ns.saturating_sub(entry.sample_mono_ns);
            if elapsed >= self.sample_interval_ns {
                if rx_bytes.saturating_sub(entry.bytes) >= self.min_growth_bytes {
                    entry.last_growth_mono_ns = Some(now_mono_ns);
                }
                entry.bytes = rx_bytes;
                entry.sample_mono_ns = now_mono_ns;
            } else if rx_bytes.saturating_sub(entry.bytes) >= self.min_growth_bytes {
                // Capture immediate bulk growth even before the full sample interval elapses.
                entry.last_growth_mono_ns = Some(now_mono_ns);
                entry.bytes = rx_bytes;
                entry.sample_mono_ns = now_mono_ns;
            }
        } else {
            self.samples.insert(
                key,
                RxSample {
                    bytes: rx_bytes,
                    sample_mono_ns: now_mono_ns,
                    last_growth_mono_ns: None,
                },
            );
        }
    }

    /// Evaluates link liveness combining probe silence duration with payload RX evidence.
    pub fn evaluate(
        &mut self,
        key: &K,
        last_probe_rx_ns: u64,
        probe_interval_ns: u64,
        now_mono_ns: u64,
    ) -> LivenessVerdict {
        let silent_for = now_mono_ns.saturating_sub(last_probe_rx_ns);
        let silence_cutoff = if probe_interval_ns <= 100_000_000 {
            FAST_SILENCE_NS.max(probe_interval_ns.saturating_mul(7) / 2)
        } else {
            probe_interval_ns.saturating_mul(7) / 2
        };
        let overdue_cutoff = probe_interval_ns
            .saturating_mul(OVERDUE_NUM)
            .div_ceil(OVERDUE_DEN);

        if silent_for < overdue_cutoff {
            return LivenessVerdict::ProbeHealthy;
        }
        let has_fresh_data = self
            .samples
            .get(key)
            .and_then(|s| s.last_growth_mono_ns)
            .is_some_and(|t| now_mono_ns.saturating_sub(t) <= self.evidence_ttl_ns);

        if silent_for < silence_cutoff {
            return if has_fresh_data {
                LivenessVerdict::SavedByData
            } else {
                LivenessVerdict::ProbeHealthy
            };
        }

        if has_fresh_data {
            self.saves_total = self.saves_total.saturating_add(1);
            LivenessVerdict::SavedByData
        } else {
            LivenessVerdict::LinkDown
        }
    }

    /// Removes stale entries when a peer or pool is removed from the roster.
    pub fn remove(&mut self, key: &K) {
        self.samples.remove(key);
    }
}
