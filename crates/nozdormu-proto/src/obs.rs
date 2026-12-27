//! Per-run read-only `observation_session_id` high-water observers (`D4`) shared by
//! `nozdormu-ctrl`, `nozdormu-dns`, and `nozdormu-edge` (`Front` & `Worker`).

use std::collections::HashMap;
use std::fs;
use std::sync::Mutex;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Instant, SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize};

const MAX_ACTIVE_SESSIONS: usize = 64;

/// Point-in-time and high-water peak sample for a single observed gauge within an observation session.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ObservationMetricSample {
    /// Metric name (e.g., `active_connections`, `open_fds`, `queue_depth`).
    pub name: String,
    /// Value captured when the observation session started.
    pub baseline_val: u64,
    /// Latest observed value.
    pub current_val: u64,
    /// Maximum value observed since `start_ns`.
    pub peak_val: u64,
}

/// Read-only per-run observation session snapshot exposing `(session_id, start_ns, baseline_val, peak_val)`
/// plus `(boot_id, pid, start_time_ticks)` process identity proof without modifying shared counters.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ObservationSessionSnapshot {
    /// Caller-supplied observation session identifier.
    pub session_id: String,
    /// Monotonic nanoseconds elapsed since process start (or Unix ns anchor) when the session began.
    pub start_ns: u64,
    /// Current monotonic elapsed nanoseconds at sample time.
    pub sample_ns: u64,
    /// Unix timestamp in nanoseconds when the session was opened.
    pub started_unix_ns: u64,
    /// Linux kernel `/proc/sys/kernel/random/boot_id` UUID (or `"unknown"` on non-Linux).
    pub boot_id: String,
    /// Process identifier (`std::process::id()`).
    pub pid: u32,
    /// Process start time in clock ticks from `/proc/self/stat` field 22 (0 if unavailable).
    pub start_time_ticks: u64,
    /// Per-metric baseline, current, and peak high-water samples.
    pub metrics: Vec<ObservationMetricSample>,
}

#[derive(Debug)]
struct SessionEntry {
    start_ns: u64,
    started_unix_ns: u64,
    baselines: HashMap<String, u64>,
    peaks: HashMap<String, u64>,
    created_seq: u64,
}

/// Bounded thread-safe registry of active `observation_session_id` high-water observers.
#[derive(Debug)]
pub struct ObservationSessionRegistry {
    boot_instant: Instant,
    boot_id: String,
    pid: u32,
    start_time_ticks: u64,
    sessions: Mutex<HashMap<String, SessionEntry>>,
    has_active: AtomicBool,
    next_seq: std::sync::atomic::AtomicU64,
}

impl Default for ObservationSessionRegistry {
    fn default() -> Self {
        Self::new()
    }
}

impl ObservationSessionRegistry {
    /// Creates a new [`ObservationSessionRegistry`] anchored to the current process identity.
    #[must_use]
    pub fn new() -> Self {
        Self {
            boot_instant: Instant::now(),
            boot_id: read_boot_id(),
            pid: std::process::id(),
            start_time_ticks: read_proc_start_ticks(),
            sessions: Mutex::new(HashMap::new()),
            has_active: AtomicBool::new(false),
            next_seq: std::sync::atomic::AtomicU64::new(1),
        }
    }

    fn monotonic_ns(&self) -> u64 {
        u64::try_from(self.boot_instant.elapsed().as_nanos()).unwrap_or(u64::MAX)
    }

    /// Returns `true` when at least one `observation_session_id` is currently active.
    #[must_use]
    pub fn has_active(&self) -> bool {
        self.has_active.load(Ordering::Acquire)
    }

    /// Starts (or fetches if already active) an observation session with `initial_metrics`.
    pub fn start_session(
        &self,
        session_id: &str,
        initial_metrics: &[(&str, u64)],
    ) -> ObservationSessionSnapshot {
        let now_mono = self.monotonic_ns();
        let now_unix = unix_now_ns();
        let mut guard = self
            .sessions
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if !guard.contains_key(session_id) {
            if guard.len() >= MAX_ACTIVE_SESSIONS
                && let Some(oldest_key) = guard
                    .iter()
                    .min_by_key(|(_, v)| v.created_seq)
                    .map(|(k, _)| k.clone())
            {
                guard.remove(&oldest_key);
            }
            let seq = self
                .next_seq
                .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            let mut baselines = HashMap::new();
            let mut peaks = HashMap::new();
            for &(name, val) in initial_metrics {
                baselines.insert(name.to_owned(), val);
                peaks.insert(name.to_owned(), val);
            }
            guard.insert(
                session_id.to_owned(),
                SessionEntry {
                    start_ns: now_mono,
                    started_unix_ns: now_unix,
                    baselines,
                    peaks,
                    created_seq: seq,
                },
            );
            self.has_active.store(true, Ordering::Release);
        }
        Self::build_snapshot_locked(
            session_id,
            guard.get(session_id),
            initial_metrics,
            now_mono,
            &self.boot_id,
            self.pid,
            self.start_time_ticks,
        )
    }

    /// Updates peak high-water marks across all active observation sessions for `metric_name`.
    pub fn observe(&self, metric_name: &str, value: u64) {
        if !self.has_active.load(Ordering::Acquire) {
            return;
        }
        let Ok(mut guard) = self.sessions.lock() else {
            return;
        };
        if guard.is_empty() {
            self.has_active.store(false, Ordering::Release);
            return;
        }
        for entry in guard.values_mut() {
            entry
                .baselines
                .entry(metric_name.to_owned())
                .or_insert(value);
            let peak = entry.peaks.entry(metric_name.to_owned()).or_insert(value);
            if value > *peak {
                *peak = value;
            }
        }
    }

    /// Atomically updates peak high-water marks across all active observation sessions for all
    /// named `(metric_name, value)` pairs in `samples`.
    pub fn observe_all(&self, samples: &[(&str, u64)]) {
        if !self.has_active.load(Ordering::Acquire) {
            return;
        }
        let Ok(mut guard) = self.sessions.lock() else {
            return;
        };
        if guard.is_empty() {
            self.has_active.store(false, Ordering::Release);
            return;
        }
        for entry in guard.values_mut() {
            for &(metric_name, value) in samples {
                entry
                    .baselines
                    .entry(metric_name.to_owned())
                    .or_insert(value);
                let peak = entry.peaks.entry(metric_name.to_owned()).or_insert(value);
                if value > *peak {
                    *peak = value;
                }
            }
        }
    }

    /// Samples an existing observation session against `current_metrics`, returning `None` if unknown.
    #[must_use]
    pub fn sample_session(
        &self,
        session_id: &str,
        current_metrics: &[(&str, u64)],
    ) -> Option<ObservationSessionSnapshot> {
        let now_mono = self.monotonic_ns();
        let mut guard = self
            .sessions
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let entry = guard.get_mut(session_id)?;
        for &(name, val) in current_metrics {
            entry.baselines.entry(name.to_owned()).or_insert(val);
            let peak = entry.peaks.entry(name.to_owned()).or_insert(val);
            if val > *peak {
                *peak = val;
            }
        }
        Some(Self::build_snapshot_locked(
            session_id,
            Some(entry),
            current_metrics,
            now_mono,
            &self.boot_id,
            self.pid,
            self.start_time_ticks,
        ))
    }

    /// Removes and returns the final snapshot of `session_id` if present.
    pub fn stop_session(
        &self,
        session_id: &str,
        current_metrics: &[(&str, u64)],
    ) -> Option<ObservationSessionSnapshot> {
        let snap = self.sample_session(session_id, current_metrics)?;
        let mut guard = self
            .sessions
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        guard.remove(session_id);
        self.has_active.store(!guard.is_empty(), Ordering::Release);
        Some(snap)
    }

    fn build_snapshot_locked(
        session_id: &str,
        entry: Option<&SessionEntry>,
        current_metrics: &[(&str, u64)],
        sample_ns: u64,
        boot_id: &str,
        pid: u32,
        start_time_ticks: u64,
    ) -> ObservationSessionSnapshot {
        let Some(entry) = entry else {
            return ObservationSessionSnapshot {
                session_id: session_id.to_owned(),
                start_ns: sample_ns,
                sample_ns,
                started_unix_ns: unix_now_ns(),
                boot_id: boot_id.to_owned(),
                pid,
                start_time_ticks,
                metrics: Vec::new(),
            };
        };
        let mut metrics = Vec::with_capacity(current_metrics.len());
        for &(name, current_val) in current_metrics {
            let baseline_val = entry.baselines.get(name).copied().unwrap_or(current_val);
            let peak_val = entry
                .peaks
                .get(name)
                .copied()
                .unwrap_or(current_val)
                .max(current_val);
            metrics.push(ObservationMetricSample {
                name: name.to_owned(),
                baseline_val,
                current_val,
                peak_val,
            });
        }
        ObservationSessionSnapshot {
            session_id: session_id.to_owned(),
            start_ns: entry.start_ns,
            sample_ns,
            started_unix_ns: entry.started_unix_ns,
            boot_id: boot_id.to_owned(),
            pid,
            start_time_ticks,
            metrics,
        }
    }
}

/// Counts currently open file descriptors in `/proc/self/fd` (returns 0 if unavailable).
#[must_use]
pub fn current_open_fds() -> u64 {
    fs::read_dir("/proc/self/fd").map_or(0, |rd| u64::try_from(rd.count()).unwrap_or(u64::MAX))
}

fn read_boot_id() -> String {
    fs::read_to_string("/proc/sys/kernel/random/boot_id")
        .map_or_else(|_| "unknown".to_owned(), |s| s.trim().to_owned())
}

fn read_proc_start_ticks() -> u64 {
    let Ok(stat) = fs::read_to_string("/proc/self/stat") else {
        return 0;
    };
    let Some(rparen) = stat.rfind(')') else {
        return 0;
    };
    let after = stat.get(rparen + 1..).unwrap_or("");
    // Field 22 in /proc/self/stat is the 20th whitespace-separated token after `)` (field 2).
    after
        .split_whitespace()
        .nth(19)
        .and_then(|tok| tok.parse::<u64>().ok())
        .unwrap_or(0)
}

fn unix_now_ns() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| u64::try_from(d.as_nanos()).unwrap_or(u64::MAX))
}
