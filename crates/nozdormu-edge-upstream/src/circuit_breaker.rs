//! Passive circuit breaker state machine (`Closed` -> `Open` -> `HalfOpen`).

use std::time::{Duration, Instant};

#[derive(Debug)]
pub(crate) enum BreakerPhase {
    Closed {
        consecutive_failures: u32,
    },
    Open {
        opened_at: Instant,
    },
    HalfOpen {
        in_flight_probe: bool,
        consecutive_successes: u32,
    },
}

#[derive(Debug)]
pub(crate) struct CircuitBreaker {
    phase: BreakerPhase,
    failure_threshold: u32,
    success_threshold: u32,
    open_duration: Duration,
}

impl CircuitBreaker {
    pub(crate) fn new(
        failure_threshold: u32,
        success_threshold: u32,
        open_duration: Duration,
    ) -> Self {
        Self {
            phase: BreakerPhase::Closed {
                consecutive_failures: 0,
            },
            failure_threshold: failure_threshold.max(1),
            success_threshold: success_threshold.max(1),
            open_duration,
        }
    }

    /// Returns `true` when the breaker is in its healthy `Closed` state with zero failures.
    pub(crate) const fn is_clean_closed(&self) -> bool {
        matches!(
            self.phase,
            BreakerPhase::Closed {
                consecutive_failures: 0
            }
        )
    }

    /// Returns `true` if this endpoint is eligible to be considered for selection (does NOT mutate).
    pub(crate) fn is_selectable(&self, now: Instant) -> bool {
        match &self.phase {
            BreakerPhase::Closed { .. } => true,
            BreakerPhase::Open { opened_at } => {
                now.saturating_duration_since(*opened_at) >= self.open_duration
            }
            BreakerPhase::HalfOpen {
                in_flight_probe, ..
            } => !*in_flight_probe,
        }
    }

    /// Returns `true` if a request may currently be dispatched to this endpoint.
    ///
    /// When `Open` and `open_duration` has elapsed, transitions to `HalfOpen` for a single probe
    /// request.
    pub(crate) fn allow_request(&mut self, now: Instant) -> bool {
        match &mut self.phase {
            BreakerPhase::Closed { .. } => true,
            BreakerPhase::Open { opened_at } => {
                if now.saturating_duration_since(*opened_at) >= self.open_duration {
                    self.phase = BreakerPhase::HalfOpen {
                        in_flight_probe: true,
                        consecutive_successes: 0,
                    };
                    true
                } else {
                    false
                }
            }
            BreakerPhase::HalfOpen {
                in_flight_probe, ..
            } => {
                if *in_flight_probe {
                    false
                } else {
                    *in_flight_probe = true;
                    true
                }
            }
        }
    }

    /// Records a successful request or probe.
    pub(crate) fn record_success(&mut self) {
        match &mut self.phase {
            BreakerPhase::Closed {
                consecutive_failures,
            } => {
                *consecutive_failures = 0;
            }
            BreakerPhase::Open { .. } => {
                // Active health prober can recover an open breaker directly via `force_close`,
                // or a completed probe can advance it.
                self.phase = BreakerPhase::Closed {
                    consecutive_failures: 0,
                };
            }
            BreakerPhase::HalfOpen {
                in_flight_probe,
                consecutive_successes,
            } => {
                *in_flight_probe = false;
                *consecutive_successes = consecutive_successes.saturating_add(1);
                if *consecutive_successes >= self.success_threshold {
                    self.phase = BreakerPhase::Closed {
                        consecutive_failures: 0,
                    };
                }
            }
        }
    }

    /// Records a failed request or probe.
    pub(crate) fn record_failure(&mut self, now: Instant) {
        match &mut self.phase {
            BreakerPhase::Closed {
                consecutive_failures,
            } => {
                *consecutive_failures = consecutive_failures.saturating_add(1);
                if *consecutive_failures >= self.failure_threshold {
                    self.phase = BreakerPhase::Open { opened_at: now };
                }
            }
            BreakerPhase::Open { opened_at } => {
                *opened_at = now;
            }
            BreakerPhase::HalfOpen { .. } => {
                self.phase = BreakerPhase::Open { opened_at: now };
            }
        }
    }

    /// Forces the circuit breaker back to `Closed` (used by active health probe recovery).
    pub(crate) fn reset_closed(&mut self) {
        self.phase = BreakerPhase::Closed {
            consecutive_failures: 0,
        };
    }

    /// Forces the circuit breaker to `Open` (used when active probing marks endpoint unhealthy).
    pub(crate) fn force_open(&mut self, now: Instant) {
        self.phase = BreakerPhase::Open { opened_at: now };
    }

    /// Releases an in-flight `HalfOpen` probe slot when an attempt was aborted before producing an
    /// upstream success or failure signal (for example, a stale pooled socket retry or client
    /// disconnect).
    pub(crate) fn release_half_open_probe(&mut self) {
        if let BreakerPhase::HalfOpen {
            in_flight_probe, ..
        } = &mut self.phase
        {
            *in_flight_probe = false;
        }
    }

    pub(crate) fn is_open(&self) -> bool {
        matches!(self.phase, BreakerPhase::Open { .. })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn transitions_closed_open_half_open_closed() {
        let t0 = Instant::now();
        let mut cb = CircuitBreaker::new(2, 2, Duration::from_secs(5));

        assert!(cb.allow_request(t0));
        cb.record_failure(t0);
        assert!(!cb.is_open());

        cb.record_failure(t0);
        assert!(cb.is_open());
        assert!(!cb.allow_request(t0 + Duration::from_secs(2)));

        // Cooldown elapsed -> single half-open probe allowed
        let t1 = t0 + Duration::from_secs(6);
        assert!(cb.allow_request(t1));
        assert!(!cb.allow_request(t1));

        cb.record_success();
        assert!(!cb.is_open());
        assert!(cb.allow_request(t1));
        cb.record_success();
        assert!(!cb.is_open());

        // Failure in half-open re-opens immediately
        cb.record_failure(t1);
        cb.record_failure(t1);
        assert!(cb.is_open());
        let t2 = t1 + Duration::from_secs(6);
        assert!(cb.allow_request(t2));
        cb.record_failure(t2);
        assert!(cb.is_open());
    }

    #[test]
    fn half_open_probe_release_allows_subsequent_probe() {
        let t0 = Instant::now();
        let mut cb = CircuitBreaker::new(1, 1, Duration::from_secs(5));

        cb.record_failure(t0);
        assert!(cb.is_open());

        let t1 = t0 + Duration::from_secs(6);
        assert!(cb.allow_request(t1));
        // Concurrent request is blocked while the single probe is in flight.
        assert!(!cb.allow_request(t1));
        assert!(!cb.is_selectable(t1));

        // Releasing the aborted probe allows the next request to probe immediately.
        cb.release_half_open_probe();
        assert!(cb.is_selectable(t1));
        assert!(cb.allow_request(t1));

        cb.record_success();
        assert!(!cb.is_open());
        assert!(cb.is_clean_closed());
    }
}
