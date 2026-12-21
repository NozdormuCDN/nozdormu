//! Load-balancing selectors: P2C-EWMA and consistent Ketama ring hashing.

use std::cell::Cell;
use std::sync::Arc;
use std::time::Instant;

use aws_lc_rs::digest::{SHA256, digest};
use aws_lc_rs::rand::{SecureRandom as _, SystemRandom};

use crate::pool::EndpointState;

fn thread_local_rand_u64() -> u64 {
    thread_local! {
        static TL_RNG: Cell<u64> = Cell::new({
            let mut seed_bytes = [0u8; 8];
            let rng = SystemRandom::new();
            let _ = rng.fill(&mut seed_bytes);
            let seed = u64::from_le_bytes(seed_bytes);
            if seed == 0 { 0x9e37_79b9_7f4a_7c15 } else { seed }
        });
    }
    TL_RNG.with(|cell| {
        let mut x = cell.get();
        x ^= x >> 12;
        x ^= x << 25;
        x ^= x >> 27;
        let next = if x == 0 { 0x9e37_79b9_7f4a_7c15 } else { x };
        cell.set(next);
        next.wrapping_mul(0x2545_f491_4f6c_dd1d)
    })
}

/// Thread-local xorshift64* PRNG wrapper retained for API compatibility.
#[derive(Debug, Default)]
pub(crate) struct FastRand;

impl FastRand {
    pub(crate) const fn new() -> Self {
        Self
    }

    #[allow(clippy::unused_self)]
    pub(crate) fn next_u64(&self) -> u64 {
        thread_local_rand_u64()
    }
}

/// Consistent Ketama ring with `160 * weight` virtual nodes per endpoint using SHA-256.
#[derive(Debug, Clone)]
pub(crate) struct KetamaRing {
    points: Vec<(u32, usize)>,
}

impl KetamaRing {
    pub(crate) fn build(endpoints: &[Arc<EndpointState>]) -> Self {
        let total_weight: usize = endpoints
            .iter()
            .map(|ep| usize::try_from(ep.weight.max(1)).unwrap_or(1))
            .sum();
        let mut points = Vec::with_capacity(total_weight.saturating_mul(160));

        for (idx, ep) in endpoints.iter().enumerate() {
            let weight = usize::try_from(ep.weight.max(1)).unwrap_or(1);
            let hashes_per_ep = weight.saturating_mul(40);
            for rep in 0..hashes_per_ep {
                let input = format!("{}-{rep}", ep.addr);
                let hash = digest(&SHA256, input.as_bytes());
                let bytes = hash.as_ref();
                for chunk in bytes.as_chunks::<4>().0.iter().take(4) {
                    let point = u32::from_le_bytes([chunk[0], chunk[1], chunk[2], chunk[3]]);
                    points.push((point, idx));
                }
            }
        }

        points.sort_unstable_by_key(|&(hash, idx)| (hash, idx));
        Self { points }
    }

    /// Selects the first available endpoint clockwise on the ring starting at `key`.
    pub(crate) fn select<'a>(
        &self,
        key: &str,
        endpoints: &'a [Arc<EndpointState>],
        now: Instant,
    ) -> Option<&'a Arc<EndpointState>> {
        if self.points.is_empty() || endpoints.is_empty() {
            return None;
        }
        let hash = digest(&SHA256, key.as_bytes());
        let b = hash.as_ref();
        let key_point = u32::from_le_bytes([b[0], b[1], b[2], b[3]]);

        let start = self.points.partition_point(|&(p, _)| p < key_point);
        let len = self.points.len();
        let mut checked = vec![false; endpoints.len()];
        let mut checked_count = 0usize;

        for offset in 0..len {
            let (_, ep_idx) = self.points[(start + offset) % len];
            if !checked[ep_idx] {
                checked[ep_idx] = true;
                checked_count += 1;
                if endpoints[ep_idx].is_candidate(now) && endpoints[ep_idx].try_acquire_circuit(now)
                {
                    return Some(&endpoints[ep_idx]);
                }
                if checked_count == endpoints.len() {
                    break;
                }
            }
        }
        None
    }
}

/// Zero-allocation Power-of-two-choices selector scored by `ewma_ns * (inflight + 1) / weight`.
pub(crate) fn select_p2c_ewma<'a>(
    endpoints: &'a [Arc<EndpointState>],
    rand: &FastRand,
    now: Option<Instant>,
) -> Option<&'a Arc<EndpointState>> {
    match endpoints.len() {
        0 => None,
        1 => endpoints[0]
            .try_acquire_circuit_fast(now)
            .then_some(&endpoints[0]),
        len => {
            let idx_a =
                usize::try_from(rand.next_u64() % u64::try_from(len).unwrap_or(1)).unwrap_or(0);
            let mut idx_b =
                usize::try_from(rand.next_u64() % u64::try_from(len - 1).unwrap_or(1)).unwrap_or(0);
            if idx_b >= idx_a {
                idx_b += 1;
            }
            let cand_a = &endpoints[idx_a];
            let cand_b = &endpoints[idx_b];
            let a_ok = cand_a.is_candidate_fast(now);
            let b_ok = cand_b.is_candidate_fast(now);
            if a_ok && b_ok {
                let (first, second) = if cand_a.p2c_score() <= cand_b.p2c_score() {
                    (cand_a, cand_b)
                } else {
                    (cand_b, cand_a)
                };
                if first.try_acquire_circuit_fast(now) {
                    return Some(first);
                }
                if second.try_acquire_circuit_fast(now) {
                    return Some(second);
                }
            } else if a_ok && cand_a.try_acquire_circuit_fast(now) {
                return Some(cand_a);
            } else if b_ok && cand_b.try_acquire_circuit_fast(now) {
                return Some(cand_b);
            }
            endpoints.iter().find(|ep| ep.try_acquire_circuit_fast(now))
        }
    }
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use nozdormu_proto::UpstreamEndpoint;

    use super::*;

    fn test_endpoints(count: usize) -> Vec<Arc<EndpointState>> {
        (0..count)
            .map(|i| {
                Arc::new(
                    EndpointState::new(
                        &UpstreamEndpoint {
                            addr: format!("127.0.0.1:{}", 9000 + i),
                            weight: 1,
                            tls: false,
                        },
                        3,
                        2,
                        Duration::from_secs(10),
                    )
                    .expect("valid endpoint"),
                )
            })
            .collect()
    }

    #[test]
    fn ketama_is_deterministic_and_skips_unhealthy() {
        let eps = test_endpoints(4);
        let ring = KetamaRing::build(&eps);
        let now = Instant::now();

        let first = ring.select("/assets/logo.png", &eps, now).expect("ep");
        let second = ring.select("/assets/logo.png", &eps, now).expect("ep");
        assert_eq!(first.addr, second.addr);

        let chosen_addr = first.addr.clone();
        first.set_active_healthy(false);

        let fallback = ring
            .select("/assets/logo.png", &eps, now)
            .expect("fallback ep");
        assert_ne!(fallback.addr, chosen_addr);
    }

    #[test]
    fn p2c_ewma_prefers_lower_latency_endpoint() {
        let eps = test_endpoints(2);
        eps[0].record_latency(Duration::from_millis(100));
        eps[1].record_latency(Duration::from_millis(1));
        let rand = FastRand::new();
        let now = Instant::now();

        for _ in 0..10 {
            let chosen = select_p2c_ewma(&eps, &rand, Some(now)).expect("ep");
            assert_eq!(chosen.addr, eps[1].addr);
        }
    }
}
