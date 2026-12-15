//! Active background health prober for [`UpstreamPoolManager`].

use std::collections::HashMap;
use std::sync::Arc;
use std::time::{Duration, Instant};

use nozdormu_proto::UpstreamPoolId;
use tokio::sync::watch;
use tokio::task::JoinHandle;

use crate::manager::UpstreamPoolManager;

const PROBER_TICK: Duration = Duration::from_millis(200);

/// Spawns a background task that probes all pools with `health_check.enabled` at their
/// configured intervals until `shutdown` becomes `true` (or the sender is dropped).
#[must_use]
pub fn spawn_health_prober(
    manager: Arc<UpstreamPoolManager>,
    mut shutdown: watch::Receiver<bool>,
) -> JoinHandle<()> {
    tokio::spawn(async move {
        let mut last_probed: HashMap<UpstreamPoolId, Instant> = HashMap::new();
        let mut ticker = tokio::time::interval(PROBER_TICK);
        ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);

        loop {
            tokio::select! {
                _ = ticker.tick() => {
                    let pools = manager.list_pools();
                    let now = Instant::now();
                    for pool in pools {
                        let hc = pool.health_check();
                        if !hc.enabled {
                            continue;
                        }
                        let interval = Duration::from_secs(hc.interval_secs.max(1));
                        let due = last_probed
                            .get(pool.id())
                            .is_none_or(|prev| now.saturating_duration_since(*prev) >= interval);
                        if due {
                            last_probed.insert(pool.id().clone(), now);
                            pool.probe_all().await;
                        }
                    }
                }
                changed = shutdown.changed() => {
                    if changed.is_err() || *shutdown.borrow() {
                        break;
                    }
                }
            }
        }
    })
}
