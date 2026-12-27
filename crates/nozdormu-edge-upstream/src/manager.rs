//! Hot-reloadable [`UpstreamPoolManager`] backed by `ArcSwap`.

use std::cell::RefCell;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use arc_swap::ArcSwap;
use http::{Request, Response};
use nozdormu_gateway_ir::{GatewayEndpointSpec, UpstreamPoolSpec};
use nozdormu_proto::{EdgeUpstreamPoolConfig, UpstreamPoolId};
use rustc_hash::{FxBuildHasher, FxHashMap};

use crate::body::BoxBody;
use crate::direct_h1::{DirectH1Lease, bump_endpoint_gc_epoch};
use crate::error::UpstreamError;
use crate::pool::{SendOptions, UpstreamPool, UpstreamResponse};
use crate::tuning::IngressTransportTuning;

static NEXT_MANAGER_ID: AtomicU64 = AtomicU64::new(1);

/// Thread-safe, lock-free reloadable registry of [`UpstreamPool`] instances.
#[derive(Debug)]
pub struct UpstreamPoolManager {
    manager_id: u64,
    epoch: AtomicU64,
    pools: ArcSwap<FxHashMap<UpstreamPoolId, Arc<UpstreamPool>>>,
    transport_tuning: ArcSwap<IngressTransportTuning>,
}

impl Default for UpstreamPoolManager {
    fn default() -> Self {
        Self {
            manager_id: NEXT_MANAGER_ID.fetch_add(1, Ordering::Relaxed),
            epoch: AtomicU64::new(0),
            pools: ArcSwap::from_pointee(FxHashMap::default()),
            transport_tuning: ArcSwap::from_pointee(IngressTransportTuning::default()),
        }
    }
}

impl UpstreamPoolManager {
    /// Creates an empty [`UpstreamPoolManager`].
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Stages registry edits without resetting the health of unchanged pools.
    #[must_use]
    pub fn staged_copy(&self) -> Self {
        Self {
            manager_id: NEXT_MANAGER_ID.fetch_add(1, Ordering::Relaxed),
            epoch: AtomicU64::new(0),
            pools: ArcSwap::from(self.pools.load_full()),
            transport_tuning: ArcSwap::from(self.transport_tuning.load_full()),
        }
    }

    /// Sets outbound TCP (`TCP_NOTSENT_LOWAT`, optional `TCP_CONGESTION`) and HTTP/2 flow-control
    /// window tuning for all current and future upstream pools in this manager.
    pub fn set_transport_tuning(&self, tuning: IngressTransportTuning) {
        let shared = Arc::new(tuning);
        self.transport_tuning.store(Arc::clone(&shared));
        let current = self.pools.load();
        for pool in current.values() {
            pool.set_tcp_tuning(&shared.tcp);
        }
    }

    /// Publishes a prepared registry. The caller serializes configuration writers.
    pub fn publish(&self, staged: Self) {
        self.pools.store(staged.pools.into_inner());
        self.epoch.fetch_add(1, Ordering::Release);
    }

    /// Constructs a manager populated from initial pool configurations.
    ///
    /// # Errors
    ///
    /// Returns [`UpstreamError`] if any pool configuration is invalid.
    pub fn from_configs(configs: &[EdgeUpstreamPoolConfig]) -> Result<Self, UpstreamError> {
        let manager = Self::new();
        manager.reload(configs)?;
        Ok(manager)
    }

    /// Atomically replaces all upstream pools from the provided configuration slice.
    ///
    /// # Errors
    ///
    /// Returns [`UpstreamError`] if any pool fails validation; existing pools remain active on
    /// error.
    pub fn reload(&self, configs: &[EdgeUpstreamPoolConfig]) -> Result<(), UpstreamError> {
        let tuning = self.transport_tuning.load();
        let mut next = FxHashMap::with_capacity_and_hasher(configs.len(), FxBuildHasher);
        for cfg in configs {
            let mut pool = UpstreamPool::from_config(cfg)?;
            pool.set_h2_tuning(tuning.h2);
            pool.set_tcp_tuning(&tuning.tcp);
            next.insert(cfg.id.clone(), Arc::new(pool));
        }
        self.pools.store(Arc::new(next));
        self.epoch.fetch_add(1, Ordering::Release);
        Ok(())
    }

    /// Atomically replaces all upstream pools using a custom passive circuit-breaker cooldown.
    ///
    /// # Errors
    ///
    /// Returns [`UpstreamError`] if any pool fails validation.
    pub fn reload_with_breaker_cooldown(
        &self,
        configs: &[EdgeUpstreamPoolConfig],
        circuit_open_duration: Duration,
    ) -> Result<(), UpstreamError> {
        let tuning = self.transport_tuning.load();
        let mut next = FxHashMap::with_capacity_and_hasher(configs.len(), FxBuildHasher);
        for cfg in configs {
            let mut pool =
                UpstreamPool::from_config_with_breaker_cooldown(cfg, circuit_open_duration)?;
            pool.set_h2_tuning(tuning.h2);
            pool.set_tcp_tuning(&tuning.tcp);
            next.insert(cfg.id.clone(), Arc::new(pool));
        }
        self.pools.store(Arc::new(next));
        self.epoch.fetch_add(1, Ordering::Release);
        Ok(())
    }

    /// Inserts or replaces a single pool atomically.
    pub fn upsert_pool(&self, pool: Arc<UpstreamPool>) {
        let current = self.pools.load();
        let mut next = (**current).clone();
        next.insert(pool.id().clone(), pool);
        self.pools.store(Arc::new(next));
        self.epoch.fetch_add(1, Ordering::Release);
    }

    /// Atomically replaces all upstream pools from Gateway IR [`UpstreamPoolSpec`] entries,
    /// diff-reconciling endpoint membership for pools whose transport settings are unchanged so
    /// existing Pods retain warm connections, `h2c` streams, EWMA stats, and circuit breakers.
    ///
    /// # Errors
    ///
    /// Returns [`UpstreamError`] if any pool fails validation.
    pub fn reload_gateway_specs(&self, specs: &[UpstreamPoolSpec]) -> Result<(), UpstreamError> {
        let current = self.pools.load();
        let tuning = self.transport_tuning.load();
        let mut next = FxHashMap::with_capacity_and_hasher(specs.len(), FxBuildHasher);
        let mut any_removed = false;

        for spec in specs {
            if let Some(existing) = current.get(&spec.id)
                && existing.matches_transport_spec(spec)
            {
                let (mut reconciled, removed) = existing.reconcile_endpoints(&spec.endpoints)?;
                reconciled.set_h2_tuning(tuning.h2);
                reconciled.set_tcp_tuning(&tuning.tcp);
                if removed > 0 {
                    any_removed = true;
                }
                next.insert(spec.id.clone(), Arc::new(reconciled));
            } else {
                if current.contains_key(&spec.id) {
                    any_removed = true;
                }
                let mut pool = UpstreamPool::from_gateway_spec(spec)?;
                pool.set_h2_tuning(tuning.h2);
                pool.set_tcp_tuning(&tuning.tcp);
                next.insert(spec.id.clone(), Arc::new(pool));
            }
        }
        if current.keys().any(|id| !next.contains_key(id)) {
            any_removed = true;
        }
        self.pools.store(Arc::new(next));
        self.epoch.fetch_add(1, Ordering::Release);
        if any_removed {
            bump_endpoint_gc_epoch();
        }
        Ok(())
    }

    /// Fast-path `EndpointDelta` update replacing endpoints of a single pool while preserving
    /// `Arc<EndpointState>` for unchanged Pods and marking `terminating && serving` Pods as
    /// `Draining`.
    ///
    /// Returns `Ok(true)` if the pool existed and was updated, or `Ok(false)` if not found.
    ///
    /// # Errors
    ///
    /// Returns [`UpstreamError`] if any new endpoint address is invalid.
    pub fn reconcile_pool_endpoints(
        &self,
        pool_id: &UpstreamPoolId,
        endpoints: &[GatewayEndpointSpec],
    ) -> Result<bool, UpstreamError> {
        let current = self.pools.load();
        let Some(existing) = current.get(pool_id) else {
            return Ok(false);
        };
        let (reconciled, removed) = existing.reconcile_endpoints(endpoints)?;
        let mut next = (**current).clone();
        next.insert(pool_id.clone(), Arc::new(reconciled));
        self.pools.store(Arc::new(next));
        self.epoch.fetch_add(1, Ordering::Release);
        if removed > 0 {
            bump_endpoint_gc_epoch();
        }
        Ok(true)
    }

    /// Removes a pool by identifier.
    pub fn remove_pool(&self, id: &UpstreamPoolId) {
        let current = self.pools.load();
        if !current.contains_key(id) {
            return;
        }
        let mut next = (**current).clone();
        next.remove(id);
        self.pools.store(Arc::new(next));
        self.epoch.fetch_add(1, Ordering::Release);
        bump_endpoint_gc_epoch();
    }

    /// Returns the monotonically increasing reload epoch for connection-local pool caching.
    #[must_use]
    pub fn epoch(&self) -> u64 {
        self.epoch.load(Ordering::Acquire)
    }

    /// Borrows a pool by identifier directly inside the thread-local epoch cache without cloning
    /// the outer map `Arc` or hitting `ArcSwap` debt slots on steady-state requests.
    pub fn with_pool<R>(
        &self,
        id: &UpstreamPoolId,
        f: impl FnOnce(Option<&Arc<UpstreamPool>>) -> R,
    ) -> R {
        type PoolCache = (u64, u64, Arc<FxHashMap<UpstreamPoolId, Arc<UpstreamPool>>>);
        thread_local! {
            static TL_POOLS: RefCell<Option<PoolCache>> = const { RefCell::new(None) };
        }
        let epoch = self.epoch.load(Ordering::Acquire);
        let mut f_opt = Some(f);
        let hit: Option<R> = TL_POOLS.with(|cell| {
            let borrow = cell.borrow();
            let (mid, cached_epoch, map) = borrow.as_ref()?;
            if *mid == self.manager_id && *cached_epoch == epoch {
                let func = f_opt.take()?;
                Some(func(map.get(id)))
            } else {
                None
            }
        });
        if let Some(val) = hit {
            return val;
        }
        let fresh = self.pools.load_full();
        let fresh_epoch = self.epoch.load(Ordering::Acquire);
        TL_POOLS.with(|cell| {
            *cell.borrow_mut() = Some((self.manager_id, fresh_epoch, fresh));
        });
        if let Some(func) = f_opt {
            TL_POOLS.with(|cell| {
                let borrow = cell.borrow();
                let map = borrow.as_ref().map(|(_, _, m)| m);
                func(map.and_then(|m| m.get(id)))
            })
        } else {
            unreachable!("TL_POOLS miss left closure consumed")
        }
    }

    /// Looks up a pool by identifier using a thread-local epoch cache.
    #[must_use]
    pub fn get(&self, id: &UpstreamPoolId) -> Option<Arc<UpstreamPool>> {
        self.with_pool(id, |opt| opt.map(Arc::clone))
    }

    /// Returns a snapshot of all currently registered pools.
    #[must_use]
    pub fn list_pools(&self) -> Vec<Arc<UpstreamPool>> {
        self.pools.load().values().map(Arc::clone).collect()
    }

    /// Dispatches a request to `pool_id`, using `lb_key` for consistent hashing when configured.
    ///
    /// # Errors
    ///
    /// Returns [`UpstreamError::PoolNotFound`] if `pool_id` does not exist, or errors from
    /// [`UpstreamPool::send_request`].
    pub async fn send_request(
        &self,
        pool_id: &UpstreamPoolId,
        lb_key: &str,
        req: Request<BoxBody>,
        options: SendOptions,
    ) -> Result<UpstreamResponse, UpstreamError> {
        let pool = self
            .get(pool_id)
            .ok_or_else(|| UpstreamError::PoolNotFound(pool_id.clone()))?;
        pool.send_request(lb_key, req, options).await
    }

    /// Dispatches a request to `pool_id`, computing the `KetamaHash` key lazily only when the
    /// pool uses consistent hashing (avoiding per-request `String` allocation under `P2cEwma`).
    ///
    /// # Errors
    ///
    /// Returns [`UpstreamError::PoolNotFound`] if `pool_id` does not exist, or errors from
    /// [`UpstreamPool::send_request`].
    pub async fn send_request_with_host(
        &self,
        pool_id: &UpstreamPoolId,
        host: &str,
        req: Request<BoxBody>,
        options: SendOptions,
    ) -> Result<UpstreamResponse, UpstreamError> {
        let pool = self
            .get(pool_id)
            .ok_or_else(|| UpstreamError::PoolNotFound(pool_id.clone()))?;
        if pool.lb_policy() == nozdormu_proto::LbPolicy::KetamaHash {
            let lb_key = format!("{host}{}", req.uri());
            pool.send_request(&lb_key, req, options).await
        } else {
            pool.send_request("", req, options).await
        }
    }

    /// Acquires a [`DirectH1Lease`] for `pool_id` using the thread-local epoch cache.
    ///
    /// # Errors
    ///
    /// Returns [`UpstreamError::PoolNotFound`] if `pool_id` does not exist, or errors from
    /// [`UpstreamPool::acquire_direct_h1`].
    pub async fn acquire_direct_h1_for_pool(
        &self,
        pool_id: &UpstreamPoolId,
        lb_key: &str,
        connect_timeout: Option<Duration>,
        must_probe: bool,
        prefer_fresh: bool,
    ) -> Result<Option<DirectH1Lease>, UpstreamError> {
        let pool = self
            .get(pool_id)
            .ok_or_else(|| UpstreamError::PoolNotFound(pool_id.clone()))?;
        pool.acquire_direct_h1(lb_key, connect_timeout, must_probe, prefer_fresh)
            .await
    }

    /// Low-overhead dispatch skipping `endpoint_addr` cloning on the proxy hot path.
    ///
    /// # Errors
    ///
    /// Returns [`UpstreamError::PoolNotFound`] if `pool_id` does not exist, or errors from
    /// [`UpstreamPool::send_request_fast`].
    pub async fn send_request_fast(
        &self,
        pool_id: &UpstreamPoolId,
        host: &str,
        req: Request<BoxBody>,
        options: SendOptions,
    ) -> Result<Response<BoxBody>, UpstreamError> {
        let pool = self
            .get(pool_id)
            .ok_or_else(|| UpstreamError::PoolNotFound(pool_id.clone()))?;
        if pool.lb_policy() == nozdormu_proto::LbPolicy::KetamaHash {
            let lb_key = format!("{host}{}", req.uri());
            pool.send_request_fast(&lb_key, req, options).await
        } else {
            pool.send_request_fast("", req, options).await
        }
    }
}
