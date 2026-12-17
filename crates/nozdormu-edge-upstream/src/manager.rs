//! Hot-reloadable [`UpstreamPoolManager`] backed by `ArcSwap`.

use std::collections::HashMap;
use std::sync::Arc;
use std::time::Duration;

use arc_swap::ArcSwap;
use http::Request;
use nozdormu_proto::{EdgeUpstreamPoolConfig, UpstreamPoolId};

use crate::body::BoxBody;
use crate::error::UpstreamError;
use crate::pool::{SendOptions, UpstreamPool, UpstreamResponse};

/// Thread-safe, lock-free reloadable registry of [`UpstreamPool`] instances.
#[derive(Debug, Default)]
pub struct UpstreamPoolManager {
    pools: ArcSwap<HashMap<UpstreamPoolId, Arc<UpstreamPool>>>,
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
            pools: ArcSwap::from(self.pools.load_full()),
        }
    }

    /// Publishes a prepared registry. The caller serializes configuration writers.
    pub fn publish(&self, staged: Self) {
        self.pools.store(staged.pools.into_inner());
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
        let mut next = HashMap::with_capacity(configs.len());
        for cfg in configs {
            let pool = Arc::new(UpstreamPool::from_config(cfg)?);
            next.insert(cfg.id.clone(), pool);
        }
        self.pools.store(Arc::new(next));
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
        let mut next = HashMap::with_capacity(configs.len());
        for cfg in configs {
            let pool = Arc::new(UpstreamPool::from_config_with_breaker_cooldown(
                cfg,
                circuit_open_duration,
            )?);
            next.insert(cfg.id.clone(), pool);
        }
        self.pools.store(Arc::new(next));
        Ok(())
    }

    /// Inserts or replaces a single pool atomically.
    pub fn upsert_pool(&self, pool: Arc<UpstreamPool>) {
        let current = self.pools.load();
        let mut next = (**current).clone();
        next.insert(pool.id().clone(), pool);
        self.pools.store(Arc::new(next));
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
    }

    /// Looks up a pool by identifier.
    #[must_use]
    pub fn get(&self, id: &UpstreamPoolId) -> Option<Arc<UpstreamPool>> {
        self.pools.load().get(id).map(Arc::clone)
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
}
