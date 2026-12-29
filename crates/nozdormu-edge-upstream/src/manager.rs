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
use crate::mesh_hook::{
    MeshL4Stream, MeshL7DispatchOutcome, MeshRelayClient, MeshUdpSocket, OriginLegSnapshot,
    infer_l7_route_color,
};
use crate::pool::{SendOptions, UpstreamPool, UpstreamResponse};
use crate::tuning::IngressTransportTuning;

static NEXT_MANAGER_ID: AtomicU64 = AtomicU64::new(1);

tokio::task_local! {
    static MESH_DIRECT_ONLY: bool;
}

/// Returns `true` when the current task is executing inside a terminal mesh exit scope and must
/// dispatch directly to local upstream pools without re-entering the mesh relay.
#[must_use]
pub fn is_mesh_direct_only() -> bool {
    MESH_DIRECT_ONLY.try_with(|v| *v).unwrap_or(false)
}

/// Executes `fut` in a task-local scope that bypasses the attached mesh relay hook on every
/// upstream dispatch call (`send_request`, `send_request_with_host`, `send_request_fast`,
/// `dial_l4_stream`, `bind_l4_udp_socket`).
pub async fn with_mesh_direct_only<F: std::future::Future>(fut: F) -> F::Output {
    MESH_DIRECT_ONLY.scope(true, fut).await
}

/// Thread-safe, lock-free reloadable registry of [`UpstreamPool`] instances.
#[derive(Debug)]
pub struct UpstreamPoolManager {
    manager_id: u64,
    epoch: AtomicU64,
    pools: ArcSwap<FxHashMap<UpstreamPoolId, Arc<UpstreamPool>>>,
    transport_tuning: ArcSwap<IngressTransportTuning>,
    mesh_relay: ArcSwap<Option<Arc<dyn MeshRelayClient>>>,
}

impl Default for UpstreamPoolManager {
    fn default() -> Self {
        Self {
            manager_id: NEXT_MANAGER_ID.fetch_add(1, Ordering::Relaxed),
            epoch: AtomicU64::new(0),
            pools: ArcSwap::from_pointee(FxHashMap::default()),
            transport_tuning: ArcSwap::from_pointee(IngressTransportTuning::default()),
            mesh_relay: ArcSwap::from_pointee(None),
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
            mesh_relay: ArcSwap::from(self.mesh_relay.load_full()),
        }
    }

    /// Attaches or clears the directional mesh relay client hook used for cross-continent steering.
    pub fn set_mesh_relay(&self, relay: Option<Arc<dyn MeshRelayClient>>) {
        self.mesh_relay.store(Arc::new(relay));
    }

    /// Returns `true` when a mesh relay client hook is currently attached.
    #[must_use]
    pub fn has_mesh_relay(&self) -> bool {
        self.mesh_relay.load().is_some()
    }

    /// Collects direct origin-pool snapshots for `nozdormu-mesh-te` LSA origination.
    #[must_use]
    pub fn collect_origin_leg_snapshots(&self) -> Vec<OriginLegSnapshot> {
        self.pools
            .load()
            .values()
            .map(|pool| pool.origin_leg_snapshot())
            .collect()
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
        let mut next = FxHashMap::with_capacity_and_hasher(configs.len(), FxBuildHasher);
        for cfg in configs {
            next.insert(cfg.id.clone(), self.compile_pool(cfg)?);
        }
        self.pools.store(Arc::new(next));
        self.epoch.fetch_add(1, Ordering::Release);
        Ok(())
    }

    fn compile_pool(
        &self,
        cfg: &EdgeUpstreamPoolConfig,
    ) -> Result<Arc<UpstreamPool>, UpstreamError> {
        let tuning = self.transport_tuning.load();
        let mut pool = UpstreamPool::from_config(cfg)?;
        pool.set_h2_tuning(tuning.h2);
        pool.set_tcp_tuning(&tuning.tcp);
        Ok(Arc::new(pool))
    }

    #[doc = "Replace a single pool with fresh connections and the current transport policy."]
    #[doc = "# Errors"]
    #[doc = "Validates endpoints and TLS credentials before swapping the pool."]
    pub fn upsert_config(&self, cfg: &EdgeUpstreamPoolConfig) -> Result<(), UpstreamError> {
        self.upsert_pool(self.compile_pool(cfg)?);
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
        TL_POOLS.with(|cell| {
            *cell.borrow_mut() = Some((self.manager_id, epoch, fresh));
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

    /// Dispatches a request to `pool_id`, consulting the attached mesh relay hook first unless
    /// running inside [`with_mesh_direct_only`].
    ///
    /// # Errors
    ///
    /// Returns [`UpstreamError::PoolNotFound`] if `pool_id` does not exist, or errors from
    /// [`UpstreamPool::send_request`].
    pub async fn send_request(
        &self,
        pool_id: &UpstreamPoolId,
        lb_key: &str,
        mut req: Request<BoxBody>,
        options: SendOptions,
    ) -> Result<UpstreamResponse, UpstreamError> {
        if !is_mesh_direct_only()
            && let Some(relay) = self.mesh_relay.load().as_ref().clone()
        {
            let host = req
                .headers()
                .get(http::header::HOST)
                .and_then(|v| v.to_str().ok())
                .or_else(|| req.uri().authority().map(http::uri::Authority::host))
                .unwrap_or("")
                .to_owned();
            let color = infer_l7_route_color(req.method(), options.force_h1);
            match relay.try_send_l7(pool_id, &host, color, req, options).await {
                MeshL7DispatchOutcome::Relayed(resp) => return Ok(resp),
                MeshL7DispatchOutcome::Failed(err) => return Err(err),
                MeshL7DispatchOutcome::Bypass(orig) => {
                    req = orig;
                }
                MeshL7DispatchOutcome::Fallback { req: orig, error } => {
                    tracing::debug!(pool = pool_id.as_str(), error = %error, "mesh L7 relay failed pre-send; falling back direct");
                    req = orig;
                }
            }
        }
        self.send_request_direct(pool_id, lb_key, req, options)
            .await
    }

    /// Dispatches a request directly to `pool_id`, bypassing any mesh relay hook.
    ///
    /// # Errors
    ///
    /// Returns [`UpstreamError::PoolNotFound`] if `pool_id` does not exist, or errors from
    /// [`UpstreamPool::send_request`].
    pub async fn send_request_direct(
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

    /// Dispatches a request to `pool_id`, consulting the attached mesh relay hook first unless
    /// running inside [`with_mesh_direct_only`].
    ///
    /// # Errors
    ///
    /// Returns [`UpstreamError::PoolNotFound`] if `pool_id` does not exist, or errors from
    /// [`UpstreamPool::send_request`].
    pub async fn send_request_with_host(
        &self,
        pool_id: &UpstreamPoolId,
        host: &str,
        mut req: Request<BoxBody>,
        options: SendOptions,
    ) -> Result<UpstreamResponse, UpstreamError> {
        if !is_mesh_direct_only()
            && let Some(relay) = self.mesh_relay.load().as_ref().clone()
        {
            let color = infer_l7_route_color(req.method(), options.force_h1);
            match relay.try_send_l7(pool_id, host, color, req, options).await {
                MeshL7DispatchOutcome::Relayed(resp) => return Ok(resp),
                MeshL7DispatchOutcome::Failed(err) => return Err(err),
                MeshL7DispatchOutcome::Bypass(orig) => {
                    req = orig;
                }
                MeshL7DispatchOutcome::Fallback { req: orig, error } => {
                    tracing::debug!(pool = pool_id.as_str(), error = %error, "mesh L7 relay failed pre-send; falling back direct");
                    req = orig;
                }
            }
        }
        self.send_request_with_host_direct(pool_id, host, req, options)
            .await
    }

    /// Dispatches a request directly to the local `pool_id`, bypassing any mesh relay hook
    /// (used by terminal relay exit/Shield nodes to guarantee loop freedom).
    ///
    /// # Errors
    ///
    /// Returns [`UpstreamError::PoolNotFound`] if `pool_id` does not exist, or errors from
    /// [`UpstreamPool::send_request`].
    pub async fn send_request_with_host_direct(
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

    /// Opens an L4 TCP/TLS stream to `pool_id`, preferring an enforced mesh relay path and
    /// falling back transparently to a direct TCP dial on pre-connect failure.
    ///
    /// # Errors
    ///
    /// Returns [`UpstreamError`] if neither relay nor direct dial succeeds.
    pub async fn dial_l4_stream(
        &self,
        pool_id: &UpstreamPoolId,
        lb_key: &str,
        connect_timeout: Option<Duration>,
    ) -> Result<(MeshL4Stream, String), UpstreamError> {
        if !is_mesh_direct_only()
            && let Some(relay) = self.mesh_relay.load().as_ref().clone()
            && let Some(res) = relay
                .try_dial_l4_tcp(pool_id, lb_key, connect_timeout)
                .await
        {
            match res {
                Ok((stream, addr)) => return Ok((MeshL4Stream::Relayed(stream), addr)),
                Err(err) => {
                    tracing::debug!(pool = pool_id.as_str(), error = %err, "mesh L4 TCP relay failed; falling back direct");
                }
            }
        }
        let (stream, addr) = self
            .dial_tcp_l4_direct(pool_id, lb_key, connect_timeout)
            .await?;
        Ok((MeshL4Stream::Direct(stream), addr))
    }

    /// Dials a local direct L4 TCP socket to `pool_id`, bypassing any mesh relay hook.
    ///
    /// # Errors
    ///
    /// Returns [`UpstreamError::PoolNotFound`] or dial errors.
    pub async fn dial_tcp_l4_direct(
        &self,
        pool_id: &UpstreamPoolId,
        lb_key: &str,
        connect_timeout: Option<Duration>,
    ) -> Result<(tokio::net::TcpStream, String), UpstreamError> {
        let pool = self
            .get(pool_id)
            .ok_or_else(|| UpstreamError::PoolNotFound(pool_id.clone()))?;
        pool.dial_tcp_l4(lb_key, connect_timeout).await
    }

    /// Opens an L4 UDP socket/flow to `pool_id`, preferring an enforced QUIC datagram relay path
    /// and falling back transparently to a direct connected kernel `UdpSocket`.
    ///
    /// # Errors
    ///
    /// Returns [`UpstreamError`] if neither relay nor direct socket setup succeeds.
    pub async fn bind_l4_udp_socket(
        &self,
        pool_id: &UpstreamPoolId,
        lb_key: &str,
    ) -> Result<MeshUdpSocket, UpstreamError> {
        if !is_mesh_direct_only()
            && let Some(relay) = self.mesh_relay.load().as_ref().clone()
            && let Some(res) = relay.try_open_l4_udp(pool_id, lb_key).await
        {
            match res {
                Ok(flow) => return Ok(MeshUdpSocket::Relayed(flow)),
                Err(err) => {
                    tracing::debug!(pool = pool_id.as_str(), error = %err, "mesh L4 UDP relay failed; falling back direct");
                }
            }
        }
        let sock = self.bind_l4_udp_direct(pool_id, lb_key).await?;
        Ok(MeshUdpSocket::Direct(Arc::new(sock)))
    }

    /// Binds and connects a direct kernel `UdpSocket` to a selected endpoint in `pool_id`.
    ///
    /// # Errors
    ///
    /// Returns [`UpstreamError`] if the pool or endpoint is missing or socket I/O fails.
    pub async fn bind_l4_udp_direct(
        &self,
        pool_id: &UpstreamPoolId,
        lb_key: &str,
    ) -> Result<tokio::net::UdpSocket, UpstreamError> {
        let pool = self
            .get(pool_id)
            .ok_or_else(|| UpstreamError::PoolNotFound(pool_id.clone()))?;
        let target_addr_str = pool
            .select_endpoint_addr(lb_key)
            .ok_or_else(|| UpstreamError::NoHealthyEndpoints(pool_id.clone()))?;
        let target_addr: std::net::SocketAddr =
            target_addr_str
                .parse()
                .map_err(|_| UpstreamError::InvalidEndpoint {
                    addr: target_addr_str,
                    reason: "expected numeric ip:port for UDP upstream",
                })?;
        let bind_ip = match target_addr.ip() {
            std::net::IpAddr::V4(_) => std::net::IpAddr::V4(std::net::Ipv4Addr::UNSPECIFIED),
            std::net::IpAddr::V6(_) => std::net::IpAddr::V6(std::net::Ipv6Addr::UNSPECIFIED),
        };
        let raw_sock = tokio::net::UdpSocket::bind(std::net::SocketAddr::new(bind_ip, 0)).await?;
        raw_sock.connect(target_addr).await?;
        Ok(raw_sock)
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

    /// Low-overhead dispatch skipping `endpoint_addr` cloning on the proxy hot path, consulting
    /// the attached mesh relay hook first when configured.
    ///
    /// # Errors
    ///
    /// Returns [`UpstreamError::PoolNotFound`] if `pool_id` does not exist, or errors from
    /// [`UpstreamPool::send_request_fast`].
    pub async fn send_request_fast(
        &self,
        pool_id: &UpstreamPoolId,
        host: &str,
        mut req: Request<BoxBody>,
        options: SendOptions,
    ) -> Result<Response<BoxBody>, UpstreamError> {
        if !is_mesh_direct_only()
            && let Some(relay) = self.mesh_relay.load().as_ref().clone()
        {
            let color = infer_l7_route_color(req.method(), options.force_h1);
            match relay.try_send_l7(pool_id, host, color, req, options).await {
                MeshL7DispatchOutcome::Relayed(resp) => return Ok(resp.response),
                MeshL7DispatchOutcome::Failed(err) => return Err(err),
                MeshL7DispatchOutcome::Bypass(orig) => {
                    req = orig;
                }
                MeshL7DispatchOutcome::Fallback { req: orig, error } => {
                    tracing::debug!(pool = pool_id.as_str(), error = %error, "mesh L7 relay failed pre-send; falling back direct");
                    req = orig;
                }
            }
        }
        self.send_request_fast_direct(pool_id, host, req, options)
            .await
    }

    /// Low-overhead dispatch directly to the local `pool_id`, bypassing any mesh relay hook.
    ///
    /// # Errors
    ///
    /// Returns [`UpstreamError::PoolNotFound`] if `pool_id` does not exist, or errors from
    /// [`UpstreamPool::send_request_fast`].
    pub async fn send_request_fast_direct(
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
