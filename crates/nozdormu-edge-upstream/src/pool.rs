//! Upstream pool implementation with H1 LIFO idle pooling, H2 multiplexing, Origin SNI,
//! Origin mTLS, and per-endpoint telemetry.

use std::cell::Cell;
use std::collections::hash_map::DefaultHasher;
use std::hash::{Hash as _, Hasher as _};
use std::net::IpAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, AtomicUsize, Ordering};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use http::{Request, Response, StatusCode};
use http_body_util::BodyExt as _;
use hyper::client::conn::{http1, http2};
use hyper_util::rt::{TokioExecutor, TokioIo};
use nozdormu_gateway_ir::{
    EndpointStatus, GatewayEndpointSpec, GatewayHealthCheckSpec, GatewayLbPolicy,
    HealthCheckProtocol, OutlierDetectionSpec, SessionAffinityPolicy, UpstreamPoolSpec,
    UpstreamProtocol,
};
use nozdormu_proto::{
    EdgeOriginMtls, EdgeUpstreamPoolConfig, HealthCheckConfig, LbPolicy, UpstreamEndpoint,
    UpstreamPoolId,
};
use parking_lot::Mutex;
use rustls::pki_types::pem::PemObject as _;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, ServerName};
use rustls::{ClientConfig, RootCertStore};
use tokio::net::TcpStream;
use tokio::sync::Mutex as AsyncMutex;
use tokio_rustls::TlsConnector;
use zeroize::Zeroizing;

use crate::body::BoxBody;
use crate::circuit_breaker::CircuitBreaker;
use crate::direct_h1::{
    DirectH1GlobalPool, DirectH1Lease, DirectH1PoolLimits, acquire_lease_for_endpoint,
    is_direct_h1_eligible, send_direct_h1,
};
use crate::error::UpstreamError;
use crate::h3_pool::{
    DEFAULT_AUTO_H3_COOLDOWN, DEFAULT_AUTO_H3_PROBE_TIMEOUT, H3ClientState, H3ConnHandle,
    send_on_h3_handle,
};
use crate::lb::{FastRand, KetamaRing, select_least_conn, select_p2c_ewma, select_round_robin};
use crate::tuning::{H2WindowTuning, TcpTransportTuning, apply_tcp_tuning};

const DEFAULT_CONNECT_TIMEOUT: Duration = Duration::from_secs(5);
const DEFAULT_CIRCUIT_OPEN_DURATION: Duration = Duration::from_secs(10);
const INITIAL_EWMA_NS: u64 = 1_000_000; // 1 ms baseline
const H1_POOL_SHARDS: usize = 16;
const MAX_H1_IDLE_PER_SHARD: usize = 16;
const MAX_H2_CONNS_PER_ENDPOINT: usize = 8;

fn now_unix_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX))
}

static NEXT_ENDPOINT_ID: AtomicU64 = AtomicU64::new(1);

fn should_sample_ewma() -> bool {
    thread_local! {
        static TL_EWMA_CTR: Cell<u32> = const { Cell::new(0) };
    }
    TL_EWMA_CTR.with(|c| {
        let v = c.get();
        c.set(v.wrapping_add(1));
        v.is_multiple_of(32)
    })
}

#[repr(align(64))]
#[derive(Debug, Default)]
struct H1IdleShard {
    conns: Mutex<Vec<http1::SendRequest<BoxBody>>>,
}

fn current_thread_shard() -> usize {
    thread_local! {
        static SHARD_IDX: usize = {
            let mut hasher = DefaultHasher::new();
            std::thread::current().id().hash(&mut hasher);
            usize::try_from(hasher.finish() & ((H1_POOL_SHARDS as u64) - 1)).unwrap_or(0)
        };
    }
    SHARD_IDX.with(|&idx| idx)
}

/// Options controlling how a request is dispatched to an upstream pool.
#[derive(Debug, Clone, Copy, Default)]
pub struct SendOptions {
    /// Force HTTP/1.1 transport (required for HTTP/1.1 `Upgrade` / WebSocket tunnels).
    pub force_h1: bool,
    /// Optional TCP/TLS connect timeout override.
    pub connect_timeout: Option<Duration>,
}

/// Response returned by [`UpstreamPool::send_request`].
#[derive(Debug)]
pub struct UpstreamResponse {
    /// Streaming HTTP response from the upstream endpoint.
    pub response: Response<BoxBody>,
    /// Selected endpoint address (`host:port` or `ip:port`).
    pub endpoint_addr: String,
    /// Whether the request traversed an HTTP/2 multiplexed upstream connection.
    pub is_h2: bool,
}

#[derive(Debug)]
pub(crate) struct EndpointState {
    pub(crate) endpoint_id: u64,
    pub(crate) addr: String,
    pub(crate) host: String,
    pub(crate) weight: u32,
    pub(crate) tls: bool,
    pub(crate) inflight: AtomicUsize,
    ewma_ns: AtomicU64,
    rx_bytes_total: AtomicU64,
    last_rx_unix_ms: AtomicU64,
    active_healthy: AtomicBool,
    breaker_clean: AtomicBool,
    draining: AtomicBool,
    consecutive_5xx: AtomicU32,
    consecutive_connect_err: AtomicU32,
    outlier_ejected_until_ms: AtomicU64,
    probe_consecutive_failures: AtomicU32,
    probe_consecutive_successes: AtomicU32,
    pub(crate) breaker: Mutex<CircuitBreaker>,
    pub(crate) tcp_tuning: arc_swap::ArcSwap<TcpTransportTuning>,
    pub(crate) h3_cooldown_until_ms: AtomicU64,
    pub(crate) direct_pool: DirectH1GlobalPool,
    h1_idle: [H1IdleShard; H1_POOL_SHARDS],
    h2_conns: AsyncMutex<Vec<http2::SendRequest<BoxBody>>>,
    h3_conn: AsyncMutex<Option<H3ConnHandle>>,
}

impl EndpointState {
    #[cfg(test)]
    pub(crate) fn new(
        ep: &UpstreamEndpoint,
        unhealthy_threshold: u32,
        healthy_threshold: u32,
        open_duration: Duration,
    ) -> Result<Self, UpstreamError> {
        Self::new_with_limits(
            ep,
            unhealthy_threshold,
            healthy_threshold,
            open_duration,
            DirectH1PoolLimits::production_defaults(),
        )
    }

    pub(crate) fn new_with_limits(
        ep: &UpstreamEndpoint,
        unhealthy_threshold: u32,
        healthy_threshold: u32,
        open_duration: Duration,
        limits: DirectH1PoolLimits,
    ) -> Result<Self, UpstreamError> {
        let host = extract_host(&ep.addr).ok_or_else(|| UpstreamError::InvalidEndpoint {
            addr: ep.addr.clone(),
            reason: "expected `host:port` or `[ipv6]:port`",
        })?;
        Ok(Self {
            endpoint_id: NEXT_ENDPOINT_ID.fetch_add(1, Ordering::Relaxed),
            addr: ep.addr.clone(),
            host,
            weight: ep.weight.max(1),
            tls: ep.tls,
            inflight: AtomicUsize::new(0),
            ewma_ns: AtomicU64::new(INITIAL_EWMA_NS),
            rx_bytes_total: AtomicU64::new(0),
            last_rx_unix_ms: AtomicU64::new(0),
            active_healthy: AtomicBool::new(true),
            breaker_clean: AtomicBool::new(true),
            draining: AtomicBool::new(false),
            consecutive_5xx: AtomicU32::new(0),
            consecutive_connect_err: AtomicU32::new(0),
            outlier_ejected_until_ms: AtomicU64::new(0),
            probe_consecutive_failures: AtomicU32::new(0),
            probe_consecutive_successes: AtomicU32::new(0),
            breaker: Mutex::new(CircuitBreaker::new(
                unhealthy_threshold,
                healthy_threshold,
                open_duration,
            )),
            tcp_tuning: arc_swap::ArcSwap::from_pointee(TcpTransportTuning::default()),
            h3_cooldown_until_ms: AtomicU64::new(0),
            direct_pool: DirectH1GlobalPool::new(limits),
            h1_idle: std::array::from_fn(|_| H1IdleShard::default()),
            h2_conns: AsyncMutex::new(Vec::new()),
            h3_conn: AsyncMutex::new(None),
        })
    }

    pub(crate) fn is_draining(&self) -> bool {
        self.draining.load(Ordering::Acquire)
    }

    pub(crate) fn set_draining(&self, draining: bool) {
        self.draining.store(draining, Ordering::Release);
    }

    pub(crate) fn is_outlier_ejected(&self) -> bool {
        let until = self.outlier_ejected_until_ms.load(Ordering::Acquire);
        if until == 0 {
            return false;
        }
        now_unix_ms() < until
    }

    pub(crate) fn is_ready_candidate(&self, now: Option<Instant>) -> bool {
        !self.is_draining() && !self.is_outlier_ejected() && self.is_candidate_fast(now)
    }

    pub(crate) fn is_draining_fallback(&self, now: Option<Instant>) -> bool {
        self.is_draining() && !self.is_outlier_ejected() && self.is_candidate_fast(now)
    }

    pub(crate) fn record_outlier_status(&self, status: u16, spec: Option<&OutlierDetectionSpec>) {
        let Some(spec) = spec else {
            return;
        };
        if status >= 500 && spec.consecutive_5xx > 0 {
            let prev = self.consecutive_5xx.fetch_add(1, Ordering::Relaxed);
            if prev.saturating_add(1) >= spec.consecutive_5xx {
                let until =
                    now_unix_ms().saturating_add(spec.base_ejection_secs.saturating_mul(1000));
                self.outlier_ejected_until_ms
                    .store(until, Ordering::Release);
                self.consecutive_5xx.store(0, Ordering::Relaxed);
            }
        } else {
            self.consecutive_5xx.store(0, Ordering::Relaxed);
            self.consecutive_connect_err.store(0, Ordering::Relaxed);
        }
    }

    pub(crate) fn record_outlier_connect_err(&self, spec: Option<&OutlierDetectionSpec>) {
        let Some(spec) = spec else {
            return;
        };
        if spec.consecutive_connect_errors > 0 {
            let prev = self.consecutive_connect_err.fetch_add(1, Ordering::Relaxed);
            if prev.saturating_add(1) >= spec.consecutive_connect_errors {
                let until =
                    now_unix_ms().saturating_add(spec.base_ejection_secs.saturating_mul(1000));
                self.outlier_ejected_until_ms
                    .store(until, Ordering::Release);
                self.consecutive_connect_err.store(0, Ordering::Relaxed);
            }
        }
    }

    pub(crate) fn is_candidate_fast(&self, now: Option<Instant>) -> bool {
        if !self.active_healthy.load(Ordering::Relaxed) {
            return false;
        }
        if self.breaker_clean.load(Ordering::Relaxed) {
            return true;
        }
        let ts = now.unwrap_or_else(Instant::now);
        self.breaker.lock().is_selectable(ts)
    }

    pub(crate) fn is_candidate(&self, now: Instant) -> bool {
        self.is_candidate_fast(Some(now))
    }

    pub(crate) fn try_acquire_circuit_fast(&self, now: Option<Instant>) -> bool {
        if !self.active_healthy.load(Ordering::Relaxed) {
            return false;
        }
        if self.breaker_clean.load(Ordering::Relaxed) {
            return true;
        }
        let ts = now.unwrap_or_else(Instant::now);
        let mut guard = self.breaker.lock();
        let ok = guard.allow_request(ts);
        self.breaker_clean
            .store(guard.is_clean_closed(), Ordering::Relaxed);
        ok
    }

    #[allow(dead_code)]
    pub(crate) fn try_acquire_circuit(&self, now: Instant) -> bool {
        self.try_acquire_circuit_fast(Some(now))
    }

    pub(crate) fn is_active_healthy(&self) -> bool {
        self.active_healthy.load(Ordering::Relaxed)
    }

    pub(crate) fn set_active_healthy(&self, healthy: bool) {
        self.active_healthy.store(healthy, Ordering::Relaxed);
        let mut guard = self.breaker.lock();
        if healthy {
            guard.reset_closed();
        } else {
            guard.force_open(Instant::now());
        }
        self.breaker_clean
            .store(guard.is_clean_closed(), Ordering::Relaxed);
    }

    /// Records payload bytes received from this endpoint (feeds `DataLiveness` suppression).
    pub(crate) fn record_rx_bytes(&self, bytes: u64) {
        if bytes > 0 {
            self.rx_bytes_total.fetch_add(bytes, Ordering::Relaxed);
            self.last_rx_unix_ms.store(now_unix_ms(), Ordering::Release);
        }
    }

    /// Returns `true` when recent payload RX activity proves the endpoint is still delivering
    /// (`>= 512 B` total with activity within `250 ms` and zero consecutive `5xx`).
    pub(crate) fn data_liveness_alive(&self, now_ms: u64) -> bool {
        let last_rx = self.last_rx_unix_ms.load(Ordering::Acquire);
        last_rx > 0
            && now_ms.saturating_sub(last_rx) <= 250
            && self.rx_bytes_total.load(Ordering::Relaxed) >= 512
            && self.consecutive_5xx.load(Ordering::Relaxed) == 0
    }

    pub(crate) fn record_probe_result(
        &self,
        ok: bool,
        unhealthy_threshold: u32,
        healthy_threshold: u32,
    ) {
        if ok {
            self.probe_consecutive_failures.store(0, Ordering::Relaxed);
            let prev = self
                .probe_consecutive_successes
                .fetch_add(1, Ordering::Relaxed);
            if prev.saturating_add(1) >= healthy_threshold.max(1) {
                self.set_active_healthy(true);
            }
        } else {
            // DataLiveness: suppress false probe-timeout failover while payload bytes still arrive.
            if self.data_liveness_alive(now_unix_ms()) {
                return;
            }
            self.probe_consecutive_successes.store(0, Ordering::Relaxed);
            let prev = self
                .probe_consecutive_failures
                .fetch_add(1, Ordering::Relaxed);
            if prev.saturating_add(1) >= unhealthy_threshold.max(1) {
                self.set_active_healthy(false);
            }
        }
    }

    pub(crate) fn record_success_fast(&self, elapsed: Option<Duration>) {
        if let Some(d) = elapsed {
            self.record_latency(d);
        }
        if self.breaker_clean.load(Ordering::Relaxed) {
            return;
        }
        let mut guard = self.breaker.lock();
        guard.record_success();
        self.breaker_clean
            .store(guard.is_clean_closed(), Ordering::Relaxed);
    }

    pub(crate) fn record_failure(&self) {
        let mut guard = self.breaker.lock();
        guard.record_failure(Instant::now());
        self.breaker_clean.store(false, Ordering::Relaxed);
    }

    pub(crate) fn release_half_open_probe(&self) {
        if self.breaker_clean.load(Ordering::Relaxed) {
            return;
        }
        let mut guard = self.breaker.lock();
        guard.release_half_open_probe();
        self.breaker_clean
            .store(guard.is_clean_closed(), Ordering::Relaxed);
    }

    pub(crate) fn record_latency(&self, elapsed: Duration) {
        let sample = u64::try_from(elapsed.as_nanos()).unwrap_or(u64::MAX).max(1);
        let _ = self
            .ewma_ns
            .try_update(Ordering::Relaxed, Ordering::Relaxed, |prev| {
                Some(prev.saturating_mul(7) / 10 + sample.saturating_mul(3) / 10)
            });
    }

    pub(crate) fn p2c_score(&self) -> u128 {
        let lat = u128::from(self.ewma_ns.load(Ordering::Relaxed).max(1_000));
        let inflight = u128::try_from(self.inflight.load(Ordering::Relaxed)).unwrap_or(0) + 1;
        let weight = u128::from(self.weight.max(1));
        (lat.saturating_mul(inflight)) / weight
    }

    pub(crate) fn is_h3_cooldown_active(&self) -> bool {
        let until = self.h3_cooldown_until_ms.load(Ordering::Acquire);
        until != 0 && now_unix_ms() < until
    }

    pub(crate) fn mark_h3_cooldown(&self, cooldown: Duration) {
        let until =
            now_unix_ms().saturating_add(u64::try_from(cooldown.as_millis()).unwrap_or(60_000));
        self.h3_cooldown_until_ms.store(until, Ordering::Release);
    }

    pub(crate) fn pop_h1_idle(&self) -> Option<http1::SendRequest<BoxBody>> {
        let start = current_thread_shard();
        {
            let mut guard = self.h1_idle[start].conns.lock();
            while let Some(sender) = guard.pop() {
                if !sender.is_closed() {
                    return Some(sender);
                }
            }
        }
        // Work-stealing pass with `try_lock` to avoid cross-core stalls.
        for offset in 1..H1_POOL_SHARDS {
            let idx = (start + offset) & (H1_POOL_SHARDS - 1);
            if let Some(mut guard) = self.h1_idle[idx].conns.try_lock() {
                while let Some(sender) = guard.pop() {
                    if !sender.is_closed() {
                        return Some(sender);
                    }
                }
            }
        }
        None
    }

    pub(crate) fn push_h1_idle(&self, sender: http1::SendRequest<BoxBody>) {
        if sender.is_closed() {
            return;
        }
        let start = current_thread_shard();
        let mut guard = self.h1_idle[start].conns.lock();
        if guard.len() < MAX_H1_IDLE_PER_SHARD {
            guard.push(sender);
        }
    }

    pub(crate) fn is_circuit_open(&self) -> bool {
        self.breaker.lock().is_open()
    }
}

struct CircuitAttemptGuard<'a> {
    endpoint: &'a EndpointState,
    track_inflight: bool,
    settled: bool,
}

impl<'a> CircuitAttemptGuard<'a> {
    const fn new(endpoint: &'a EndpointState, track_inflight: bool) -> Self {
        Self {
            endpoint,
            track_inflight,
            settled: false,
        }
    }

    const fn set_track_inflight(&mut self, track_inflight: bool) {
        self.track_inflight = track_inflight;
    }

    const fn settle(&mut self) {
        self.settled = true;
    }

    const fn disarm(&mut self) {
        self.track_inflight = false;
        self.settled = true;
    }
}

impl Drop for CircuitAttemptGuard<'_> {
    fn drop(&mut self) {
        if self.track_inflight {
            self.endpoint.inflight.fetch_sub(1, Ordering::Relaxed);
        }
        if !self.settled {
            self.endpoint.release_half_open_probe();
        }
    }
}

/// Configured upstream pool managing endpoints, load balancing, TLS/mTLS, `h2c`, and connections.
pub struct UpstreamPool {
    id: UpstreamPoolId,
    endpoints: Vec<Arc<EndpointState>>,
    lb_policy: LbPolicy,
    gateway_lb: GatewayLbPolicy,
    rr_cursor: AtomicUsize,
    protocol: UpstreamProtocol,
    health_check: HealthCheckConfig,
    gateway_hc: GatewayHealthCheckSpec,
    origin_sni: Option<String>,
    origin_mtls: Option<EdgeOriginMtls>,
    pqc_strict: bool,
    outlier_detection: Option<OutlierDetectionSpec>,
    session_affinity: SessionAffinityPolicy,
    proxy_protocol_v2_outbound: bool,
    limits: DirectH1PoolLimits,
    circuit_open_duration: Duration,
    tls_connector: TlsConnector,
    h2_tuning: H2WindowTuning,
    h3_client: Option<Arc<H3ClientState>>,
    ketama: Option<KetamaRing>,
    rand: FastRand,
}

impl std::fmt::Debug for UpstreamPool {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("UpstreamPool")
            .field("id", &self.id)
            .field("endpoints", &self.endpoints.len())
            .field("lb_policy", &self.lb_policy)
            .field("origin_sni", &self.origin_sni)
            .field("pqc_strict", &self.pqc_strict)
            .finish_non_exhaustive()
    }
}

impl UpstreamPool {
    /// Builds an [`UpstreamPool`] from an [`EdgeUpstreamPoolConfig`].
    ///
    /// # Errors
    ///
    /// Returns [`UpstreamError`] if any endpoint address is invalid or TLS/mTLS credentials fail
    /// validation.
    pub fn from_config(config: &EdgeUpstreamPoolConfig) -> Result<Self, UpstreamError> {
        Self::from_config_with_breaker_cooldown(config, DEFAULT_CIRCUIT_OPEN_DURATION)
    }

    /// Builds an [`UpstreamPool`] with a custom passive circuit-breaker cooldown duration.
    ///
    /// # Errors
    ///
    /// Returns [`UpstreamError`] if any endpoint address is invalid or TLS/mTLS credentials fail
    /// validation.
    pub fn from_config_with_breaker_cooldown(
        config: &EdgeUpstreamPoolConfig,
        circuit_open_duration: Duration,
    ) -> Result<Self, UpstreamError> {
        Self::from_config_with_limits(
            config,
            circuit_open_duration,
            DirectH1PoolLimits::production_defaults(),
        )
    }

    /// Builds an [`UpstreamPool`] with explicit direct HTTP/1.1 global pool limits.
    ///
    /// # Errors
    ///
    /// Returns [`UpstreamError`] if any endpoint address is invalid or TLS/mTLS credentials fail
    /// validation.
    pub fn from_config_with_limits(
        config: &EdgeUpstreamPoolConfig,
        circuit_open_duration: Duration,
        limits: DirectH1PoolLimits,
    ) -> Result<Self, UpstreamError> {
        let unhealthy_threshold = config.health_check.unhealthy_threshold.max(1);
        let healthy_threshold = config.health_check.healthy_threshold.max(1);
        let mut endpoints = Vec::with_capacity(config.endpoints.len());
        for ep in &config.endpoints {
            endpoints.push(Arc::new(EndpointState::new_with_limits(
                ep,
                unhealthy_threshold,
                healthy_threshold,
                circuit_open_duration,
                limits,
            )?));
        }

        let client_cfg = build_client_tls_config(config.origin_mtls.as_ref(), config.pqc_strict)?;
        let tls_connector = TlsConnector::from(Arc::new(client_cfg));
        let ketama =
            (config.lb_policy == LbPolicy::KetamaHash).then(|| KetamaRing::build(&endpoints));
        let gateway_lb = match config.lb_policy {
            LbPolicy::P2cEwma => GatewayLbPolicy::P2cEwma,
            LbPolicy::KetamaHash => GatewayLbPolicy::KetamaHash,
        };
        let gateway_hc = GatewayHealthCheckSpec {
            enabled: config.health_check.enabled,
            protocol: HealthCheckProtocol::Http {
                path: config.health_check.path.clone(),
                expected_statuses: config.health_check.expected_statuses.clone(),
            },
            interval_secs: config.health_check.interval_secs,
            timeout_secs: config.health_check.timeout_secs,
            unhealthy_threshold: config.health_check.unhealthy_threshold,
            healthy_threshold: config.health_check.healthy_threshold,
        };

        Ok(Self {
            id: config.id.clone(),
            endpoints,
            lb_policy: config.lb_policy,
            gateway_lb,
            rr_cursor: AtomicUsize::new(0),
            protocol: UpstreamProtocol::Auto,
            health_check: config.health_check.clone(),
            gateway_hc,
            origin_sni: config.origin_sni.clone(),
            origin_mtls: config.origin_mtls.clone(),
            pqc_strict: config.pqc_strict,
            outlier_detection: None,
            session_affinity: SessionAffinityPolicy::None,
            proxy_protocol_v2_outbound: false,
            limits,
            circuit_open_duration,
            tls_connector,
            h2_tuning: H2WindowTuning::default(),
            h3_client: None,
            ketama,
            rand: FastRand::new(),
        })
    }

    /// Builds an [`UpstreamPool`] from a Gateway IR [`UpstreamPoolSpec`].
    ///
    /// # Errors
    ///
    /// Returns [`UpstreamError`] if any endpoint or TLS configuration is invalid.
    pub fn from_gateway_spec(spec: &UpstreamPoolSpec) -> Result<Self, UpstreamError> {
        let unhealthy_threshold = spec.health_check.unhealthy_threshold.max(1);
        let healthy_threshold = spec.health_check.healthy_threshold.max(1);
        let limits = DirectH1PoolLimits::production_defaults();
        let circuit_open_duration = DEFAULT_CIRCUIT_OPEN_DURATION;
        let mut endpoints = Vec::with_capacity(spec.endpoints.len());
        for ep_spec in &spec.endpoints {
            let legacy_ep = UpstreamEndpoint {
                addr: ep_spec.addr.clone(),
                weight: ep_spec.weight.max(1),
                tls: ep_spec.tls,
            };
            let ep = Arc::new(EndpointState::new_with_limits(
                &legacy_ep,
                unhealthy_threshold,
                healthy_threshold,
                circuit_open_duration,
                limits,
            )?);
            ep.set_draining(ep_spec.status == EndpointStatus::Draining);
            endpoints.push(ep);
        }

        let client_cfg = build_client_tls_config(spec.origin_mtls.as_ref(), spec.pqc_strict)?;
        let tls_connector = TlsConnector::from(Arc::new(client_cfg));
        let need_ketama = spec.lb_policy == GatewayLbPolicy::KetamaHash
            || !matches!(spec.session_affinity, SessionAffinityPolicy::None);
        let ketama = need_ketama.then(|| KetamaRing::build(&endpoints));
        let lb_policy = match spec.lb_policy {
            GatewayLbPolicy::KetamaHash => LbPolicy::KetamaHash,
            GatewayLbPolicy::P2cEwma | GatewayLbPolicy::RoundRobin | GatewayLbPolicy::LeastConn => {
                LbPolicy::P2cEwma
            }
        };
        let (hc_path, expected_statuses) = match &spec.health_check.protocol {
            HealthCheckProtocol::Http {
                path,
                expected_statuses,
            } => (path.clone(), expected_statuses.clone()),
            HealthCheckProtocol::Tcp | HealthCheckProtocol::Grpc { .. } => {
                ("/healthz".to_owned(), vec![200])
            }
        };
        let health_check = HealthCheckConfig {
            enabled: spec.health_check.enabled,
            path: hc_path,
            interval_secs: spec.health_check.interval_secs,
            timeout_secs: spec.health_check.timeout_secs,
            unhealthy_threshold,
            healthy_threshold,
            expected_statuses,
        };

        let h3_client = if matches!(
            spec.protocol,
            UpstreamProtocol::H3 | UpstreamProtocol::AutoH3
        ) {
            let is_v6 = endpoints.first().is_some_and(|e| e.host.contains(':'));
            Some(Arc::new(H3ClientState::new(
                spec.origin_mtls.as_ref(),
                spec.pqc_strict,
                windlord::quinn::DEFAULT_H3_MAX_WINDOW_BYTES,
                windlord::quinn::H3CongestionAlgo::Prob,
                is_v6,
            )?))
        } else {
            None
        };

        Ok(Self {
            id: spec.id.clone(),
            endpoints,
            lb_policy,
            gateway_lb: spec.lb_policy,
            rr_cursor: AtomicUsize::new(0),
            protocol: spec.protocol,
            health_check,
            gateway_hc: spec.health_check.clone(),
            origin_sni: spec.origin_sni.clone(),
            origin_mtls: spec.origin_mtls.clone(),
            pqc_strict: spec.pqc_strict,
            outlier_detection: spec.outlier_detection.clone(),
            session_affinity: spec.session_affinity.clone(),
            proxy_protocol_v2_outbound: spec.proxy_protocol_v2_outbound,
            limits,
            circuit_open_duration,
            tls_connector,
            h2_tuning: H2WindowTuning::default(),
            h3_client,
            ketama,
            rand: FastRand::new(),
        })
    }

    /// Diff-reconciles endpoint membership, reusing the exact `Arc<EndpointState>` for unchanged
    /// `(addr, tls, weight)` endpoints to preserve warm pools, `h2c` streams, EWMA, and breaker
    /// state across Kubernetes `EndpointSlice` updates.
    ///
    /// Returns `(new_pool, removed_endpoint_count)`.
    ///
    /// # Errors
    ///
    /// Returns [`UpstreamError`] if any newly added endpoint address is invalid.
    pub fn reconcile_endpoints(
        &self,
        next_endpoints: &[GatewayEndpointSpec],
    ) -> Result<(Self, usize), UpstreamError> {
        let mut existing: std::collections::HashMap<(&str, bool, u32), Arc<EndpointState>> =
            std::collections::HashMap::with_capacity(self.endpoints.len());
        for ep in &self.endpoints {
            existing.insert((ep.addr.as_str(), ep.tls, ep.weight), Arc::clone(ep));
        }

        let unhealthy_threshold = self.health_check.unhealthy_threshold.max(1);
        let healthy_threshold = self.health_check.healthy_threshold.max(1);
        let mut next_vec = Vec::with_capacity(next_endpoints.len());
        for ep_spec in next_endpoints {
            let key = (ep_spec.addr.as_str(), ep_spec.tls, ep_spec.weight.max(1));
            if let Some(reused) = existing.remove(&key) {
                reused.set_draining(ep_spec.status == EndpointStatus::Draining);
                next_vec.push(reused);
            } else {
                let legacy_ep = UpstreamEndpoint {
                    addr: ep_spec.addr.clone(),
                    weight: ep_spec.weight.max(1),
                    tls: ep_spec.tls,
                };
                let created = Arc::new(EndpointState::new_with_limits(
                    &legacy_ep,
                    unhealthy_threshold,
                    healthy_threshold,
                    self.circuit_open_duration,
                    self.limits,
                )?);
                created.set_draining(ep_spec.status == EndpointStatus::Draining);
                next_vec.push(created);
            }
        }
        let removed_count = existing.len();
        let need_ketama = self.gateway_lb == GatewayLbPolicy::KetamaHash
            || !matches!(self.session_affinity, SessionAffinityPolicy::None);
        let ketama = need_ketama.then(|| KetamaRing::build(&next_vec));
        let cursor = self.rr_cursor.load(Ordering::Relaxed);

        Ok((
            Self {
                id: self.id.clone(),
                endpoints: next_vec,
                lb_policy: self.lb_policy,
                gateway_lb: self.gateway_lb,
                rr_cursor: AtomicUsize::new(cursor),
                protocol: self.protocol,
                health_check: self.health_check.clone(),
                gateway_hc: self.gateway_hc.clone(),
                origin_sni: self.origin_sni.clone(),
                origin_mtls: self.origin_mtls.clone(),
                pqc_strict: self.pqc_strict,
                outlier_detection: self.outlier_detection.clone(),
                session_affinity: self.session_affinity.clone(),
                proxy_protocol_v2_outbound: self.proxy_protocol_v2_outbound,
                limits: self.limits,
                circuit_open_duration: self.circuit_open_duration,
                tls_connector: self.tls_connector.clone(),
                h2_tuning: self.h2_tuning,
                h3_client: self.h3_client.clone(),
                ketama,
                rand: FastRand::new(),
            },
            removed_count,
        ))
    }

    /// Returns `true` when non-endpoint pool transport fields match `spec` so diff reconciliation
    /// can safely reuse existing endpoint state entries.
    #[must_use]
    pub fn matches_transport_spec(&self, spec: &UpstreamPoolSpec) -> bool {
        self.protocol == spec.protocol
            && self.gateway_lb == spec.lb_policy
            && self.origin_sni == spec.origin_sni
            && self.origin_mtls == spec.origin_mtls
            && self.pqc_strict == spec.pqc_strict
            && self.outlier_detection == spec.outlier_detection
            && self.session_affinity == spec.session_affinity
            && self.proxy_protocol_v2_outbound == spec.proxy_protocol_v2_outbound
            && self.gateway_hc == spec.health_check
    }

    /// Returns the pool identifier.
    #[must_use]
    pub fn id(&self) -> &UpstreamPoolId {
        &self.id
    }

    /// Returns the configured load-balancing policy.
    #[must_use]
    pub const fn lb_policy(&self) -> LbPolicy {
        self.lb_policy
    }

    /// Returns the configured Gateway LB policy.
    #[must_use]
    pub const fn gateway_lb_policy(&self) -> GatewayLbPolicy {
        self.gateway_lb
    }

    /// Returns the configured upstream transport protocol.
    #[must_use]
    pub const fn protocol(&self) -> UpstreamProtocol {
        self.protocol
    }

    /// Returns the configured session affinity policy.
    #[must_use]
    pub const fn session_affinity(&self) -> &SessionAffinityPolicy {
        &self.session_affinity
    }

    /// Returns whether outbound PROXY Protocol v2 header injection is enabled.
    #[must_use]
    pub const fn proxy_protocol_v2_outbound(&self) -> bool {
        self.proxy_protocol_v2_outbound
    }

    /// Selects an available endpoint address without establishing a connection (used by L4 UDP).
    #[must_use]
    pub fn select_endpoint_addr(&self, lb_key: &str) -> Option<String> {
        self.select_endpoint(lb_key, None).map(|e| e.addr.clone())
    }

    /// Returns the internal stable endpoint ID for `addr` (used to confirm diff-reconcile reuse).
    #[must_use]
    pub fn endpoint_id_for_addr(&self, addr: &str) -> Option<u64> {
        self.endpoints
            .iter()
            .find(|e| e.addr == addr)
            .map(|e| e.endpoint_id)
    }

    /// Returns whether `addr` is currently marked `Draining`.
    #[must_use]
    pub fn is_endpoint_draining(&self, addr: &str) -> Option<bool> {
        self.endpoints
            .iter()
            .find(|e| e.addr == addr)
            .map(|e| e.is_draining())
    }

    /// Returns `true` when every endpoint in this pool uses plain TCP HTTP/1.1 (non-TLS and
    /// non-`h2c`/non-`h3`), making it eligible for the zero-`HeaderMap` direct HTTP/1.1 splice path.
    #[must_use]
    pub fn is_plain_tcp_only(&self) -> bool {
        !self.endpoints.is_empty()
            && !matches!(
                self.protocol,
                UpstreamProtocol::H2c
                    | UpstreamProtocol::H2Tls
                    | UpstreamProtocol::H3
                    | UpstreamProtocol::AutoH3
                    | UpstreamProtocol::Udp
            )
            && self.endpoints.iter().all(|e| !e.tls)
    }

    /// Configures HTTP/2 adaptive and initial flow-control window sizes for upstream H2 clients.
    pub const fn set_h2_tuning(&mut self, tuning: H2WindowTuning) {
        self.h2_tuning = tuning;
    }

    /// Configures outbound TCP socket tuning (`TCP_NOTSENT_LOWAT`, optional `TCP_CONGESTION`)
    /// applied to all H1/H2/L4 connections dialed to endpoints in this pool.
    pub fn set_tcp_tuning(&self, tuning: &TcpTransportTuning) {
        let shared = Arc::new(tuning.clone());
        for ep in &self.endpoints {
            ep.tcp_tuning.store(Arc::clone(&shared));
        }
    }

    /// Dials a raw L4 TCP stream to a selected endpoint (for `TCPRoute` / `TLSRoute` passthrough).
    ///
    /// # Errors
    ///
    /// Returns [`UpstreamError::NoHealthyEndpoints`] if none are available or TCP connect fails.
    pub async fn dial_tcp_l4(
        &self,
        lb_key: &str,
        connect_timeout: Option<Duration>,
    ) -> Result<(TcpStream, String), UpstreamError> {
        let endpoint = self
            .select_endpoint(lb_key, None)
            .ok_or_else(|| UpstreamError::NoHealthyEndpoints(self.id.clone()))?;
        let mut attempt_guard = CircuitAttemptGuard::new(endpoint, false);
        let timeout = connect_timeout.unwrap_or(DEFAULT_CONNECT_TIMEOUT);
        let tcp = match tokio::time::timeout(timeout, TcpStream::connect(&endpoint.addr)).await {
            Ok(Ok(stream)) => {
                apply_tcp_tuning(&stream, &endpoint.tcp_tuning.load());
                endpoint.record_success_fast(None);
                attempt_guard.settle();
                stream
            }
            Ok(Err(err)) => {
                endpoint.record_failure();
                attempt_guard.settle();
                endpoint.record_outlier_connect_err(self.outlier_detection.as_ref());
                return Err(UpstreamError::Connect(err));
            }
            Err(_) => {
                endpoint.record_failure();
                attempt_guard.settle();
                endpoint.record_outlier_connect_err(self.outlier_detection.as_ref());
                return Err(UpstreamError::Timeout);
            }
        };
        Ok((tcp, endpoint.addr.clone()))
    }

    fn select_endpoint(&self, lb_key: &str, now: Option<Instant>) -> Option<&Arc<EndpointState>> {
        if !lb_key.is_empty()
            && !matches!(self.session_affinity, SessionAffinityPolicy::None)
            && let Some(ring) = &self.ketama
            && let Some(ep) = ring.select(lb_key, &self.endpoints, now.unwrap_or_else(Instant::now))
        {
            return Some(ep);
        }
        match self.gateway_lb {
            GatewayLbPolicy::P2cEwma => select_p2c_ewma(&self.endpoints, &self.rand, now),
            GatewayLbPolicy::KetamaHash => self.ketama.as_ref().and_then(|ring| {
                ring.select(lb_key, &self.endpoints, now.unwrap_or_else(Instant::now))
            }),
            GatewayLbPolicy::RoundRobin => {
                select_round_robin(&self.endpoints, &self.rr_cursor, now)
            }
            GatewayLbPolicy::LeastConn => select_least_conn(&self.endpoints, now),
        }
    }

    /// Returns whether strict post-quantum key exchange (`pqc_strict`) is enabled for origin TLS.
    #[must_use]
    pub fn pqc_strict(&self) -> bool {
        self.pqc_strict
    }

    /// Returns the configured health check settings.
    #[must_use]
    pub fn health_check(&self) -> &HealthCheckConfig {
        &self.health_check
    }

    /// Returns the configured endpoint addresses.
    #[must_use]
    pub fn endpoint_addrs(&self) -> Vec<String> {
        self.endpoints.iter().map(|e| e.addr.clone()).collect()
    }

    /// Returns the current healthy flag and open-circuit state for a given endpoint address.
    #[must_use]
    pub fn endpoint_status(&self, addr: &str) -> Option<(bool, bool)> {
        self.endpoints
            .iter()
            .find(|e| e.addr == addr)
            .map(|e| (e.is_active_healthy(), e.is_circuit_open()))
    }

    /// Exports an aggregated [`crate::OriginLegSnapshot`] for `nozdormu-mesh-te` CSPF routing.
    #[must_use]
    pub fn origin_leg_snapshot(&self) -> crate::OriginLegSnapshot {
        let mut healthy = false;
        let mut best_ewma_ns = u64::MAX;
        let mut rx_total = 0u64;
        let mut err_count = 0u32;
        for ep in &self.endpoints {
            rx_total = rx_total.saturating_add(ep.rx_bytes_total.load(Ordering::Relaxed));
            if ep.is_active_healthy() && !ep.is_circuit_open() && !ep.is_outlier_ejected() {
                healthy = true;
                let ewma = ep.ewma_ns.load(Ordering::Relaxed);
                if ewma < best_ewma_ns {
                    best_ewma_ns = ewma;
                }
            }
            if ep.consecutive_5xx.load(Ordering::Relaxed) > 0
                || ep.consecutive_connect_err.load(Ordering::Relaxed) > 0
            {
                err_count = err_count.saturating_add(1);
            }
        }
        let ttfb_ewma_us = if best_ewma_ns == u64::MAX {
            0
        } else {
            u32::try_from(best_ewma_ns / 1_000).unwrap_or(u32::MAX)
        };
        let total_eps = u32::try_from(self.endpoints.len().max(1)).unwrap_or(1);
        let error_rate_bps = u16::try_from((err_count.saturating_mul(10_000)) / total_eps)
            .unwrap_or(10_000)
            .min(10_000);
        let q_ema = self.h3_client.as_ref().map_or(0, |h| h.last_cong_q_ema());

        crate::OriginLegSnapshot {
            pool_id: self.id.clone(),
            healthy,
            ttfb_ewma_us,
            rev_goodput_kbps: 0,
            error_rate_bps,
            windlord_q_ema_u16: q_ema,
            rx_bytes_total: rx_total,
        }
    }

    /// Records observed payload bytes received for `addr` (supports `DataLiveness` tests & hooks).
    pub fn record_endpoint_rx_bytes(&self, addr: &str, bytes: u64) {
        if let Some(ep) = self.endpoints.iter().find(|e| e.addr == addr) {
            ep.record_rx_bytes(bytes);
        }
    }

    /// Injects a probe outcome directly for `addr` (used by unit tests verifying `DataLiveness`).
    #[doc(hidden)]
    pub fn record_endpoint_probe_for_test(&self, addr: &str, ok: bool) {
        if let Some(ep) = self.endpoints.iter().find(|e| e.addr == addr) {
            ep.record_probe_result(
                ok,
                self.health_check.unhealthy_threshold,
                self.health_check.healthy_threshold,
            );
        }
    }

    /// Selects an available endpoint using the configured LB policy and forwards `req`.
    ///
    /// # Errors
    ///
    /// Returns [`UpstreamError::NoHealthyEndpoints`] if all endpoints are down or open-circuit, or
    /// transport/TLS/HTTP errors from the selected endpoint.
    pub async fn send_request(
        &self,
        lb_key: &str,
        req: Request<BoxBody>,
        options: SendOptions,
    ) -> Result<UpstreamResponse, UpstreamError> {
        let (endpoint, response, is_h2) = self.send_inner(lb_key, req, options).await?;
        Ok(UpstreamResponse {
            response,
            endpoint_addr: endpoint.addr.clone(),
            is_h2,
        })
    }

    /// Acquires a [`DirectH1Lease`] for a plain-TCP endpoint using the configured LB policy and
    /// two-tier global-bounded pool.
    ///
    /// Returns `Ok(None)` if the selected endpoint uses TLS or `h2c` (caller should fall back to
    /// the standard `http::Request` pipeline).
    ///
    /// # Errors
    ///
    /// Returns [`UpstreamError::NoHealthyEndpoints`] if no healthy endpoint is available, or
    /// connect/timeout errors when dialing fails.
    pub async fn acquire_direct_h1(
        &self,
        lb_key: &str,
        connect_timeout: Option<Duration>,
        must_probe: bool,
        prefer_fresh: bool,
    ) -> Result<Option<DirectH1Lease>, UpstreamError> {
        if matches!(
            self.protocol,
            UpstreamProtocol::H2c
                | UpstreamProtocol::H2Tls
                | UpstreamProtocol::H3
                | UpstreamProtocol::AutoH3
        ) {
            return Ok(None);
        }
        let single_ep = self.endpoints.len() == 1;
        let endpoint = self
            .select_endpoint(lb_key, None)
            .ok_or_else(|| UpstreamError::NoHealthyEndpoints(self.id.clone()))?;
        let mut attempt_guard = CircuitAttemptGuard::new(endpoint, false);

        if endpoint.tls {
            return Ok(None);
        }

        let Ok(rt_handle) = tokio::runtime::Handle::try_current() else {
            return Ok(None);
        };
        let started = if !single_ep || should_sample_ewma() {
            Some(Instant::now())
        } else {
            None
        };
        let track_inflight = !single_ep;
        if track_inflight {
            endpoint.inflight.fetch_add(1, Ordering::Relaxed);
            attempt_guard.set_track_inflight(true);
        }

        let timeout = connect_timeout.unwrap_or(DEFAULT_CONNECT_TIMEOUT);
        match acquire_lease_for_endpoint(
            endpoint,
            rt_handle.id(),
            timeout,
            must_probe,
            prefer_fresh,
            started,
            track_inflight,
        )
        .await
        {
            Ok(lease) => {
                attempt_guard.disarm();
                Ok(Some(lease))
            }
            Err(err) => {
                endpoint.record_failure();
                attempt_guard.settle();
                Err(err)
            }
        }
    }

    /// Re-acquires a [`DirectH1Lease`] for retrying a replayable request after a stale pooled
    /// EOF on the same pool.
    ///
    /// # Errors
    ///
    /// Returns [`UpstreamError`] if no healthy plain-TCP endpoint is available or dialing fails.
    pub async fn retry_direct_h1(
        &self,
        lb_key: &str,
        connect_timeout: Option<Duration>,
    ) -> Result<Option<DirectH1Lease>, UpstreamError> {
        self.acquire_direct_h1(lb_key, connect_timeout, true, true)
            .await
    }

    /// Low-overhead variant of [`Self::send_request`] that skips cloning `endpoint_addr`.
    ///
    /// # Errors
    ///
    /// Returns [`UpstreamError::NoHealthyEndpoints`] if all endpoints are down or open-circuit, or
    /// transport/TLS/HTTP errors from the selected endpoint.
    pub async fn send_request_fast(
        &self,
        lb_key: &str,
        req: Request<BoxBody>,
        options: SendOptions,
    ) -> Result<Response<BoxBody>, UpstreamError> {
        let (_, response, _) = self.send_inner(lb_key, req, options).await?;
        Ok(response)
    }

    async fn send_inner(
        &self,
        lb_key: &str,
        req: Request<BoxBody>,
        options: SendOptions,
    ) -> Result<(&Arc<EndpointState>, Response<BoxBody>, bool), UpstreamError> {
        let single_ep = self.endpoints.len() == 1;
        let endpoint = self
            .select_endpoint(lb_key, None)
            .ok_or_else(|| UpstreamError::NoHealthyEndpoints(self.id.clone()))?;

        let started = if !single_ep || should_sample_ewma() {
            Some(Instant::now())
        } else {
            None
        };
        let mut attempt_guard = CircuitAttemptGuard::new(endpoint, !single_ep);
        if !single_ep {
            endpoint.inflight.fetch_add(1, Ordering::Relaxed);
        }

        match self.dispatch_to_endpoint(endpoint, req, options).await {
            Ok((response, is_h2)) => {
                let elapsed = started.map(|s| s.elapsed());
                let status = response.status().as_u16();
                if matches!(status, 502..=504) {
                    endpoint.record_failure();
                } else {
                    endpoint.record_success_fast(elapsed);
                }
                attempt_guard.settle();
                endpoint.record_outlier_status(status, self.outlier_detection.as_ref());
                Ok((endpoint, response, is_h2))
            }
            Err(err) => {
                endpoint.record_failure();
                attempt_guard.settle();
                if matches!(err, UpstreamError::Connect(_) | UpstreamError::Timeout) {
                    endpoint.record_outlier_connect_err(self.outlier_detection.as_ref());
                }
                Err(err)
            }
        }
    }

    /// Probes every endpoint in this pool once using the configured [`HealthCheckProtocol`].
    pub(crate) async fn probe_all(&self) {
        if !self.gateway_hc.enabled {
            return;
        }
        let timeout = Duration::from_secs(self.gateway_hc.timeout_secs.max(1));

        for ep in &self.endpoints {
            let ok = match &self.gateway_hc.protocol {
                HealthCheckProtocol::Http {
                    path,
                    expected_statuses,
                } => {
                    let norm_path = if path.starts_with('/') {
                        path.clone()
                    } else {
                        format!("/{path}")
                    };
                    self.probe_http(ep, &norm_path, expected_statuses, timeout)
                        .await
                }
                HealthCheckProtocol::Tcp => self.probe_tcp(ep, timeout).await,
                HealthCheckProtocol::Grpc { service } => {
                    self.probe_grpc(ep, service, timeout).await
                }
            };
            ep.record_probe_result(
                ok,
                self.gateway_hc.unhealthy_threshold,
                self.gateway_hc.healthy_threshold,
            );
        }
    }

    async fn probe_tcp(&self, ep: &Arc<EndpointState>, timeout: Duration) -> bool {
        let Ok(Ok(tcp)) = tokio::time::timeout(timeout, TcpStream::connect(&ep.addr)).await else {
            return false;
        };
        if ep.tls {
            let sni_target = self.origin_sni.as_deref().unwrap_or(&ep.host);
            let Ok(server_name) = parse_server_name(sni_target) else {
                return false;
            };
            return matches!(
                tokio::time::timeout(timeout, self.tls_connector.connect(server_name, tcp)).await,
                Ok(Ok(_))
            );
        }
        true
    }

    async fn probe_grpc(&self, ep: &Arc<EndpointState>, service: &str, timeout: Duration) -> bool {
        let frame = encode_grpc_health_request(service);
        let Ok(req) = Request::builder()
            .method(http::Method::POST)
            .uri("/grpc.health.v1.Health/Check")
            .version(http::Version::HTTP_2)
            .header(http::header::CONTENT_TYPE, "application/grpc")
            .header("te", "trailers")
            .body(crate::body::full_body(frame))
        else {
            return false;
        };
        let fut = self.dispatch_h2(ep, req, timeout);
        let Ok(Ok(resp)) = tokio::time::timeout(timeout, fut).await else {
            return false;
        };
        if resp.status() != StatusCode::OK {
            return false;
        }
        let header_status = resp
            .headers()
            .get("grpc-status")
            .and_then(|v| v.to_str().ok())
            .map(str::to_owned);
        let Ok(Ok(collected)) = tokio::time::timeout(timeout, resp.into_body().collect()).await
        else {
            return false;
        };
        let trailer_status = collected
            .trailers()
            .and_then(|t| t.get("grpc-status"))
            .and_then(|v| v.to_str().ok())
            .map(str::to_owned);
        let grpc_ok = trailer_status
            .as_deref()
            .or(header_status.as_deref())
            .is_some_and(|s| s == "0");
        if !grpc_ok {
            return false;
        }
        decode_grpc_health_serving(&collected.to_bytes())
    }

    async fn probe_http(
        &self,
        ep: &Arc<EndpointState>,
        path: &str,
        expected_statuses: &[u16],
        timeout: Duration,
    ) -> bool {
        let Ok(req) = Request::builder()
            .method(http::Method::GET)
            .uri(path)
            .header(http::header::HOST, &ep.host)
            .header(http::header::USER_AGENT, "nozdormu-edge-prober/0.1")
            .body(crate::body::empty_body())
        else {
            return false;
        };

        let fut = self.dispatch_to_endpoint(
            ep,
            req,
            SendOptions {
                force_h1: false,
                connect_timeout: Some(timeout),
            },
        );

        let Ok(Ok((resp, _))) = tokio::time::timeout(timeout, fut).await else {
            return false;
        };

        let status = resp.status().as_u16();
        let _ = tokio::time::timeout(timeout, resp.into_body().collect()).await;

        if expected_statuses.is_empty() {
            status == 200
        } else {
            expected_statuses.contains(&status)
        }
    }

    async fn dispatch_h2(
        &self,
        ep: &Arc<EndpointState>,
        mut req: Request<BoxBody>,
        timeout: Duration,
    ) -> Result<Response<BoxBody>, UpstreamError> {
        prepare_h2_request(&mut req, ep.tls, &ep.addr);

        if let Some(mut sender) = self.checkout_h2_ready(ep).await {
            match sender.send_request(req).await {
                Ok(resp) => {
                    let (parts, incoming) = resp.into_parts();
                    return Ok(Response::from_parts(
                        parts,
                        BoxBody::counted_incoming(incoming, Arc::clone(ep)),
                    ));
                }
                Err(err) => {
                    let mut guard = ep.h2_conns.lock().await;
                    guard.retain(|s| !s.is_closed());
                    return Err(UpstreamError::Hyper(err));
                }
            }
        }

        let tcp = tokio::time::timeout(timeout, TcpStream::connect(&ep.addr))
            .await
            .map_err(|_| UpstreamError::Timeout)??;
        apply_tcp_tuning(&tcp, &ep.tcp_tuning.load());

        let (mut sender, conn) = if ep.tls {
            let sni_target = self.origin_sni.as_deref().unwrap_or(&ep.host);
            let server_name = parse_server_name(sni_target)?;
            let tls_stream =
                tokio::time::timeout(timeout, self.tls_connector.connect(server_name, tcp))
                    .await
                    .map_err(|_| UpstreamError::Timeout)??;
            let (s, c) = http2::Builder::new(TokioExecutor::new())
                .adaptive_window(self.h2_tuning.adaptive_window)
                .initial_stream_window_size(self.h2_tuning.effective_stream_window())
                .initial_connection_window_size(self.h2_tuning.effective_connection_window())
                .handshake(TokioIo::new(tls_stream))
                .await?;
            tokio::spawn(async move {
                if let Err(err) = c.await {
                    tracing::debug!(error = %err, "upstream TLS H2 connection closed");
                }
            });
            (s, true)
        } else {
            let (s, c) = http2::Builder::new(TokioExecutor::new())
                .adaptive_window(self.h2_tuning.adaptive_window)
                .initial_stream_window_size(self.h2_tuning.effective_stream_window())
                .initial_connection_window_size(self.h2_tuning.effective_connection_window())
                .handshake(TokioIo::new(tcp))
                .await?;
            tokio::spawn(async move {
                if let Err(err) = c.await {
                    tracing::debug!(error = %err, "upstream h2c connection closed");
                }
            });
            (s, false)
        };
        let _ = conn;
        {
            let mut guard = ep.h2_conns.lock().await;
            guard.retain(|s| !s.is_closed());
            if guard.len() < MAX_H2_CONNS_PER_ENDPOINT {
                guard.push(sender.clone());
            }
        }
        sender.ready().await?;
        let resp = sender.send_request(req).await?;
        let (parts, incoming) = resp.into_parts();
        Ok(Response::from_parts(
            parts,
            BoxBody::counted_incoming(incoming, Arc::clone(ep)),
        ))
    }

    async fn get_or_connect_h3(
        &self,
        ep: &Arc<EndpointState>,
        timeout: Duration,
    ) -> Result<H3ConnHandle, UpstreamError> {
        {
            let guard = ep.h3_conn.lock().await;
            if let Some(handle) = guard.as_ref()
                && handle.is_usable()
            {
                return Ok(handle.clone());
            }
        }
        let h3_client = self
            .h3_client
            .as_ref()
            .ok_or_else(|| UpstreamError::TlsConfig("H3 client not initialized".to_owned()))?;
        let sni = self.origin_sni.as_deref().unwrap_or(&ep.host);
        let handle = h3_client.connect(&ep.addr, sni, timeout).await?;
        let mut guard = ep.h3_conn.lock().await;
        if let Some(existing) = guard.as_ref()
            && existing.is_usable()
        {
            return Ok(existing.clone());
        }
        *guard = Some(handle.clone());
        Ok(handle)
    }

    #[allow(clippy::too_many_lines)]
    async fn dispatch_to_endpoint(
        &self,
        ep: &Arc<EndpointState>,
        req: Request<BoxBody>,
        options: SendOptions,
    ) -> Result<(Response<BoxBody>, bool), UpstreamError> {
        let timeout = options.connect_timeout.unwrap_or(DEFAULT_CONNECT_TIMEOUT);

        // 0. Forced HTTP/3 or AutoH3 (with fast blackhole cooldown failback to TCP H2/H1).
        if !options.force_h1 && self.protocol == UpstreamProtocol::H3 {
            let handle = self.get_or_connect_h3(ep, timeout).await?;
            let authority = self.origin_sni.as_deref().unwrap_or(&ep.addr);
            let resp = send_on_h3_handle(handle, req, authority, Arc::clone(ep)).await?;
            return Ok((resp, true));
        }
        if !options.force_h1
            && self.protocol == UpstreamProtocol::AutoH3
            && !ep.is_h3_cooldown_active()
        {
            let probe_timeout = timeout.min(DEFAULT_AUTO_H3_PROBE_TIMEOUT);
            match self.get_or_connect_h3(ep, probe_timeout).await {
                Ok(handle) => {
                    let authority = self.origin_sni.as_deref().unwrap_or(&ep.addr);
                    match send_on_h3_handle(handle, req, authority, Arc::clone(ep)).await {
                        Ok(resp) => return Ok((resp, true)),
                        Err(err) => {
                            ep.mark_h3_cooldown(DEFAULT_AUTO_H3_COOLDOWN);
                            return Err(err);
                        }
                    }
                }
                Err(err) => {
                    tracing::debug!(
                        error = %err,
                        endpoint = %ep.addr,
                        "AutoH3 handshake failed; cooling down UDP and falling back to TCP"
                    );
                    ep.mark_h3_cooldown(DEFAULT_AUTO_H3_COOLDOWN);
                }
            }
        }

        // 1. Explicit cleartext `h2c` prior knowledge (e.g. Kubernetes gRPC Pods).
        if !options.force_h1 && self.protocol == UpstreamProtocol::H2c && !ep.tls {
            let resp = self.dispatch_h2(ep, req, timeout).await?;
            return Ok((resp, true));
        }

        // 1b. Explicit TLS H2 or existing multiplexed H2 connection when TLS is enabled.
        if !options.force_h1
            && ep.tls
            && (self.protocol == UpstreamProtocol::H2Tls || self.protocol == UpstreamProtocol::Auto)
            && let Some(mut h2_sender) = self.checkout_h2_ready(ep).await
        {
            let mut h2_req = req;
            prepare_h2_request(&mut h2_req, true, &ep.addr);
            match h2_sender.send_request(h2_req).await {
                Ok(resp) => {
                    let (parts, incoming) = resp.into_parts();
                    return Ok((
                        Response::from_parts(
                            parts,
                            BoxBody::counted_incoming(incoming, Arc::clone(ep)),
                        ),
                        true,
                    ));
                }
                Err(err) => {
                    let mut guard = ep.h2_conns.lock().await;
                    guard.retain(|s| !s.is_closed());
                    return Err(UpstreamError::Hyper(err));
                }
            }
        }

        // 1c. Inline zero-channel direct HTTP/1.1 transport for plain-TCP keep-alive requests.
        if self.protocol != UpstreamProtocol::H2c
            && is_direct_h1_eligible(ep.tls, options.force_h1, &req)
            && let Ok(rt_handle) = tokio::runtime::Handle::try_current()
        {
            let resp = send_direct_h1(ep, rt_handle.id(), req, timeout).await?;
            return Ok((resp, false));
        }

        // 2. Try LIFO idle HTTP/1.1 connection.
        while let Some(mut h1_sender) = ep.pop_h1_idle() {
            if h1_sender.ready().await.is_ok() {
                return send_via_h1(h1_sender, ep, req).await;
            }
        }

        // 3. Open a fresh TCP (and optionally TLS) connection.
        let tcp = tokio::time::timeout(timeout, TcpStream::connect(&ep.addr))
            .await
            .map_err(|_| UpstreamError::Timeout)??;
        apply_tcp_tuning(&tcp, &ep.tcp_tuning.load());

        if ep.tls {
            let sni_target = self.origin_sni.as_deref().unwrap_or(&ep.host);
            let server_name = parse_server_name(sni_target)?;
            let tls_stream =
                tokio::time::timeout(timeout, self.tls_connector.connect(server_name, tcp))
                    .await
                    .map_err(|_| UpstreamError::Timeout)??;

            let negotiated_h2 = tls_stream.get_ref().1.alpn_protocol() == Some(b"h2");
            if negotiated_h2 && !options.force_h1 && self.protocol != UpstreamProtocol::Http1 {
                let (mut h2_sender, conn) = http2::Builder::new(TokioExecutor::new())
                    .adaptive_window(self.h2_tuning.adaptive_window)
                    .initial_stream_window_size(self.h2_tuning.effective_stream_window())
                    .initial_connection_window_size(self.h2_tuning.effective_connection_window())
                    .handshake(TokioIo::new(tls_stream))
                    .await?;
                tokio::spawn(async move {
                    if let Err(err) = conn.await {
                        tracing::debug!(error = %err, "upstream H2 connection closed");
                    }
                });
                {
                    let mut guard = ep.h2_conns.lock().await;
                    guard.retain(|s| !s.is_closed());
                    if guard.len() < MAX_H2_CONNS_PER_ENDPOINT {
                        guard.push(h2_sender.clone());
                    }
                }
                let mut h2_req = req;
                prepare_h2_request(&mut h2_req, true, &ep.addr);
                h2_sender.ready().await?;
                let resp = h2_sender.send_request(h2_req).await?;
                let (parts, incoming) = resp.into_parts();
                return Ok((
                    Response::from_parts(
                        parts,
                        BoxBody::counted_incoming(incoming, Arc::clone(ep)),
                    ),
                    true,
                ));
            }

            let (mut h1_sender, conn) = http1::handshake(TokioIo::new(tls_stream)).await?;
            tokio::spawn(async move {
                if let Err(err) = conn.with_upgrades().await {
                    tracing::debug!(error = %err, "upstream TLS H1 connection closed");
                }
            });
            h1_sender.ready().await?;
            return send_via_h1(h1_sender, ep, req).await;
        }

        let (mut h1_sender, conn) = http1::handshake(TokioIo::new(tcp)).await?;
        tokio::spawn(async move {
            if let Err(err) = conn.with_upgrades().await {
                tracing::debug!(error = %err, "upstream H1 connection closed");
            }
        });
        h1_sender.ready().await?;
        send_via_h1(h1_sender, ep, req).await
    }

    async fn checkout_h2_ready(
        &self,
        ep: &Arc<EndpointState>,
    ) -> Option<http2::SendRequest<BoxBody>> {
        let candidates: Vec<http2::SendRequest<BoxBody>> = {
            let mut guard = ep.h2_conns.lock().await;
            guard.retain(|s| !s.is_closed());
            guard.clone()
        };
        for mut cand in candidates {
            if cand.ready().await.is_ok() {
                return Some(cand);
            }
        }
        None
    }
}

async fn send_via_h1(
    mut sender: http1::SendRequest<BoxBody>,
    ep: &Arc<EndpointState>,
    req: Request<BoxBody>,
) -> Result<(Response<BoxBody>, bool), UpstreamError> {
    let resp = sender.send_request(req).await?;
    let status = resp.status();
    let (parts, incoming) = resp.into_parts();

    if status == StatusCode::SWITCHING_PROTOCOLS {
        // Upgraded sockets (e.g. WebSocket) cannot return to the idle pool.
        return Ok((
            Response::from_parts(parts, BoxBody::counted_incoming(incoming, Arc::clone(ep))),
            false,
        ));
    }

    let reclaim_body = BoxBody::reclaim_h1(incoming, sender, Arc::clone(ep));
    Ok((Response::from_parts(parts, reclaim_body), false))
}

fn build_client_tls_config(
    mtls: Option<&EdgeOriginMtls>,
    pqc_strict: bool,
) -> Result<ClientConfig, UpstreamError> {
    let mut roots = RootCertStore::empty();
    if let Some(mtls_cfg) = mtls
        && let Some(ca_pem) = &mtls_cfg.ca_pem
    {
        let ca_certs: Vec<CertificateDer<'static>> =
            CertificateDer::pem_slice_iter(ca_pem.as_bytes())
                .collect::<Result<Vec<_>, _>>()
                .map_err(|err| UpstreamError::TlsConfig(format!("invalid origin CA PEM: {err}")))?;
        if ca_certs.is_empty() {
            return Err(UpstreamError::TlsConfig(
                "origin_mtls.ca_pem contained no certificates".to_owned(),
            ));
        }
        for cert in ca_certs {
            roots
                .add(cert)
                .map_err(|err| UpstreamError::TlsConfig(format!("failed to add CA cert: {err}")))?;
        }
    } else {
        roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
    }

    let provider = nozdormu_proto::tls::provider_for_pqc_strict(pqc_strict);
    let builder = ClientConfig::builder_with_provider(provider);
    let builder = if pqc_strict {
        builder.with_protocol_versions(&[&rustls::version::TLS13])
    } else {
        builder.with_safe_default_protocol_versions()
    }
    .map_err(|err| UpstreamError::TlsConfig(err.to_string()))?
    .with_root_certificates(roots);

    let mut config = if let Some(mtls_cfg) = mtls {
        let client_chain: Vec<CertificateDer<'static>> =
            CertificateDer::pem_slice_iter(mtls_cfg.client_cert_pem.as_bytes())
                .collect::<Result<Vec<_>, _>>()
                .map_err(|err| {
                    UpstreamError::TlsConfig(format!("invalid origin client cert PEM: {err}"))
                })?;
        if client_chain.is_empty() {
            return Err(UpstreamError::TlsConfig(
                "origin_mtls.client_cert_pem contained no certificates".to_owned(),
            ));
        }
        let client_key = Zeroizing::new(
            PrivateKeyDer::from_pem_slice(mtls_cfg.client_key_pem.as_bytes()).map_err(|err| {
                UpstreamError::TlsConfig(format!("invalid origin client key PEM: {err}"))
            })?,
        );
        builder
            .with_client_auth_cert(client_chain, client_key.clone_key())
            .map_err(|err| UpstreamError::TlsConfig(format!("origin mTLS cert/key error: {err}")))?
    } else {
        builder.with_no_client_auth()
    };

    config.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
    Ok(config)
}

fn parse_server_name(target: &str) -> Result<ServerName<'static>, UpstreamError> {
    if let Ok(ip) = target.parse::<IpAddr>() {
        return Ok(ServerName::IpAddress(ip.into()));
    }
    ServerName::try_from(target.to_owned()).map_err(|_| UpstreamError::InvalidEndpoint {
        addr: target.to_owned(),
        reason: "invalid origin SNI host",
    })
}

fn prepare_h2_request(req: &mut Request<BoxBody>, is_tls: bool, fallback_addr: &str) {
    *req.version_mut() = http::Version::HTTP_2;
    let needs_authority = req.uri().authority().is_none() || req.uri().scheme().is_none();
    if needs_authority {
        let host_owned = req
            .headers()
            .get(http::header::HOST)
            .and_then(|v| v.to_str().ok())
            .filter(|s| !s.is_empty())
            .map(str::to_owned);
        let authority_str = host_owned.as_deref().unwrap_or(fallback_addr);
        let scheme = if is_tls { "https" } else { "http" };
        let path_and_query = req
            .uri()
            .path_and_query()
            .map_or("/", http::uri::PathAndQuery::as_str);
        if let Ok(new_uri) =
            format!("{scheme}://{authority_str}{path_and_query}").parse::<http::Uri>()
        {
            *req.uri_mut() = new_uri;
        }
    }
    req.headers_mut().remove(http::header::HOST);
}

fn encode_grpc_health_request(service: &str) -> Vec<u8> {
    let mut payload = Vec::with_capacity(if service.is_empty() {
        0
    } else {
        service.len() + 4
    });
    if !service.is_empty() {
        payload.push(0x0a); // field 1, length-delimited string
        let mut len = service.len();
        loop {
            let mut byte = u8::try_from(len & 0x7f).unwrap_or(0);
            len >>= 7;
            if len != 0 {
                byte |= 0x80;
            }
            payload.push(byte);
            if len == 0 {
                break;
            }
        }
        payload.extend_from_slice(service.as_bytes());
    }
    let mut frame = Vec::with_capacity(5 + payload.len());
    frame.push(0); // compression flag = uncompressed
    let plen = u32::try_from(payload.len()).unwrap_or(u32::MAX);
    frame.extend_from_slice(&plen.to_be_bytes());
    frame.extend_from_slice(&payload);
    frame
}

fn decode_grpc_health_serving(frame: &[u8]) -> bool {
    if frame.len() < 5 || frame[0] != 0 {
        return false;
    }
    let msg_len = usize::try_from(u32::from_be_bytes([frame[1], frame[2], frame[3], frame[4]]))
        .unwrap_or(usize::MAX);
    let Some(end) = 5usize.checked_add(msg_len) else {
        return false;
    };
    if frame.len() < end {
        return false;
    }
    let msg = &frame[5..end];
    // HealthCheckResponse { ServingStatus status = 1; } where SERVING = 1 -> bytes [0x08, 0x01].
    msg.len() >= 2 && msg[0] == 0x08 && msg[1] == 0x01
}

fn extract_host(addr: &str) -> Option<String> {
    if let Some(rest) = addr.strip_prefix('[') {
        let (ip_part, port_part) = rest.split_once("]:")?;
        let _port: u16 = port_part.parse().ok()?;
        let _ip: IpAddr = ip_part.parse().ok()?;
        return Some(ip_part.to_owned());
    }
    let (host, port_part) = addr.rsplit_once(':')?;
    if host.is_empty() {
        return None;
    }
    let _port: u16 = port_part.parse().ok()?;
    Some(host.to_owned())
}
