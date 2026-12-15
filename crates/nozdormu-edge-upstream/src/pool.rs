//! Upstream pool implementation with H1 LIFO idle pooling, H2 multiplexing, Origin SNI,
//! Origin mTLS, and per-endpoint telemetry.

use std::net::IpAddr;
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use http::{Request, Response, StatusCode};
use http_body_util::BodyExt as _;
use hyper::client::conn::{http1, http2};
use hyper_util::rt::{TokioExecutor, TokioIo};
use nozdormu_proto::{
    EdgeOriginMtls, EdgeUpstreamPoolConfig, HealthCheckConfig, LbPolicy, UpstreamEndpoint,
    UpstreamPoolId,
};
use rustls::pki_types::pem::PemObject as _;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, ServerName};
use rustls::{ClientConfig, RootCertStore};
use tokio::net::TcpStream;
use tokio::sync::Mutex as AsyncMutex;
use tokio_rustls::TlsConnector;
use zeroize::Zeroizing;

use crate::body::{BoxBody, ReclaimH1Body};
use crate::circuit_breaker::CircuitBreaker;
use crate::error::UpstreamError;
use crate::lb::{FastRand, KetamaRing, select_p2c_ewma};

const DEFAULT_CONNECT_TIMEOUT: Duration = Duration::from_secs(5);
const DEFAULT_CIRCUIT_OPEN_DURATION: Duration = Duration::from_secs(10);
const INITIAL_EWMA_NS: u64 = 1_000_000; // 1 ms baseline
const MAX_H1_IDLE_CONNS: usize = 32;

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
    pub(crate) addr: String,
    pub(crate) host: String,
    pub(crate) weight: u32,
    pub(crate) tls: bool,
    inflight: AtomicUsize,
    ewma_ns: AtomicU64,
    active_healthy: AtomicBool,
    probe_consecutive_failures: AtomicU32,
    probe_consecutive_successes: AtomicU32,
    breaker: Mutex<CircuitBreaker>,
    h1_idle: Mutex<Vec<http1::SendRequest<BoxBody>>>,
    h2_conn: AsyncMutex<Option<http2::SendRequest<BoxBody>>>,
}

impl EndpointState {
    pub(crate) fn new(
        ep: &UpstreamEndpoint,
        unhealthy_threshold: u32,
        healthy_threshold: u32,
        open_duration: Duration,
    ) -> Result<Self, UpstreamError> {
        let host = extract_host(&ep.addr).ok_or_else(|| UpstreamError::InvalidEndpoint {
            addr: ep.addr.clone(),
            reason: "expected `host:port` or `[ipv6]:port`",
        })?;
        Ok(Self {
            addr: ep.addr.clone(),
            host,
            weight: ep.weight.max(1),
            tls: ep.tls,
            inflight: AtomicUsize::new(0),
            ewma_ns: AtomicU64::new(INITIAL_EWMA_NS),
            active_healthy: AtomicBool::new(true),
            probe_consecutive_failures: AtomicU32::new(0),
            probe_consecutive_successes: AtomicU32::new(0),
            breaker: Mutex::new(CircuitBreaker::new(
                unhealthy_threshold,
                healthy_threshold,
                open_duration,
            )),
            h1_idle: Mutex::new(Vec::new()),
            h2_conn: AsyncMutex::new(None),
        })
    }

    pub(crate) fn is_candidate(&self, now: Instant) -> bool {
        if !self.active_healthy.load(Ordering::Relaxed) {
            return false;
        }
        self.breaker
            .lock()
            .is_ok_and(|guard| guard.is_selectable(now))
    }

    pub(crate) fn try_acquire_circuit(&self, now: Instant) -> bool {
        if !self.active_healthy.load(Ordering::Relaxed) {
            return false;
        }
        self.breaker
            .lock()
            .is_ok_and(|mut guard| guard.allow_request(now))
    }

    pub(crate) fn is_active_healthy(&self) -> bool {
        self.active_healthy.load(Ordering::Relaxed)
    }

    pub(crate) fn set_active_healthy(&self, healthy: bool) {
        self.active_healthy.store(healthy, Ordering::Relaxed);
        if let Ok(mut guard) = self.breaker.lock() {
            if healthy {
                guard.reset_closed();
            } else {
                guard.force_open(Instant::now());
            }
        }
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
            self.probe_consecutive_successes.store(0, Ordering::Relaxed);
            let prev = self
                .probe_consecutive_failures
                .fetch_add(1, Ordering::Relaxed);
            if prev.saturating_add(1) >= unhealthy_threshold.max(1) {
                self.set_active_healthy(false);
            }
        }
    }

    pub(crate) fn record_success(&self, elapsed: Duration) {
        self.record_latency(elapsed);
        if let Ok(mut guard) = self.breaker.lock() {
            guard.record_success();
        }
    }

    pub(crate) fn record_failure(&self) {
        if let Ok(mut guard) = self.breaker.lock() {
            guard.record_failure(Instant::now());
        }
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

    pub(crate) fn pop_h1_idle(&self) -> Option<http1::SendRequest<BoxBody>> {
        let mut guard = self.h1_idle.lock().ok()?;
        while let Some(sender) = guard.pop() {
            if !sender.is_closed() {
                return Some(sender);
            }
        }
        None
    }

    pub(crate) fn push_h1_idle(&self, sender: http1::SendRequest<BoxBody>) {
        if sender.is_closed() {
            return;
        }
        if let Ok(mut guard) = self.h1_idle.lock() {
            guard.retain(|s| !s.is_closed());
            if guard.len() < MAX_H1_IDLE_CONNS {
                guard.push(sender);
            }
        }
    }

    pub(crate) fn is_circuit_open(&self) -> bool {
        self.breaker.lock().is_ok_and(|guard| guard.is_open())
    }
}

struct InflightGuard<'a>(&'a EndpointState);

impl Drop for InflightGuard<'_> {
    fn drop(&mut self) {
        self.0.inflight.fetch_sub(1, Ordering::Relaxed);
    }
}

/// Configured upstream pool managing endpoints, load balancing, TLS/mTLS, and connections.
pub struct UpstreamPool {
    id: UpstreamPoolId,
    endpoints: Vec<Arc<EndpointState>>,
    lb_policy: LbPolicy,
    health_check: HealthCheckConfig,
    origin_sni: Option<String>,
    pqc_strict: bool,
    tls_connector: TlsConnector,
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
        let unhealthy_threshold = config.health_check.unhealthy_threshold.max(1);
        let healthy_threshold = config.health_check.healthy_threshold.max(1);
        let mut endpoints = Vec::with_capacity(config.endpoints.len());
        for ep in &config.endpoints {
            endpoints.push(Arc::new(EndpointState::new(
                ep,
                unhealthy_threshold,
                healthy_threshold,
                circuit_open_duration,
            )?));
        }

        let client_cfg = build_client_tls_config(config.origin_mtls.as_ref(), config.pqc_strict)?;
        let tls_connector = TlsConnector::from(Arc::new(client_cfg));
        let ketama =
            (config.lb_policy == LbPolicy::KetamaHash).then(|| KetamaRing::build(&endpoints));

        Ok(Self {
            id: config.id.clone(),
            endpoints,
            lb_policy: config.lb_policy,
            health_check: config.health_check.clone(),
            origin_sni: config.origin_sni.clone(),
            pqc_strict: config.pqc_strict,
            tls_connector,
            ketama,
            rand: FastRand::new(),
        })
    }

    /// Returns the pool identifier.
    #[must_use]
    pub fn id(&self) -> &UpstreamPoolId {
        &self.id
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
        let now = Instant::now();
        let endpoint = match self.lb_policy {
            LbPolicy::P2cEwma => select_p2c_ewma(&self.endpoints, &self.rand, now),
            LbPolicy::KetamaHash => self
                .ketama
                .as_ref()
                .and_then(|ring| ring.select(lb_key, &self.endpoints, now)),
        }
        .ok_or_else(|| UpstreamError::NoHealthyEndpoints(self.id.clone()))?;

        let started = Instant::now();
        endpoint.inflight.fetch_add(1, Ordering::Relaxed);
        let _inflight_guard = InflightGuard(endpoint);

        match self.dispatch_to_endpoint(endpoint, req, options).await {
            Ok((response, is_h2)) => {
                endpoint.record_success(started.elapsed());
                Ok(UpstreamResponse {
                    response,
                    endpoint_addr: endpoint.addr.clone(),
                    is_h2,
                })
            }
            Err(err) => {
                endpoint.record_failure();
                Err(err)
            }
        }
    }

    /// Probes every endpoint in this pool once using `GET <health_check.path>`.
    pub(crate) async fn probe_all(&self) {
        if !self.health_check.enabled {
            return;
        }
        let timeout = Duration::from_secs(self.health_check.timeout_secs.max(1));
        let path = if self.health_check.path.starts_with('/') {
            self.health_check.path.clone()
        } else {
            format!("/{}", self.health_check.path)
        };

        for ep in &self.endpoints {
            let ok = self.probe_single(ep, &path, timeout).await;
            ep.record_probe_result(
                ok,
                self.health_check.unhealthy_threshold,
                self.health_check.healthy_threshold,
            );
        }
    }

    async fn probe_single(&self, ep: &Arc<EndpointState>, path: &str, timeout: Duration) -> bool {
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
        // Drain body quickly so pooled connection can return cleanly.
        let _ = tokio::time::timeout(timeout, resp.into_body().collect()).await;

        if self.health_check.expected_statuses.is_empty() {
            status == 200
        } else {
            self.health_check.expected_statuses.contains(&status)
        }
    }

    async fn dispatch_to_endpoint(
        &self,
        ep: &Arc<EndpointState>,
        req: Request<BoxBody>,
        options: SendOptions,
    ) -> Result<(Response<BoxBody>, bool), UpstreamError> {
        let timeout = options.connect_timeout.unwrap_or(DEFAULT_CONNECT_TIMEOUT);

        // 1. Try existing multiplexed H2 connection if allowed and TLS is enabled.
        if !options.force_h1
            && ep.tls
            && let Some(mut h2_sender) = self.checkout_h2_ready(ep).await
        {
            match h2_sender.send_request(req).await {
                Ok(resp) => {
                    let (parts, incoming) = resp.into_parts();
                    let body = incoming.map_err(UpstreamError::Hyper).boxed();
                    return Ok((Response::from_parts(parts, body), true));
                }
                Err(err) => {
                    // Clear stale H2 slot and report failure.
                    let mut guard = ep.h2_conn.lock().await;
                    *guard = None;
                    return Err(UpstreamError::Hyper(err));
                }
            }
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
        let _ = tcp.set_nodelay(true);

        if ep.tls {
            let sni_target = self.origin_sni.as_deref().unwrap_or(&ep.host);
            let server_name = parse_server_name(sni_target)?;
            let tls_stream =
                tokio::time::timeout(timeout, self.tls_connector.connect(server_name, tcp))
                    .await
                    .map_err(|_| UpstreamError::Timeout)??;

            let negotiated_h2 = tls_stream.get_ref().1.alpn_protocol() == Some(b"h2");
            if negotiated_h2 && !options.force_h1 {
                let (mut h2_sender, conn) =
                    http2::handshake(TokioExecutor::new(), TokioIo::new(tls_stream)).await?;
                tokio::spawn(async move {
                    if let Err(err) = conn.await {
                        tracing::debug!(error = %err, "upstream H2 connection closed");
                    }
                });
                {
                    let mut guard = ep.h2_conn.lock().await;
                    *guard = Some(h2_sender.clone());
                }
                h2_sender.ready().await?;
                let resp = h2_sender.send_request(req).await?;
                let (parts, incoming) = resp.into_parts();
                let body = incoming.map_err(UpstreamError::Hyper).boxed();
                return Ok((Response::from_parts(parts, body), true));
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
        let mut candidate = {
            let mut guard = ep.h2_conn.lock().await;
            let existing = guard.as_ref()?.clone();
            if existing.is_closed() {
                *guard = None;
                return None;
            }
            existing
        };

        if candidate.ready().await.is_ok() {
            Some(candidate)
        } else {
            let mut guard = ep.h2_conn.lock().await;
            if guard.as_ref().is_some_and(http2::SendRequest::is_closed) {
                *guard = None;
            }
            None
        }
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
    let boxed_incoming = incoming.map_err(UpstreamError::Hyper).boxed();

    if status == StatusCode::SWITCHING_PROTOCOLS {
        // Upgraded sockets (e.g. WebSocket) cannot return to the idle pool.
        return Ok((Response::from_parts(parts, boxed_incoming), false));
    }

    let reclaim_body = ReclaimH1Body::new(boxed_incoming, sender, Arc::clone(ep)).boxed();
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
