//! TCP / TLS SNI passthrough / shared `:443` demux forwarding engines with PROXY Protocol v1/v2
//! and true TCP half-close propagation.

use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use arc_swap::ArcSwap;
use nozdormu_edge_proxy::{
    ProxyPipeline, ServerDrainConfig, select_weighted_backend,
    serve_accepted_tls_stream_with_tuning, serve_accepted_tls_tcp_stream_with_tuning,
    serve_http_listener_with_tuning, serve_http_stream_with_tuning,
};
use nozdormu_edge_rules::IpCidrAcl;
use nozdormu_edge_tls::{SniCertRouter, TlsIngressState};
use nozdormu_edge_upstream::{IngressTransportTuning, UpstreamPoolManager, apply_tcp_tuning};
use nozdormu_gateway_ir::{ClientMtlsSpec, TlsMode};
use tokio::io::{AsyncRead, AsyncWrite, AsyncWriteExt as _};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::watch;

use crate::client_hello::{
    DEFAULT_CLIENT_HELLO_MAX_BYTES, DEFAULT_CLIENT_HELLO_TIMEOUT, peek_client_hello,
};
use crate::error::L4Error;
use crate::prefixed_io::PrefixedIo;
use crate::proxy_protocol::{encode_proxy_protocol_v2, parse_inbound_proxy_protocol};
use crate::router::{CompiledL4Route, L4RouteTable};

const DEFAULT_PROXY_PROTO_TIMEOUT: Duration = Duration::from_secs(5);
const DEFAULT_CONNECT_TIMEOUT: Duration = Duration::from_secs(5);
const DEFAULT_TLS_HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(5);

/// Hot-swappable per-listener runtime configuration updated by `ListenerManager` without dropping
/// active connections.
#[derive(Debug, Clone)]
pub struct ListenerRuntimeConfig {
    /// Declared listener port (used for matching `L4RouteSpec.listener_port`, even when bound to
    /// ephemeral port `0`).
    pub declared_port: u16,
    /// TLS handling mode (`Terminate` vs `Passthrough`).
    pub tls_mode: TlsMode,
    /// Enforce strict post-quantum ML-KEM key exchange on terminated TLS.
    pub pqc_strict: bool,
    /// Downstream client mTLS policy on terminated TLS.
    pub client_mtls: ClientMtlsSpec,
    /// Enable inbound PROXY Protocol v1/v2 parsing.
    pub proxy_protocol: bool,
    /// Trusted proxy peer CIDR allowlist (fail-closed when empty).
    pub trusted_proxies: IpCidrAcl,
    /// Optional listener-scoped certificate router (defaults to global `TlsIngressState` router).
    pub sni_router: Option<Arc<SniCertRouter>>,
    /// Optional pre-built reusable `rustls::ServerConfig` preserving TLS 1.3 ticket keys.
    pub server_config: Option<Arc<rustls::ServerConfig>>,
}

/// Shared dependencies injected into L4 and shared-port L7 listeners.
#[derive(Clone)]
pub struct L4ListenerDeps {
    /// L7 HTTP pipeline for terminated HTTPS and plain HTTP listeners.
    pub pipeline: Arc<ProxyPipeline>,
    /// Shared TLS ingress state and ACME challenge resolver.
    pub tls_state: Arc<TlsIngressState>,
    /// Shared upstream pool manager.
    pub upstreams: Arc<UpstreamPoolManager>,
    /// Lock-free hot-reloadable L4 route table.
    pub l4_routes: Arc<ArcSwap<L4RouteTable>>,
}

impl std::fmt::Debug for L4ListenerDeps {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("L4ListenerDeps").finish_non_exhaustive()
    }
}

fn now_unix_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX))
}

/// Relays bytes bidirectionally between `client` and `upstream` with true TCP half-close
/// propagation (`shutdown()` forwarded in each direction on EOF) and idle timeout enforcement.
pub async fn relay_bidirectional_half_close<C, U>(client: C, upstream: U, idle_timeout: Duration)
where
    C: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    U: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let (mut c_rd, mut c_wr) = tokio::io::split(client);
    let (mut u_rd, mut u_wr) = tokio::io::split(upstream);
    let last_active = Arc::new(AtomicU64::new(now_unix_ms()));
    let idle_ms = u64::try_from(idle_timeout.as_millis())
        .unwrap_or(u64::MAX)
        .max(1);

    let la1 = Arc::clone(&last_active);
    let c_to_u = tokio::spawn(async move {
        let mut buf = [0u8; 16 * 1024];
        loop {
            match tokio::io::AsyncReadExt::read(&mut c_rd, &mut buf).await {
                Ok(0) => {
                    let _ = u_wr.shutdown().await;
                    break;
                }
                Ok(n) => {
                    la1.store(now_unix_ms(), Ordering::Relaxed);
                    if u_wr.write_all(&buf[..n]).await.is_err() {
                        break;
                    }
                }
                Err(_) => break,
            }
        }
    });

    let la2 = Arc::clone(&last_active);
    let u_to_c = tokio::spawn(async move {
        let mut buf = [0u8; 16 * 1024];
        loop {
            match tokio::io::AsyncReadExt::read(&mut u_rd, &mut buf).await {
                Ok(0) => {
                    let _ = c_wr.shutdown().await;
                    break;
                }
                Ok(n) => {
                    la2.store(now_unix_ms(), Ordering::Relaxed);
                    if c_wr.write_all(&buf[..n]).await.is_err() {
                        break;
                    }
                }
                Err(_) => break,
            }
        }
    });

    let mut c_to_u = c_to_u;
    let mut u_to_c = u_to_c;
    let poll_interval = (idle_timeout / 4).clamp(Duration::from_millis(25), Duration::from_secs(5));
    let mut ticker = tokio::time::interval(poll_interval);
    ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);

    let mut c_done = false;
    let mut u_done = false;
    while !(c_done && u_done) {
        tokio::select! {
            _ = &mut c_to_u, if !c_done => {
                c_done = true;
            }
            _ = &mut u_to_c, if !u_done => {
                u_done = true;
            }
            _ = ticker.tick() => {
                if now_unix_ms().saturating_sub(last_active.load(Ordering::Relaxed)) >= idle_ms {
                    if !c_done {
                        c_to_u.abort();
                    }
                    if !u_done {
                        u_to_c.abort();
                    }
                    break;
                }
            }
        }
    }
}

async fn accept_with_proxy_protocol(
    stream: &mut TcpStream,
    peer_addr: SocketAddr,
    local_addr: SocketAddr,
    cfg: &ListenerRuntimeConfig,
) -> Result<(SocketAddr, SocketAddr), L4Error> {
    if !cfg.proxy_protocol {
        return Ok((peer_addr, local_addr));
    }
    if !cfg.trusted_proxies.is_allowed(peer_addr.ip()) {
        return Err(L4Error::UntrustedProxyPeer(peer_addr));
    }
    let info =
        parse_inbound_proxy_protocol(stream, peer_addr, local_addr, DEFAULT_PROXY_PROTO_TIMEOUT)
            .await?;
    Ok((info.client_addr, info.local_addr))
}

async fn forward_to_l4_route<C>(
    client: C,
    client_addr: SocketAddr,
    local_addr: SocketAddr,
    route: &CompiledL4Route,
    upstreams: &UpstreamPoolManager,
) where
    C: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    if !route.acl.is_allowed(client_addr.ip()) {
        tracing::debug!(route = route.id.as_str(), %client_addr, "L4 connection denied by CIDR ACL");
        return;
    }
    let Ok(_permit) = route
        .limiter
        .check_and_acquire(client_addr.ip(), route.max_connections_per_ip)
    else {
        tracing::debug!(
            route = route.id.as_str(),
            %client_addr,
            max = route.max_connections_per_ip,
            "L4 connection denied by per-IP connection limit"
        );
        return;
    };
    let Some(backend) = select_weighted_backend(&route.backends) else {
        tracing::warn!(
            route = route.id.as_str(),
            "L4 route has no backend with positive weight"
        );
        return;
    };
    let (mut upstream, _) = match upstreams
        .dial_l4_stream(
            &backend.pool_id,
            &client_addr.ip().to_string(),
            Some(DEFAULT_CONNECT_TIMEOUT),
        )
        .await
    {
        Ok(pair) => pair,
        Err(err) => {
            tracing::debug!(error = %err, route = route.id.as_str(), "L4 upstream dial failed");
            return;
        }
    };
    let outbound_pp = upstreams
        .get(&backend.pool_id)
        .is_some_and(|p| p.proxy_protocol_v2_outbound());
    if outbound_pp {
        let pp = encode_proxy_protocol_v2(client_addr, local_addr);
        if upstream.write_all(&pp).await.is_err() {
            return;
        }
    }
    relay_bidirectional_half_close(client, upstream, route.idle_timeout).await;
}

/// Serves a plain HTTP listener, delegating straight to [`serve_http_listener_with_tuning`] when
/// PROXY Protocol is disabled (preserving zero-`HeaderMap` `direct_ingress_h1`).
pub async fn serve_http_gateway_listener(
    listener: TcpListener,
    cfg: Arc<ArcSwap<ListenerRuntimeConfig>>,
    deps: L4ListenerDeps,
    shutdown: watch::Receiver<bool>,
    drain: ServerDrainConfig,
) {
    serve_http_gateway_listener_with_tuning(
        listener,
        cfg,
        deps,
        shutdown,
        drain,
        IngressTransportTuning::default(),
    )
    .await;
}

/// Serves a plain HTTP listener with explicit TCP/H2 [`IngressTransportTuning`].
pub(crate) async fn serve_http_gateway_listener_with_tuning(
    listener: TcpListener,
    cfg: Arc<ArcSwap<ListenerRuntimeConfig>>,
    deps: L4ListenerDeps,
    mut shutdown: watch::Receiver<bool>,
    drain: ServerDrainConfig,
    tuning: IngressTransportTuning,
) {
    if !cfg.load().proxy_protocol {
        serve_http_listener_with_tuning(listener, deps.pipeline, shutdown, drain, tuning).await;
        return;
    }
    let local_fallback = listener
        .local_addr()
        .unwrap_or_else(|_| SocketAddr::from(([0, 0, 0, 0], 0)));
    let (drain_tx, drain_rx) = watch::channel(false);
    loop {
        if *shutdown.borrow() {
            break;
        }
        tokio::select! {
            accepted = listener.accept() => {
                match accepted {
                    Ok((mut stream, peer_addr)) => {
                        apply_tcp_tuning(&stream, &tuning.tcp);
                        let local_addr = stream.local_addr().unwrap_or(local_fallback);
                        let snap_cfg = cfg.load_full();
                        let pipeline = Arc::clone(&deps.pipeline);
                        let conn_drain = drain_tx.subscribe();
                        let conn_tuning = tuning.clone();
                        tokio::spawn(async move {
                            let (real_client, real_local) = match accept_with_proxy_protocol(
                                &mut stream,
                                peer_addr,
                                local_addr,
                                &snap_cfg,
                            )
                            .await
                            {
                                Ok(pair) => pair,
                                Err(err) => {
                                    tracing::debug!(error = %err, %peer_addr, "rejected PROXY protocol HTTP connection");
                                    return;
                                }
                            };
                            serve_http_stream_with_tuning(
                                stream,
                                real_client,
                                real_local,
                                pipeline,
                                conn_drain,
                                &conn_tuning,
                            )
                            .await;
                        });
                    }
                    Err(err) => {
                        tracing::warn!(error = %err, "HTTP PROXY accept error");
                        tokio::time::sleep(Duration::from_millis(50)).await;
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
    drop(listener);
    drop(drain_rx);
    drain_connections(drain_tx, drain.drain_timeout).await;
}

/// Serves a shared-port TLS/HTTPS listener that cleanly demultiplexes `acme-tls/1` validation,
/// `TLSRoute` SNI passthrough, and terminated HTTPS (H1/H2 with optional client mTLS).
pub async fn serve_tls_or_https_listener(
    listener: TcpListener,
    cfg: Arc<ArcSwap<ListenerRuntimeConfig>>,
    deps: L4ListenerDeps,
    shutdown: watch::Receiver<bool>,
    drain: ServerDrainConfig,
) {
    serve_tls_or_https_listener_with_tuning(
        listener,
        cfg,
        deps,
        shutdown,
        drain,
        IngressTransportTuning::default(),
    )
    .await;
}

/// Serves a shared-port TLS/HTTPS listener with explicit TCP/H2 [`IngressTransportTuning`].
pub(crate) async fn serve_tls_or_https_listener_with_tuning(
    listener: TcpListener,
    cfg: Arc<ArcSwap<ListenerRuntimeConfig>>,
    deps: L4ListenerDeps,
    mut shutdown: watch::Receiver<bool>,
    drain: ServerDrainConfig,
    tuning: IngressTransportTuning,
) {
    let local_fallback = listener
        .local_addr()
        .unwrap_or_else(|_| SocketAddr::from(([0, 0, 0, 0], 0)));
    let (drain_tx, drain_rx) = watch::channel(false);

    loop {
        if *shutdown.borrow() {
            break;
        }
        tokio::select! {
            accepted = listener.accept() => {
                match accepted {
                    Ok((stream, peer_addr)) => {
                        apply_tcp_tuning(&stream, &tuning.tcp);
                        let local_addr = stream.local_addr().unwrap_or(local_fallback);
                        let snap_cfg = cfg.load_full();
                        let deps_conn = deps.clone();
                        let conn_drain = drain_tx.subscribe();
                        let conn_tuning = tuning.clone();
                        tokio::spawn(async move {
                            handle_tls_or_https_conn(
                                stream,
                                peer_addr,
                                local_addr,
                                &snap_cfg,
                                deps_conn,
                                conn_drain,
                                &conn_tuning,
                            )
                            .await;
                        });
                    }
                    Err(err) => {
                        tracing::warn!(error = %err, "TLS/HTTPS accept error");
                        tokio::time::sleep(Duration::from_millis(50)).await;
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
    drop(listener);
    drop(drain_rx);
    drain_connections(drain_tx, drain.drain_timeout).await;
}

#[allow(clippy::too_many_lines)]
async fn handle_tls_or_https_conn(
    mut stream: TcpStream,
    peer_addr: SocketAddr,
    local_addr: SocketAddr,
    cfg: &ListenerRuntimeConfig,
    deps: L4ListenerDeps,
    conn_drain: watch::Receiver<bool>,
    tuning: &IngressTransportTuning,
) {
    // 0. Fast direct TLS termination path when no PROXY protocol or L4 passthrough routes exist.
    if !cfg.proxy_protocol
        && cfg.tls_mode == TlsMode::Terminate
        && !deps.l4_routes.load().has_tls_routes()
    {
        let router = cfg
            .sni_router
            .as_ref()
            .unwrap_or_else(|| deps.tls_state.sni_router());
        let tls_stream = if let Some(ref sc) = cfg.server_config {
            match tokio::time::timeout(
                DEFAULT_TLS_HANDSHAKE_TIMEOUT,
                deps.tls_state.accept_tls_stream_with_server_config(
                    stream,
                    Some(local_addr.ip()),
                    sc,
                    router,
                    cfg.pqc_strict,
                ),
            )
            .await
            {
                Ok(Ok(s)) => s,
                Ok(Err(err)) => {
                    tracing::debug!(error = %err, %peer_addr, "TLS termination handshake failed");
                    return;
                }
                Err(_) => {
                    tracing::debug!(%peer_addr, "TLS termination handshake timed out");
                    return;
                }
            }
        } else {
            match tokio::time::timeout(
                DEFAULT_TLS_HANDSHAKE_TIMEOUT,
                deps.tls_state.accept_tls_stream_with_options(
                    stream,
                    Some(local_addr.ip()),
                    cfg.pqc_strict,
                    &cfg.client_mtls,
                ),
            )
            .await
            {
                Ok(Ok(s)) => s,
                Ok(Err(err)) => {
                    tracing::debug!(error = %err, %peer_addr, "TLS termination handshake failed");
                    return;
                }
                Err(_) => {
                    tracing::debug!(%peer_addr, "TLS termination handshake timed out");
                    return;
                }
            }
        };
        serve_accepted_tls_tcp_stream_with_tuning(
            tls_stream,
            peer_addr,
            local_addr,
            deps.pipeline,
            conn_drain,
            tuning,
        )
        .await;
        return;
    }

    let (real_client, real_local) =
        match accept_with_proxy_protocol(&mut stream, peer_addr, local_addr, cfg).await {
            Ok(pair) => pair,
            Err(err) => {
                tracing::debug!(error = %err, %peer_addr, "rejected PROXY protocol TLS connection");
                return;
            }
        };

    let peeked = match peek_client_hello(
        &mut stream,
        DEFAULT_CLIENT_HELLO_MAX_BYTES,
        DEFAULT_CLIENT_HELLO_TIMEOUT,
    )
    .await
    {
        Ok(p) => p,
        Err(err) => {
            tracing::debug!(error = %err, %real_client, "TLS ClientHello peek failed");
            return;
        }
    };

    let prefixed = PrefixedIo::new(peeked.raw_bytes.clone(), stream);
    let route_port = if cfg.declared_port != 0 {
        cfg.declared_port
    } else {
        local_addr.port()
    };

    // 1. Always route exclusive `acme-tls/1` validation to TlsIngressState.
    if !peeked.is_only_acme_tls_alpn() {
        let l4_snap = deps.l4_routes.load();
        let matched = l4_snap
            .match_tls_passthrough(route_port, peeked.sni.as_deref())
            .or_else(|| l4_snap.match_tls_passthrough(local_addr.port(), peeked.sni.as_deref()))
            .or_else(|| {
                (cfg.declared_port == 0)
                    .then(|| l4_snap.match_tls_passthrough(0, peeked.sni.as_deref()))
                    .flatten()
            });

        if let Some(route) = matched {
            forward_to_l4_route(prefixed, real_client, real_local, &route, &deps.upstreams).await;
            return;
        }
        if cfg.tls_mode == TlsMode::Passthrough {
            tracing::debug!(
                %real_client,
                sni = ?peeked.sni,
                port = route_port,
                "no TLSRoute passthrough match on passthrough listener"
            );
            return;
        }
    }

    // 2. Terminate TLS (with optional downstream client mTLS & PQC strict policy) and serve L7.
    let router = cfg
        .sni_router
        .as_ref()
        .unwrap_or_else(|| deps.tls_state.sni_router());
    let tls_stream = if let Some(ref sc) = cfg.server_config {
        match tokio::time::timeout(
            DEFAULT_TLS_HANDSHAKE_TIMEOUT,
            deps.tls_state.accept_tls_stream_with_server_config(
                prefixed,
                Some(real_local.ip()),
                sc,
                router,
                cfg.pqc_strict,
            ),
        )
        .await
        {
            Ok(Ok(s)) => s,
            Ok(Err(err)) => {
                tracing::debug!(error = %err, %real_client, "TLS termination handshake failed");
                return;
            }
            Err(_) => {
                tracing::debug!(%real_client, "TLS termination handshake timed out");
                return;
            }
        }
    } else {
        match tokio::time::timeout(
            DEFAULT_TLS_HANDSHAKE_TIMEOUT,
            deps.tls_state.accept_tls_stream_with_options(
                prefixed,
                Some(real_local.ip()),
                cfg.pqc_strict,
                &cfg.client_mtls,
            ),
        )
        .await
        {
            Ok(Ok(s)) => s,
            Ok(Err(err)) => {
                tracing::debug!(error = %err, %real_client, "TLS termination handshake failed");
                return;
            }
            Err(_) => {
                tracing::debug!(%real_client, "TLS termination handshake timed out");
                return;
            }
        }
    };
    serve_accepted_tls_stream_with_tuning(
        tls_stream,
        real_client,
        real_local,
        deps.pipeline,
        conn_drain,
        tuning,
    )
    .await;
}

/// Serves a raw L4 `TCPRoute` listener with optional inbound/outbound PROXY Protocol, CIDR ACL,
/// per-IP connection limits, and TCP half-close propagation.
pub async fn serve_tcp_listener(
    listener: TcpListener,
    cfg: Arc<ArcSwap<ListenerRuntimeConfig>>,
    deps: L4ListenerDeps,
    shutdown: watch::Receiver<bool>,
    drain: ServerDrainConfig,
) {
    serve_tcp_listener_with_tuning(
        listener,
        cfg,
        deps,
        shutdown,
        drain,
        IngressTransportTuning::default(),
    )
    .await;
}

/// Serves a raw L4 `TCPRoute` listener with explicit TCP socket tuning.
pub(crate) async fn serve_tcp_listener_with_tuning(
    listener: TcpListener,
    cfg: Arc<ArcSwap<ListenerRuntimeConfig>>,
    deps: L4ListenerDeps,
    mut shutdown: watch::Receiver<bool>,
    drain: ServerDrainConfig,
    tuning: IngressTransportTuning,
) {
    let local_fallback = listener
        .local_addr()
        .unwrap_or_else(|_| SocketAddr::from(([0, 0, 0, 0], 0)));
    let (drain_tx, drain_rx) = watch::channel(false);

    loop {
        if *shutdown.borrow() {
            break;
        }
        tokio::select! {
            accepted = listener.accept() => {
                match accepted {
                    Ok((mut stream, peer_addr)) => {
                        apply_tcp_tuning(&stream, &tuning.tcp);
                        let local_addr = stream.local_addr().unwrap_or(local_fallback);
                        let snap_cfg = cfg.load_full();
                        let l4_routes = Arc::clone(&deps.l4_routes);
                        let upstreams = Arc::clone(&deps.upstreams);
                        let _conn_drain = drain_tx.subscribe();
                        tokio::spawn(async move {
                            let (real_client, real_local) = match accept_with_proxy_protocol(
                                &mut stream,
                                peer_addr,
                                local_addr,
                                &snap_cfg,
                            )
                            .await
                            {
                                Ok(pair) => pair,
                                Err(err) => {
                                    tracing::debug!(error = %err, %peer_addr, "rejected PROXY protocol TCP connection");
                                    return;
                                }
                            };
                            let route_port = if snap_cfg.declared_port != 0 {
                                snap_cfg.declared_port
                            } else {
                                local_addr.port()
                            };
                            let l4_snap = l4_routes.load();
                            let matched = l4_snap
                                .match_tcp(route_port)
                                .or_else(|| l4_snap.match_tcp(local_addr.port()))
                                .or_else(|| {
                                    (snap_cfg.declared_port == 0)
                                        .then(|| l4_snap.match_tcp(0))
                                        .flatten()
                                });
                            let Some(route) = matched else {
                                tracing::debug!(port = route_port, "no TCPRoute matched listener port");
                                return;
                            };
                            forward_to_l4_route(stream, real_client, real_local, &route, &upstreams).await;
                        });
                    }
                    Err(err) => {
                        tracing::warn!(error = %err, "TCP accept error");
                        tokio::time::sleep(Duration::from_millis(50)).await;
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
    drop(listener);
    drop(drain_rx);
    drain_connections(drain_tx, drain.drain_timeout).await;
}

async fn drain_connections(drain_tx: watch::Sender<bool>, timeout: Duration) {
    let _ = drain_tx.send(true);
    tokio::select! {
        () = drain_tx.closed() => {}
        () = tokio::time::sleep(timeout) => {
            tracing::warn!(timeout_secs = timeout.as_secs_f64(), "L4 listener graceful drain timed out");
        }
    }
}
