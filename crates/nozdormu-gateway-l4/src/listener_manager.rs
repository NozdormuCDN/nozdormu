//! Dynamic [`ListenerManager`] reconciling `GatewaySnapshot.listeners` without dropping active
//! connections on in-place config updates.

use std::collections::{HashMap, HashSet};
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use arc_swap::ArcSwap;
use nozdormu_edge_h3::{
    H3FastShardBalancer, H3TransportOptions, HandedOffH3Initial, bind_h3_optimal_with_router,
    serve_h3_optimal_endpoint, serve_h3_optimal_endpoint_balanced,
};
use nozdormu_edge_proxy::{ProxyPipeline, ServerDrainConfig};
use nozdormu_edge_tls::{CertRoutingTable, ServingListeners, SniCertRouter, TlsIngressState};
use nozdormu_edge_upstream::{
    IngressTransportTuning, UpstreamPoolManager, tune_udp_socket_buffers,
};
use nozdormu_gateway_ir::{
    ClientMtlsSpec, GatewaySnapshot, ListenerId, ListenerProtocol, ListenerSpec,
};
use nozdormu_proto::CertId;
use socket2::{Domain, Protocol, SockAddr, Socket, Type};
use tokio::net::{TcpListener, UdpSocket};
use tokio::sync::{Mutex, Semaphore, mpsc, oneshot, watch};
use tokio::task::JoinHandle;

use crate::error::L4Error;
use crate::router::{L4RouteTable, compile_trusted_proxy_acl};
use crate::tcp_tls::{
    HandedOffTcpConn, L4ListenerDeps, ListenerRuntimeConfig, PaddedShardLoad, TcpShardBalancer,
    run_tcp_handoff_receiver, serve_http_gateway_listener_with_tuning,
    serve_tcp_listener_with_tuning, serve_tls_or_https_listener_with_tuning,
};
#[cfg(unix)]
use crate::tcp_tls::{
    serve_http_gateway_std_listener_balanced, serve_tls_or_https_std_listener_balanced,
};
use crate::udp::serve_udp_listener;

/// Summary returned by [`ListenerManager::reconcile`].
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct ListenerReconcileStats {
    /// Listeners newly bound and started.
    pub added: usize,
    /// Listeners whose runtime config was hot-swapped in place.
    pub updated: usize,
    /// Listeners gracefully drained and removed.
    pub removed: usize,
}

enum ListenerTaskHandle {
    Local(JoinHandle<()>),
    ShardDone(oneshot::Receiver<()>),
}

impl ListenerTaskHandle {
    async fn join(self) {
        match self {
            Self::Local(handle) => {
                let _ = handle.await;
            }
            Self::ShardDone(rx) => {
                let _ = rx.await;
            }
        }
    }
}

enum ShardListenerCmd {
    Http {
        listener: std::net::TcpListener,
        cfg: Arc<ArcSwap<ListenerRuntimeConfig>>,
        deps: L4ListenerDeps,
        shutdown_rx: watch::Receiver<bool>,
        drain: ServerDrainConfig,
        tuning: IngressTransportTuning,
        done_tx: oneshot::Sender<()>,
    },
    Https {
        listener: std::net::TcpListener,
        cfg: Arc<ArcSwap<ListenerRuntimeConfig>>,
        deps: L4ListenerDeps,
        shutdown_rx: watch::Receiver<bool>,
        drain: ServerDrainConfig,
        tuning: IngressTransportTuning,
        done_tx: oneshot::Sender<()>,
    },
    Tcp {
        listener: std::net::TcpListener,
        cfg: Arc<ArcSwap<ListenerRuntimeConfig>>,
        deps: L4ListenerDeps,
        shutdown_rx: watch::Receiver<bool>,
        drain: ServerDrainConfig,
        tuning: IngressTransportTuning,
        done_tx: oneshot::Sender<()>,
    },
    H3 {
        socket: std::net::UdpSocket,
        scoped_router: Arc<SniCertRouter>,
        pqc_strict: bool,
        h3_options: H3TransportOptions,
        alpn_protocols: Vec<String>,
        pipeline: Arc<ProxyPipeline>,
        shutdown_rx: watch::Receiver<bool>,
        drain: ServerDrainConfig,
        handoff_rx: Option<mpsc::UnboundedReceiver<HandedOffH3Initial>>,
        init_tx: std::sync::mpsc::SyncSender<Result<(), L4Error>>,
        done_tx: oneshot::Sender<()>,
    },
    Udp {
        socket: std::net::UdpSocket,
        declared_port: u16,
        routes: Arc<ArcSwap<L4RouteTable>>,
        upstreams: Arc<UpstreamPoolManager>,
        shutdown_rx: watch::Receiver<bool>,
        done_tx: oneshot::Sender<()>,
    },
}

struct DedicatedShardPool {
    senders: Vec<mpsc::UnboundedSender<ShardListenerCmd>>,
    h3_balancer: Arc<H3FastShardBalancer>,
    h3_receivers: Mutex<Option<Vec<mpsc::UnboundedReceiver<HandedOffH3Initial>>>>,
    threads: Vec<std::thread::JoinHandle<()>>,
}

impl DedicatedShardPool {
    #[allow(clippy::too_many_lines)]
    fn spawn(shards: usize) -> Result<Self, L4Error> {
        let mut senders = Vec::with_capacity(shards);
        let mut threads = Vec::with_capacity(shards);
        let loads = Arc::new(
            (0..shards)
                .map(|_| PaddedShardLoad::new())
                .collect::<Vec<_>>(),
        );
        let mut handoff_txs = Vec::with_capacity(shards);
        let mut handoff_receivers = Vec::with_capacity(shards);
        for _ in 0..shards {
            let (htx, hrx) = mpsc::unbounded_channel::<HandedOffTcpConn>();
            handoff_txs.push(htx);
            handoff_receivers.push(hrx);
        }
        let tcp_balancer = Arc::new(TcpShardBalancer { loads, handoff_txs });
        let (h3_balancer, h3_receivers) = H3FastShardBalancer::new_pool(shards);
        for (idx, handoff_rx) in handoff_receivers.into_iter().enumerate() {
            let (tx, mut rx) = mpsc::unbounded_channel::<ShardListenerCmd>();
            let shard_balancer = Arc::clone(&tcp_balancer);
            let shard_h3_balancer = Arc::clone(&h3_balancer);
            let handle = std::thread::Builder::new()
                .name(format!("nozdormu-gw-io-{idx}"))
                .spawn(move || {
                    let rt = match tokio::runtime::Builder::new_current_thread()
                        .max_blocking_threads(4)
                        .enable_all()
                        .build()
                    {
                        Ok(rt) => rt,
                        Err(err) => {
                            tracing::error!(
                                error = %err,
                                shard = idx,
                                "failed to build dedicated gateway IO worker runtime"
                            );
                            return;
                        }
                    };
                    rt.block_on(async move {
                        let (gc_stop_tx, mut gc_stop_rx) = watch::channel(false);
                        let tls_sem = Arc::new(Semaphore::new(12));
                        let handoff_task = tokio::spawn(run_tcp_handoff_receiver(
                            handoff_rx,
                            Arc::clone(&tls_sem),
                            gc_stop_rx.clone(),
                        ));
                        let gc_task = tokio::spawn(async move {
                            let mut ticker = tokio::time::interval(Duration::from_secs(5));
                            ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
                            let mut last_seen = nozdormu_edge_upstream::current_endpoint_gc_epoch();
                            loop {
                                tokio::select! {
                                    _ = ticker.tick() => {
                                        let cur = nozdormu_edge_upstream::current_endpoint_gc_epoch();
                                        if cur != last_seen {
                                            last_seen = cur;
                                            nozdormu_edge_upstream::sweep_dead_local_h1_endpoints();
                                        }
                                    }
                                    changed = gc_stop_rx.changed() => {
                                        if changed.is_err() || *gc_stop_rx.borrow() {
                                            break;
                                        }
                                    }
                                }
                            }
                        });
                        let mut local_tasks: Vec<JoinHandle<()>> = Vec::new();
                        while let Some(cmd) = rx.recv().await {
                            local_tasks.retain(|t| !t.is_finished());
                            match cmd {
                                ShardListenerCmd::Http {
                                    listener,
                                    cfg,
                                    deps,
                                    shutdown_rx,
                                    drain,
                                    tuning,
                                    done_tx,
                                } => {
                                    #[cfg(unix)]
                                    {
                                        let bal = Arc::clone(&shard_balancer);
                                        local_tasks.push(tokio::spawn(async move {
                                            serve_http_gateway_std_listener_balanced(
                                                listener,
                                                cfg,
                                                deps,
                                                shutdown_rx,
                                                drain,
                                                tuning,
                                                idx,
                                                bal,
                                            )
                                            .await;
                                            let _ = done_tx.send(());
                                        }));
                                    }
                                    #[cfg(not(unix))]
                                    match TcpListener::from_std(listener) {
                                        Ok(listener) => {
                                            local_tasks.push(tokio::spawn(async move {
                                                serve_http_gateway_listener_with_tuning(
                                                    listener,
                                                    cfg,
                                                    deps,
                                                    shutdown_rx,
                                                    drain,
                                                    tuning,
                                                )
                                                .await;
                                                let _ = done_tx.send(());
                                            }));
                                        }
                                        Err(err) => {
                                            tracing::error!(
                                                error = %err,
                                                shard = idx,
                                                "failed to register HTTP listener on gateway shard"
                                            );
                                            let _ = done_tx.send(());
                                        }
                                    }
                                }
                                ShardListenerCmd::Https {
                                    listener,
                                    cfg,
                                    deps,
                                    shutdown_rx,
                                    drain,
                                    tuning,
                                    done_tx,
                                } => {
                                    #[cfg(unix)]
                                    {
                                        let bal = Arc::clone(&shard_balancer);
                                        let sem = Arc::clone(&tls_sem);
                                        local_tasks.push(tokio::spawn(async move {
                                            serve_tls_or_https_std_listener_balanced(
                                                listener,
                                                cfg,
                                                deps,
                                                shutdown_rx,
                                                drain,
                                                tuning,
                                                idx,
                                                bal,
                                                sem,
                                            )
                                            .await;
                                            let _ = done_tx.send(());
                                        }));
                                    }
                                    #[cfg(not(unix))]
                                    match TcpListener::from_std(listener) {
                                        Ok(listener) => {
                                            local_tasks.push(tokio::spawn(async move {
                                                serve_tls_or_https_listener_with_tuning(
                                                    listener,
                                                    cfg,
                                                    deps,
                                                    shutdown_rx,
                                                    drain,
                                                    tuning,
                                                )
                                                .await;
                                                let _ = done_tx.send(());
                                            }));
                                        }
                                        Err(err) => {
                                            tracing::error!(
                                                error = %err,
                                                shard = idx,
                                                "failed to register HTTPS listener on gateway shard"
                                            );
                                            let _ = done_tx.send(());
                                        }
                                    }
                                }
                                ShardListenerCmd::Tcp {
                                    listener,
                                    cfg,
                                    deps,
                                    shutdown_rx,
                                    drain,
                                    tuning,
                                    done_tx,
                                } => match TcpListener::from_std(listener) {
                                    Ok(listener) => {
                                        local_tasks.push(tokio::spawn(async move {
                                            serve_tcp_listener_with_tuning(
                                                listener,
                                                cfg,
                                                deps,
                                                shutdown_rx,
                                                drain,
                                                tuning,
                                            )
                                            .await;
                                            let _ = done_tx.send(());
                                        }));
                                    }
                                    Err(err) => {
                                        tracing::error!(
                                            error = %err,
                                            shard = idx,
                                            "failed to register TCP listener on gateway shard"
                                        );
                                        let _ = done_tx.send(());
                                    }
                                },
                                ShardListenerCmd::H3 {
                                    socket,
                                    scoped_router,
                                    pqc_strict,
                                    h3_options,
                                    alpn_protocols,
                                    pipeline,
                                    shutdown_rx,
                                    drain,
                                    handoff_rx: h3_rx,
                                    init_tx,
                                    done_tx,
                                } => {
                                    let fast_ok = pipeline.is_direct_h2_fast_eligible();
                                    let max_win = h3_options.max_window_bytes;
                                    match bind_h3_optimal_with_router(
                                        socket,
                                        scoped_router,
                                        pqc_strict,
                                        h3_options,
                                        &alpn_protocols,
                                        fast_ok,
                                    ) {
                                        Ok(endpoint) => {
                                            let _ = init_tx.send(Ok(()));
                                            let bal = h3_rx
                                                .map(|hrx| (idx, Arc::clone(&shard_h3_balancer), hrx));
                                            local_tasks.push(tokio::spawn(async move {
                                                serve_h3_optimal_endpoint_balanced(
                                                    endpoint,
                                                    pipeline,
                                                    shutdown_rx,
                                                    drain,
                                                    bal,
                                                    max_win,
                                                )
                                                .await;
                                                let _ = done_tx.send(());
                                            }));
                                        }
                                        Err(err) => {
                                            let _ = init_tx.send(Err(L4Error::from(err)));
                                            let _ = done_tx.send(());
                                        }
                                    }
                                },
                                ShardListenerCmd::Udp {
                                    socket,
                                    declared_port,
                                    routes,
                                    upstreams,
                                    shutdown_rx,
                                    done_tx,
                                } => match UdpSocket::from_std(socket) {
                                    Ok(udp_sock) => {
                                        let udp_sock = Arc::new(udp_sock);
                                        local_tasks.push(tokio::spawn(async move {
                                            serve_udp_listener(
                                                udp_sock,
                                                declared_port,
                                                routes,
                                                upstreams,
                                                shutdown_rx,
                                            )
                                            .await;
                                            let _ = done_tx.send(());
                                        }));
                                    }
                                    Err(err) => {
                                        tracing::error!(
                                            error = %err,
                                            shard = idx,
                                            "failed to register UDP listener on gateway shard"
                                        );
                                        let _ = done_tx.send(());
                                    }
                                },
                            }
                        }
                        let _ = gc_stop_tx.send(true);
                        let _ = gc_task.await;
                        let _ = handoff_task.await;
                        for task in local_tasks {
                            let _ = task.await;
                        }
                        drop(shard_balancer);
                        drop(shard_h3_balancer);
                        nozdormu_edge_upstream::clear_thread_local_h1_pool();
                        nozdormu_edge_proxy::clear_thread_local_h1_scratch();
                    });
                })
                .map_err(|source| L4Error::Bind {
                    addr: SocketAddr::from(([0, 0, 0, 0], 0)),
                    source,
                })?;
            senders.push(tx);
            threads.push(handle);
        }
        Ok(Self {
            senders,
            h3_balancer,
            h3_receivers: Mutex::new(Some(h3_receivers)),
            threads,
        })
    }
}

struct ActiveListener {
    declared_bind: String,
    declared_port: u16,
    protocol: ListenerProtocol,
    bound_addr: SocketAddr,
    runtime_cfg: Arc<ArcSwap<ListenerRuntimeConfig>>,
    scoped_router: Arc<SniCertRouter>,
    uses_scoped_router: bool,
    cert_ids: Vec<CertId>,
    alpn_protocols: Vec<String>,
    client_mtls: ClientMtlsSpec,
    pqc_strict: bool,
    server_config: Option<Arc<rustls::ServerConfig>>,
    shutdown_tx: watch::Sender<bool>,
    tasks: Vec<ListenerTaskHandle>,
}

/// Manages the lifecycle of all dynamic L4/L7 listeners driven by [`GatewaySnapshot`].
pub struct ListenerManager {
    deps: L4ListenerDeps,
    reuse_port: bool,
    shards: usize,
    drain: ServerDrainConfig,
    h3_options: H3TransportOptions,
    ingress_tuning: IngressTransportTuning,
    shard_pool: Mutex<Option<DedicatedShardPool>>,
    active: Mutex<HashMap<ListenerId, ActiveListener>>,
}

impl std::fmt::Debug for ListenerManager {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ListenerManager")
            .field("reuse_port", &self.reuse_port)
            .field("shards", &self.shards)
            .finish_non_exhaustive()
    }
}

impl ListenerManager {
    /// Creates a new [`ListenerManager`] sharing the given pipeline, TLS state, and upstreams.
    #[must_use]
    pub fn new(
        pipeline: Arc<ProxyPipeline>,
        tls_state: Arc<TlsIngressState>,
        upstreams: Arc<UpstreamPoolManager>,
        reuse_port: bool,
        shards: usize,
        drain_timeout: Duration,
    ) -> Self {
        Self {
            deps: L4ListenerDeps {
                pipeline,
                tls_state,
                upstreams,
                l4_routes: Arc::new(ArcSwap::from_pointee(L4RouteTable::new())),
            },
            reuse_port,
            shards: shards.max(1),
            drain: ServerDrainConfig {
                drain_timeout: drain_timeout.max(Duration::from_secs(1)),
            },
            h3_options: H3TransportOptions::default(),
            ingress_tuning: IngressTransportTuning::default(),
            shard_pool: Mutex::new(None),
            active: Mutex::new(HashMap::new()),
        }
    }

    /// Overrides the QUIC congestion control and window options for dynamic H3 listeners.
    #[must_use]
    pub const fn with_h3_options(mut self, options: H3TransportOptions) -> Self {
        self.h3_options = options;
        self
    }

    /// Overrides TCP (`TCP_NOTSENT_LOWAT`, optional `TCP_CONGESTION`) and HTTP/2 flow-control
    /// window tuning for dynamic HTTP/HTTPS/TCP listeners.
    #[must_use]
    pub fn with_ingress_tuning(mut self, tuning: IngressTransportTuning) -> Self {
        self.ingress_tuning = tuning;
        self
    }

    /// Reconciles active listeners and L4 routes against `snapshot`.
    ///
    /// - Existing listeners with identical `(ListenerId, bind_addr, port, protocol)` hot-swap
    ///   their [`ListenerRuntimeConfig`] in place without dropping active connections.
    /// - New listeners bind fresh sockets (`SO_REUSEPORT` when enabled).
    /// - Removed listeners are gracefully drained.
    ///
    /// # Errors
    ///
    /// Returns [`L4Error`] if route ACLs, bind addresses, or socket bindings fail.
    #[allow(clippy::too_many_lines)]
    pub async fn reconcile(
        &self,
        snapshot: &GatewaySnapshot,
    ) -> Result<ListenerReconcileStats, L4Error> {
        let l4_table = L4RouteTable::compile(&snapshot.l4_routes)?;
        self.deps.l4_routes.store(Arc::new(l4_table));

        let mut stats = ListenerReconcileStats::default();
        let mut guard = self.active.lock().await;

        // Group listeners sharing the same bind socket `(bind_addr, port, transport_kind)` so
        // multiple Gateway listeners on one port (e.g. SNI-muxed HTTPS on `:443`) bind once.
        let desired_groups = merge_listener_groups(&snapshot.listeners);
        let desired_ids: HashSet<ListenerId> =
            desired_groups.iter().map(|s| s.id.clone()).collect();

        // Collect removed listeners first so we release bind ports promptly on rebind.
        let mut removed_handles = Vec::new();
        let mut remove_keys = Vec::new();
        for (id, entry) in guard.iter() {
            if !desired_ids.contains(id) {
                remove_keys.push(id.clone());
            } else if let Some(spec) = desired_groups.iter().find(|s| &s.id == id)
                && (spec.bind_addr != entry.declared_bind
                    || spec.port != entry.declared_port
                    || spec.protocol != entry.protocol
                    || (spec.protocol == ListenerProtocol::Http
                        && spec.proxy_protocol != entry.runtime_cfg.load().proxy_protocol))
            {
                remove_keys.push(id.clone());
            }
        }
        for id in remove_keys {
            if let Some(entry) = guard.remove(&id) {
                let _ = entry.shutdown_tx.send(true);
                removed_handles.extend(entry.tasks);
                stats.removed += 1;
            }
        }

        // Start new listeners and hot-swap unchanged ones.
        let mut h3_port: Option<u16> = None;
        for spec in &desired_groups {
            let is_tls_listener = matches!(
                spec.protocol,
                ListenerProtocol::Https | ListenerProtocol::Tls | ListenerProtocol::H3
            );
            let want_scoped = is_tls_listener && !spec.cert_ids.is_empty();
            if let Some(existing) = guard.get_mut(&spec.id) {
                if want_scoped && existing.uses_scoped_router {
                    let table =
                        CertRoutingTable::from_gateway_scoped(snapshot, Some(&spec.cert_ids))
                            .map_err(|e| L4Error::Bind {
                                addr: existing.bound_addr,
                                source: std::io::Error::other(e.to_string()),
                            })?;
                    existing.scoped_router.reload(table);
                    existing.cert_ids.clone_from(&spec.cert_ids);
                }
                let need_cfg_rebuild = is_tls_listener
                    && (existing.uses_scoped_router != want_scoped
                        || existing.pqc_strict != spec.pqc_strict
                        || existing.alpn_protocols != spec.alpn_protocols
                        || existing.client_mtls != spec.client_mtls);
                let server_config = if matches!(
                    spec.protocol,
                    ListenerProtocol::Https | ListenerProtocol::Tls
                ) {
                    if need_cfg_rebuild || existing.server_config.is_none() {
                        let sc = self
                            .deps
                            .tls_state
                            .build_scoped_server_config(
                                Arc::clone(&existing.scoped_router),
                                spec.pqc_strict,
                                &spec.client_mtls,
                                &spec.alpn_protocols,
                            )
                            .map_err(|e| L4Error::Bind {
                                addr: existing.bound_addr,
                                source: std::io::Error::other(e.to_string()),
                            })?;
                        existing.server_config = Some(Arc::clone(&sc));
                        existing.alpn_protocols.clone_from(&spec.alpn_protocols);
                        existing.client_mtls = spec.client_mtls.clone();
                        existing.pqc_strict = spec.pqc_strict;
                        Some(sc)
                    } else {
                        existing.server_config.clone()
                    }
                } else {
                    None
                };
                let rt_cfg = build_runtime_config(
                    spec,
                    is_tls_listener.then(|| Arc::clone(&existing.scoped_router)),
                    server_config,
                )?;
                existing.runtime_cfg.store(Arc::new(rt_cfg));
                if spec.protocol == ListenerProtocol::H3 && h3_port.is_none() {
                    h3_port = Some(existing.bound_addr.port());
                }
                stats.updated += 1;
                continue;
            }
            let scoped_router = if want_scoped {
                let table = CertRoutingTable::from_gateway_scoped(snapshot, Some(&spec.cert_ids))
                    .map_err(|e| L4Error::Bind {
                    addr: SocketAddr::from(([0, 0, 0, 0], spec.port)),
                    source: std::io::Error::other(e.to_string()),
                })?;
                Arc::new(SniCertRouter::with_table(table))
            } else {
                Arc::clone(self.deps.tls_state.sni_router())
            };
            let server_config = if matches!(
                spec.protocol,
                ListenerProtocol::Https | ListenerProtocol::Tls
            ) {
                Some(
                    self.deps
                        .tls_state
                        .build_scoped_server_config(
                            Arc::clone(&scoped_router),
                            spec.pqc_strict,
                            &spec.client_mtls,
                            &spec.alpn_protocols,
                        )
                        .map_err(|e| L4Error::Bind {
                            addr: SocketAddr::from(([0, 0, 0, 0], spec.port)),
                            source: std::io::Error::other(e.to_string()),
                        })?,
                )
            } else {
                None
            };
            let rt_cfg = build_runtime_config(
                spec,
                is_tls_listener.then(|| Arc::clone(&scoped_router)),
                server_config.clone(),
            )?;
            let active = self
                .spawn_listener(spec, rt_cfg, scoped_router, want_scoped, server_config)
                .await?;
            if spec.protocol == ListenerProtocol::H3 && h3_port.is_none() {
                h3_port = Some(active.bound_addr.port());
            }
            guard.insert(spec.id.clone(), active);
            stats.added += 1;
        }
        drop(guard);

        self.deps.pipeline.set_h3_alt_svc_port(h3_port);
        if !removed_handles.is_empty() {
            tokio::spawn(async move {
                for task in removed_handles {
                    task.join().await;
                }
            });
        }

        Ok(stats)
    }

    /// Returns all currently bound listener identities, protocols, and actual socket addresses.
    pub async fn bound_listeners(&self) -> Vec<(ListenerId, ListenerProtocol, SocketAddr)> {
        self.active
            .lock()
            .await
            .iter()
            .map(|(id, entry)| (id.clone(), entry.protocol, entry.bound_addr))
            .collect()
    }

    #[doc = "Return bound plain HTTP addresses and TLS probe endpoints."]
    pub async fn http_endpoints(&self) -> (Vec<SocketAddr>, ServingListeners) {
        let mut http = Vec::new();
        let mut tls = ServingListeners::default();
        for entry in self.active.lock().await.values() {
            match entry.protocol {
                ListenerProtocol::Http => http.push(entry.bound_addr),
                ListenerProtocol::Https => tls.https.push(entry.bound_addr),
                ListenerProtocol::H3 => tls.h3.push(entry.bound_addr),
                _ => {}
            }
        }
        (http, tls)
    }

    /// Signals every active listener to stop accepting and awaits graceful drain completion.
    pub async fn shutdown_all(&self) {
        let drained: Vec<ActiveListener> = {
            let mut guard = self.active.lock().await;
            guard.drain().map(|(_, v)| v).collect()
        };
        for entry in &drained {
            let _ = entry.shutdown_tx.send(true);
        }
        for entry in drained {
            for task in entry.tasks {
                task.join().await;
            }
        }
        let pool = self.shard_pool.lock().await.take();
        if let Some(DedicatedShardPool {
            senders,
            h3_balancer,
            h3_receivers,
            threads,
        }) = pool
        {
            drop(senders);
            drop(h3_receivers);
            drop(h3_balancer);
            let _ = tokio::task::spawn_blocking(move || {
                for handle in threads {
                    let _ = handle.join();
                }
            })
            .await;
        }
    }

    async fn ensure_shard_senders(
        &self,
    ) -> Result<Option<Vec<mpsc::UnboundedSender<ShardListenerCmd>>>, L4Error> {
        if !(self.reuse_port && self.shards > 1) {
            return Ok(None);
        }
        let mut guard = self.shard_pool.lock().await;
        if guard.is_none() {
            *guard = Some(DedicatedShardPool::spawn(self.shards)?);
        }
        Ok(guard.as_ref().map(|p| p.senders.clone()))
    }

    async fn take_h3_receivers(&self) -> Option<Vec<mpsc::UnboundedReceiver<HandedOffH3Initial>>> {
        let guard = self.shard_pool.lock().await;
        let pool = guard.as_ref()?;
        pool.h3_receivers.lock().await.take()
    }

    #[allow(clippy::too_many_lines)]
    async fn spawn_listener(
        &self,
        spec: &ListenerSpec,
        rt_cfg: ListenerRuntimeConfig,
        scoped_router: Arc<SniCertRouter>,
        uses_scoped_router: bool,
        server_config: Option<Arc<rustls::ServerConfig>>,
    ) -> Result<ActiveListener, L4Error> {
        let ip: IpAddr = spec
            .bind_addr
            .trim()
            .parse()
            .map_err(|err| L4Error::InvalidBindAddr {
                bind_addr: spec.bind_addr.clone(),
                port: spec.port,
                reason: format!("{err}"),
            })?;
        let target_addr = SocketAddr::new(ip, spec.port);
        let (shutdown_tx, shutdown_rx) = watch::channel(false);
        let runtime_cfg = Arc::new(ArcSwap::from_pointee(rt_cfg));
        let mut tasks = Vec::new();
        let bound_addr;
        let shard_senders = self.ensure_shard_senders().await?;

        match spec.protocol {
            ListenerProtocol::Http
            | ListenerProtocol::Https
            | ListenerProtocol::Tls
            | ListenerProtocol::Tcp => {
                let primary = bind_std_tcp(target_addr, self.reuse_port)?;
                bound_addr = primary.local_addr().map_err(|source| L4Error::Bind {
                    addr: target_addr,
                    source,
                })?;
                let mut listeners = Vec::with_capacity(self.shards);
                listeners.push(primary);
                if self.reuse_port && self.shards > 1 {
                    for _ in 1..self.shards {
                        listeners.push(bind_std_tcp(bound_addr, true)?);
                    }
                }
                let proto = spec.protocol;
                if let Some(senders) = shard_senders {
                    for (std_listener, sender) in listeners.into_iter().zip(senders.iter()) {
                        let (done_tx, done_rx) = oneshot::channel();
                        let cfg = Arc::clone(&runtime_cfg);
                        let deps = self.deps.clone();
                        let rx = shutdown_rx.clone();
                        let drain = self.drain;
                        let tuning = self.ingress_tuning.clone();
                        let cmd = match proto {
                            ListenerProtocol::Http => ShardListenerCmd::Http {
                                listener: std_listener,
                                cfg,
                                deps,
                                shutdown_rx: rx,
                                drain,
                                tuning,
                                done_tx,
                            },
                            ListenerProtocol::Https | ListenerProtocol::Tls => {
                                ShardListenerCmd::Https {
                                    listener: std_listener,
                                    cfg,
                                    deps,
                                    shutdown_rx: rx,
                                    drain,
                                    tuning,
                                    done_tx,
                                }
                            }
                            ListenerProtocol::Tcp => ShardListenerCmd::Tcp {
                                listener: std_listener,
                                cfg,
                                deps,
                                shutdown_rx: rx,
                                drain,
                                tuning,
                                done_tx,
                            },
                            ListenerProtocol::H3 | ListenerProtocol::Udp => continue,
                        };
                        if sender.send(cmd).is_err() {
                            return Err(L4Error::Bind {
                                addr: bound_addr,
                                source: std::io::Error::new(
                                    std::io::ErrorKind::BrokenPipe,
                                    "dedicated gateway IO shard stopped",
                                ),
                            });
                        }
                        tasks.push(ListenerTaskHandle::ShardDone(done_rx));
                    }
                } else {
                    for std_listener in listeners {
                        let listener = TcpListener::from_std(std_listener).map_err(|source| {
                            L4Error::Bind {
                                addr: bound_addr,
                                source,
                            }
                        })?;
                        let cfg = Arc::clone(&runtime_cfg);
                        let deps = self.deps.clone();
                        let rx = shutdown_rx.clone();
                        let drain = self.drain;
                        let tuning = self.ingress_tuning.clone();
                        tasks.push(ListenerTaskHandle::Local(tokio::spawn(async move {
                            match proto {
                                ListenerProtocol::Http => {
                                    serve_http_gateway_listener_with_tuning(
                                        listener, cfg, deps, rx, drain, tuning,
                                    )
                                    .await;
                                }
                                ListenerProtocol::Https | ListenerProtocol::Tls => {
                                    serve_tls_or_https_listener_with_tuning(
                                        listener, cfg, deps, rx, drain, tuning,
                                    )
                                    .await;
                                }
                                ListenerProtocol::Tcp => {
                                    serve_tcp_listener_with_tuning(
                                        listener, cfg, deps, rx, drain, tuning,
                                    )
                                    .await;
                                }
                                ListenerProtocol::H3 | ListenerProtocol::Udp => {}
                            }
                        })));
                    }
                }
            }
            ListenerProtocol::H3 => {
                let primary = bind_std_udp_with_buf(
                    target_addr,
                    self.reuse_port,
                    Some(self.h3_options.max_window_bytes),
                )?;
                bound_addr = primary.local_addr().map_err(|source| L4Error::Bind {
                    addr: target_addr,
                    source,
                })?;
                let mut sockets = Vec::with_capacity(self.shards);
                sockets.push(primary);
                if self.reuse_port && self.shards > 1 {
                    for _ in 1..self.shards {
                        sockets.push(bind_std_udp_with_buf(
                            bound_addr,
                            true,
                            Some(self.h3_options.max_window_bytes),
                        )?);
                    }
                }
                if let Some(senders) = shard_senders {
                    let mut h3_rxs: Vec<Option<mpsc::UnboundedReceiver<HandedOffH3Initial>>> =
                        self.take_h3_receivers().await.map_or_else(
                            || (0..senders.len()).map(|_| None).collect(),
                            |v| v.into_iter().map(Some).collect(),
                        );
                    for ((socket, sender), hrx) in sockets
                        .into_iter()
                        .zip(senders.iter())
                        .zip(h3_rxs.drain(..))
                    {
                        let (init_tx, init_rx) = std::sync::mpsc::sync_channel(1);
                        let (done_tx, done_rx) = oneshot::channel();
                        let cmd = ShardListenerCmd::H3 {
                            socket,
                            scoped_router: Arc::clone(&scoped_router),
                            pqc_strict: spec.pqc_strict,
                            h3_options: self.h3_options,
                            alpn_protocols: spec.alpn_protocols.clone(),
                            pipeline: Arc::clone(&self.deps.pipeline),
                            shutdown_rx: shutdown_rx.clone(),
                            drain: self.drain,
                            handoff_rx: hrx,
                            init_tx,
                            done_tx,
                        };
                        if sender.send(cmd).is_err() {
                            return Err(L4Error::Bind {
                                addr: bound_addr,
                                source: std::io::Error::new(
                                    std::io::ErrorKind::BrokenPipe,
                                    "dedicated gateway IO shard stopped",
                                ),
                            });
                        }
                        match init_rx.recv() {
                            Ok(Ok(())) => {}
                            Ok(Err(err)) => return Err(err),
                            Err(_) => {
                                return Err(L4Error::Bind {
                                    addr: bound_addr,
                                    source: std::io::Error::new(
                                        std::io::ErrorKind::BrokenPipe,
                                        "gateway IO shard exited during H3 endpoint bind",
                                    ),
                                });
                            }
                        }
                        tasks.push(ListenerTaskHandle::ShardDone(done_rx));
                    }
                } else {
                    for socket in sockets {
                        let endpoint = bind_h3_optimal_with_router(
                            socket,
                            Arc::clone(&scoped_router),
                            spec.pqc_strict,
                            self.h3_options,
                            &spec.alpn_protocols,
                            self.deps.pipeline.is_direct_h2_fast_eligible(),
                        )?;
                        let pipeline = Arc::clone(&self.deps.pipeline);
                        let rx = shutdown_rx.clone();
                        let drain = self.drain;
                        tasks.push(ListenerTaskHandle::Local(tokio::spawn(async move {
                            serve_h3_optimal_endpoint(endpoint, pipeline, rx, drain).await;
                        })));
                    }
                }
            }
            ListenerProtocol::Udp => {
                let primary = bind_std_udp(target_addr, self.reuse_port)?;
                bound_addr = primary.local_addr().map_err(|source| L4Error::Bind {
                    addr: target_addr,
                    source,
                })?;
                let mut sockets = Vec::with_capacity(self.shards);
                sockets.push(primary);
                if self.reuse_port && self.shards > 1 {
                    for _ in 1..self.shards {
                        sockets.push(bind_std_udp(bound_addr, true)?);
                    }
                }
                if let Some(senders) = shard_senders {
                    for (std_sock, sender) in sockets.into_iter().zip(senders.iter()) {
                        let (done_tx, done_rx) = oneshot::channel();
                        let cmd = ShardListenerCmd::Udp {
                            socket: std_sock,
                            declared_port: spec.port,
                            routes: Arc::clone(&self.deps.l4_routes),
                            upstreams: Arc::clone(&self.deps.upstreams),
                            shutdown_rx: shutdown_rx.clone(),
                            done_tx,
                        };
                        if sender.send(cmd).is_err() {
                            return Err(L4Error::Bind {
                                addr: bound_addr,
                                source: std::io::Error::new(
                                    std::io::ErrorKind::BrokenPipe,
                                    "dedicated gateway IO shard stopped",
                                ),
                            });
                        }
                        tasks.push(ListenerTaskHandle::ShardDone(done_rx));
                    }
                } else {
                    for std_sock in sockets {
                        let udp_sock =
                            Arc::new(UdpSocket::from_std(std_sock).map_err(|source| {
                                L4Error::Bind {
                                    addr: bound_addr,
                                    source,
                                }
                            })?);
                        let routes = Arc::clone(&self.deps.l4_routes);
                        let upstreams = Arc::clone(&self.deps.upstreams);
                        let rx = shutdown_rx.clone();
                        let declared_port = spec.port;
                        tasks.push(ListenerTaskHandle::Local(tokio::spawn(async move {
                            serve_udp_listener(udp_sock, declared_port, routes, upstreams, rx)
                                .await;
                        })));
                    }
                }
            }
        }

        Ok(ActiveListener {
            declared_bind: spec.bind_addr.clone(),
            declared_port: spec.port,
            protocol: spec.protocol,
            bound_addr,
            runtime_cfg,
            scoped_router,
            uses_scoped_router,
            cert_ids: spec.cert_ids.clone(),
            alpn_protocols: spec.alpn_protocols.clone(),
            client_mtls: spec.client_mtls.clone(),
            pqc_strict: spec.pqc_strict,
            server_config,
            shutdown_tx,
            tasks,
        })
    }
}

fn transport_kind(proto: ListenerProtocol) -> u8 {
    match proto {
        ListenerProtocol::Http
        | ListenerProtocol::Https
        | ListenerProtocol::Tls
        | ListenerProtocol::Tcp => 0,
        ListenerProtocol::H3 => 1,
        ListenerProtocol::Udp => 2,
    }
}

fn merge_listener_groups(listeners: &[ListenerSpec]) -> Vec<ListenerSpec> {
    let mut out: Vec<ListenerSpec> = Vec::with_capacity(listeners.len());
    let mut by_key: HashMap<(String, u16, u8), usize> = HashMap::new();
    for spec in listeners {
        if spec.port == 0 {
            out.push(spec.clone());
            continue;
        }
        let key = (
            spec.bind_addr.clone(),
            spec.port,
            transport_kind(spec.protocol),
        );
        if let Some(&idx) = by_key.get(&key) {
            let entry = &mut out[idx];
            // Escalate protocol on shared TCP socket: Https > Tls > Http > Tcp.
            match (entry.protocol, spec.protocol) {
                (_, ListenerProtocol::Https) => {
                    entry.protocol = ListenerProtocol::Https;
                    entry.tls_mode = nozdormu_gateway_ir::TlsMode::Terminate;
                }
                (ListenerProtocol::Http | ListenerProtocol::Tcp, ListenerProtocol::Tls) => {
                    entry.protocol = ListenerProtocol::Tls;
                    entry.tls_mode = spec.tls_mode;
                }
                (ListenerProtocol::Tls, ListenerProtocol::Tls)
                    if spec.tls_mode == nozdormu_gateway_ir::TlsMode::Terminate =>
                {
                    entry.tls_mode = nozdormu_gateway_ir::TlsMode::Terminate;
                }
                (ListenerProtocol::Tcp, ListenerProtocol::Http) => {
                    entry.protocol = ListenerProtocol::Http;
                }
                _ => {}
            }
            if spec.pqc_strict {
                entry.pqc_strict = true;
            }
            for cid in &spec.cert_ids {
                if !entry.cert_ids.contains(cid) {
                    entry.cert_ids.push(cid.clone());
                }
            }
            if entry.alpn_protocols.is_empty() && !spec.alpn_protocols.is_empty() {
                entry.alpn_protocols.clone_from(&spec.alpn_protocols);
            }
            if spec.proxy_protocol {
                entry.proxy_protocol = true;
                for cidr in &spec.trusted_proxy_cidrs {
                    if !entry.trusted_proxy_cidrs.contains(cidr) {
                        entry.trusted_proxy_cidrs.push(cidr.clone());
                    }
                }
            }
        } else {
            let idx = out.len();
            by_key.insert(key, idx);
            out.push(spec.clone());
        }
    }
    out
}

fn build_runtime_config(
    spec: &ListenerSpec,
    sni_router: Option<Arc<SniCertRouter>>,
    server_config: Option<Arc<rustls::ServerConfig>>,
) -> Result<ListenerRuntimeConfig, L4Error> {
    let trusted_proxies = compile_trusted_proxy_acl(&spec.trusted_proxy_cidrs)?;
    Ok(ListenerRuntimeConfig {
        declared_port: spec.port,
        tls_mode: spec.tls_mode,
        pqc_strict: spec.pqc_strict,
        client_mtls: spec.client_mtls.clone(),
        proxy_protocol: spec.proxy_protocol,
        trusted_proxies,
        sni_router,
        server_config,
    })
}

fn bind_std_tcp(addr: SocketAddr, reuse_port: bool) -> Result<std::net::TcpListener, L4Error> {
    let map_err = |source| L4Error::Bind { addr, source };
    let socket = Socket::new(Domain::for_address(addr), Type::STREAM, Some(Protocol::TCP))
        .map_err(map_err)?;
    if addr.is_ipv6() && addr.ip().is_unspecified() {
        let _ = socket.set_only_v6(false);
    }
    socket.set_reuse_address(true).map_err(map_err)?;
    #[cfg(unix)]
    if reuse_port {
        socket.set_reuse_port(true).map_err(map_err)?;
    }
    #[cfg(not(unix))]
    let _ = reuse_port;
    socket.set_nonblocking(true).map_err(map_err)?;
    socket.bind(&SockAddr::from(addr)).map_err(map_err)?;
    socket.listen(4096).map_err(map_err)?;
    Ok(socket.into())
}

fn bind_std_udp(addr: SocketAddr, reuse_port: bool) -> Result<std::net::UdpSocket, L4Error> {
    bind_std_udp_with_buf(addr, reuse_port, None)
}

fn bind_std_udp_with_buf(
    addr: SocketAddr,
    reuse_port: bool,
    max_window_bytes: Option<u64>,
) -> Result<std::net::UdpSocket, L4Error> {
    let map_err = |source| L4Error::Bind { addr, source };
    let socket = Socket::new(Domain::for_address(addr), Type::DGRAM, Some(Protocol::UDP))
        .map_err(map_err)?;
    if addr.is_ipv6() && addr.ip().is_unspecified() {
        let _ = socket.set_only_v6(false);
    }
    socket.set_reuse_address(true).map_err(map_err)?;
    #[cfg(unix)]
    if reuse_port {
        socket.set_reuse_port(true).map_err(map_err)?;
    }
    #[cfg(not(unix))]
    let _ = reuse_port;
    if let Some(max_win) = max_window_bytes {
        tune_udp_socket_buffers(&socket, max_win);
    }
    socket.set_nonblocking(true).map_err(map_err)?;
    socket.bind(&SockAddr::from(addr)).map_err(map_err)?;
    Ok(socket.into())
}
