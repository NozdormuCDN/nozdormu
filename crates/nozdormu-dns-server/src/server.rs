//! Multi-protocol [`DnsServer`] orchestrator and [`DnsServerHandle`] with graceful drain.

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use nozdormu_dns_gslb::AuthoritativeEngine;
use tokio::net::TcpListener;
use tokio::sync::{Semaphore, watch};
use tokio::task::JoinHandle;
use tokio_rustls::TlsAcceptor;

use crate::admin::{HealthzProtocols, spawn_admin_listener};
use crate::config::DnsServerConfig;
use crate::cookie::DnsCookieEngine;
use crate::diag::{DiagnosticTracker, ObservabilityConfig};
use crate::doh::spawn_doh_listener;
use crate::dot::spawn_dot_listener;
use crate::drain::DrainTracker;
use crate::error::ServerError;
use crate::forward::UpstreamForwarder;
use crate::metrics::ServerMetrics;
use crate::rrl::ShardedRrlLimiter;
use crate::stream::bind_reuseport_tcp;
use crate::tcp::spawn_tcp_listener;
use crate::tls::{HotReloadableCertResolver, build_server_tls_config};
use crate::udp::{bind_udp_workers, spawn_udp_worker};

/// Outcome of [`DnsServerHandle::shutdown_and_drain`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DrainReport {
    /// `true` if all listeners and in-flight requests finished within the drain timeout.
    pub clean: bool,
    /// Number of in-flight connections remaining when the drain timeout elapsed (`0` if clean).
    pub remaining_connections: usize,
}

/// Multi-protocol authoritative DNS server hosting `UDP`, `TCP`, `PQC` `DoT`, `PQC` `DoH`, and
/// the `/metrics` + `/healthz` admin endpoint.
#[derive(Debug)]
pub struct DnsServer {
    engine: Arc<AuthoritativeEngine>,
    config: DnsServerConfig,
}

impl DnsServer {
    /// Creates a new [`DnsServer`] backed by `engine` and configured with `config`.
    #[must_use]
    pub fn new(engine: Arc<AuthoritativeEngine>, config: DnsServerConfig) -> Self {
        Self { engine, config }
    }

    /// Validates configuration, binds all configured listeners, and starts serving traffic.
    ///
    /// Returns a [`DnsServerHandle`] exposing all real bound socket addresses (`:0` ports resolved),
    /// runtime metrics, live `TLS` certificate reloader, and graceful drain control.
    ///
    /// # Errors
    ///
    /// Returns [`ServerError`] if configuration validation, `TLS` key/certificate loading, or
    /// any socket bind fails.
    #[allow(clippy::similar_names, clippy::too_many_lines)]
    pub async fn start(self) -> Result<DnsServerHandle, ServerError> {
        self.config.validate()?;

        let diagnostics = Arc::new(DiagnosticTracker::new(&self.config.observability));
        let metrics = Arc::new(ServerMetrics::with_diagnostics(Arc::clone(&diagnostics)));
        let rrl = Arc::new(ShardedRrlLimiter::new(self.config.rrl));
        let cookies = Arc::new(DnsCookieEngine::new(self.config.cookies));
        let forwarder = if self.config.forward.enabled {
            Some(Arc::new(
                UpstreamForwarder::new(&self.config.forward)?
                    .with_diagnostics(Arc::clone(&diagnostics)),
            ))
        } else {
            None
        };
        let k8s_metrics_provider = self.config.k8s_metrics_provider.clone();
        let readiness_gate = self.config.readiness_gate.clone();
        let drain = DrainTracker::new();
        let (shutdown_tx, shutdown_rx) = watch::channel(false);

        let tls_resolver = if let Some(resolver) = self.config.tls_resolver.clone() {
            Some(resolver)
        } else if !self.config.dot_addrs.is_empty() || !self.config.doh_addrs.is_empty() {
            let resolver = HotReloadableCertResolver::new(
                &self.config.tls_identities,
                self.config.pqc_strict,
            )?
            .with_metrics(Arc::clone(&metrics));
            Some(Arc::new(resolver))
        } else {
            None
        };

        let dot_acceptor = if !self.config.dot_addrs.is_empty()
            && let Some(resolver) = &tls_resolver
        {
            let tls_cfg = build_server_tls_config(
                self.config.pqc_strict,
                Arc::clone(resolver),
                vec![b"dot".to_vec()],
            )?;
            Some(TlsAcceptor::from(tls_cfg))
        } else {
            None
        };

        let doh_acceptor = if !self.config.doh_addrs.is_empty()
            && let Some(resolver) = &tls_resolver
        {
            let tls_cfg = build_server_tls_config(
                self.config.pqc_strict,
                Arc::clone(resolver),
                vec![b"h2".to_vec(), b"http/1.1".to_vec()],
            )?;
            Some(TlsAcceptor::from(tls_cfg))
        } else {
            None
        };

        // Bind all sockets synchronously before spawning tasks so callers observe immediate errors
        // and final bound ephemeral ports.
        let udp_group = if self.config.udp_addrs.is_empty() {
            None
        } else {
            Some(bind_udp_workers(
                &self.config.udp_addrs,
                self.config.udp_workers,
                self.config.udp_recv_buffer_bytes,
                self.config.udp_send_buffer_bytes,
            )?)
        };

        let mut tcp_listeners = Vec::with_capacity(self.config.tcp_addrs.len());
        let mut tcp_addrs = Vec::with_capacity(self.config.tcp_addrs.len());
        for &addr in &self.config.tcp_addrs {
            let listener = bind_reuseport_tcp(addr)?;
            tcp_addrs.push(listener.local_addr().map_err(|source| ServerError::Io {
                context: "query bound TCP local_addr",
                source,
            })?);
            tcp_listeners.push(listener);
        }

        let mut dot_listeners = Vec::with_capacity(self.config.dot_addrs.len());
        let mut dot_addrs = Vec::with_capacity(self.config.dot_addrs.len());
        for &addr in &self.config.dot_addrs {
            let listener = bind_reuseport_tcp(addr)?;
            dot_addrs.push(listener.local_addr().map_err(|source| ServerError::Io {
                context: "query bound DoT local_addr",
                source,
            })?);
            dot_listeners.push(listener);
        }

        let mut doh_listeners = Vec::with_capacity(self.config.doh_addrs.len());
        let mut doh_addrs = Vec::with_capacity(self.config.doh_addrs.len());
        for &addr in &self.config.doh_addrs {
            let listener = bind_reuseport_tcp(addr)?;
            doh_addrs.push(listener.local_addr().map_err(|source| ServerError::Io {
                context: "query bound DoH local_addr",
                source,
            })?);
            doh_listeners.push(listener);
        }

        let (admin_listener, admin_addr) = match self.config.admin_addr {
            Some(addr) => {
                let listener = TcpListener::bind(addr)
                    .await
                    .map_err(|source| ServerError::Io {
                        context: "bind admin HTTP listener",
                        source,
                    })?;
                let local = listener.local_addr().map_err(|source| ServerError::Io {
                    context: "query bound admin HTTP local_addr",
                    source,
                })?;
                (Some(listener), Some(local))
            }
            None => (None, None),
        };

        let mut tasks: Vec<JoinHandle<()>> = Vec::new();
        if let Some(task) = tls_resolver
            .as_ref()
            .and_then(|r| r.watch_files(shutdown_rx.clone()))
        {
            tasks.push(task);
        }
        let udp_addrs = if let Some(group) = udp_group {
            for worker in group.workers {
                tasks.push(spawn_udp_worker(
                    worker,
                    Arc::clone(&self.engine),
                    forwarder.clone(),
                    Arc::clone(&rrl),
                    Arc::clone(&cookies),
                    Arc::clone(&metrics),
                    shutdown_rx.clone(),
                ));
            }
            group.public_addrs
        } else {
            Vec::new()
        };

        if !tcp_listeners.is_empty() {
            let tcp_sem = Arc::new(Semaphore::new(self.config.max_tcp_connections));
            for listener in tcp_listeners {
                tasks.push(spawn_tcp_listener(
                    listener,
                    Arc::clone(&self.engine),
                    forwarder.clone(),
                    Arc::clone(&metrics),
                    Arc::clone(&tcp_sem),
                    self.config.tcp_idle_timeout,
                    Arc::clone(&drain),
                    shutdown_rx.clone(),
                ));
            }
        }

        if let Some(acceptor) = dot_acceptor {
            let dot_sem = Arc::new(Semaphore::new(self.config.max_dot_connections));
            for listener in dot_listeners {
                tasks.push(spawn_dot_listener(
                    listener,
                    acceptor.clone(),
                    Arc::clone(&self.engine),
                    forwarder.clone(),
                    Arc::clone(&metrics),
                    Arc::clone(&dot_sem),
                    self.config.dot_idle_timeout,
                    Arc::clone(&drain),
                    shutdown_rx.clone(),
                ));
            }
        }

        if let Some(acceptor) = doh_acceptor {
            let doh_sem = Arc::new(Semaphore::new(self.config.max_doh_connections));
            for listener in doh_listeners {
                tasks.push(spawn_doh_listener(
                    listener,
                    acceptor.clone(),
                    Arc::clone(&self.engine),
                    forwarder.clone(),
                    Arc::clone(&metrics),
                    Arc::clone(&doh_sem),
                    self.config.doh_max_body_bytes,
                    self.config.dot_idle_timeout,
                    Arc::clone(&drain),
                    shutdown_rx.clone(),
                ));
            }
        }

        if let Some(listener) = admin_listener {
            let protocols = HealthzProtocols {
                udp: !udp_addrs.is_empty(),
                tcp: !tcp_addrs.is_empty(),
                dot: !dot_addrs.is_empty(),
                doh: !doh_addrs.is_empty(),
            };
            tasks.push(spawn_admin_listener(
                listener,
                Arc::clone(&self.engine),
                Arc::clone(&metrics),
                Arc::clone(&rrl),
                forwarder.clone(),
                Arc::clone(&diagnostics),
                k8s_metrics_provider,
                readiness_gate,
                protocols,
                Arc::clone(&drain),
                shutdown_rx,
            ));
        }

        Ok(DnsServerHandle {
            udp_addrs,
            tcp_addrs,
            dot_addrs,
            doh_addrs,
            admin_addr,
            engine: self.engine,
            rrl,
            metrics,
            forwarder,
            diagnostics,
            tls_resolver,
            drain,
            drain_timeout: self.config.drain_timeout,
            shutdown_tx,
            tasks,
        })
    }
}

/// Running handle for a started [`DnsServer`], exposing bound addresses, live `TLS` reload,
/// metrics, and graceful shutdown/drain.
#[derive(Debug)]
pub struct DnsServerHandle {
    udp_addrs: Vec<SocketAddr>,
    tcp_addrs: Vec<SocketAddr>,
    dot_addrs: Vec<SocketAddr>,
    doh_addrs: Vec<SocketAddr>,
    admin_addr: Option<SocketAddr>,
    engine: Arc<AuthoritativeEngine>,
    rrl: Arc<ShardedRrlLimiter>,
    metrics: Arc<ServerMetrics>,
    forwarder: Option<Arc<UpstreamForwarder>>,
    diagnostics: Arc<DiagnosticTracker>,
    tls_resolver: Option<Arc<HotReloadableCertResolver>>,
    drain: Arc<DrainTracker>,
    drain_timeout: Duration,
    shutdown_tx: watch::Sender<bool>,
    tasks: Vec<JoinHandle<()>>,
}

impl DnsServerHandle {
    /// Returns the actual bound `UDP` socket addresses (resolving any `:0` ephemeral ports).
    #[must_use]
    pub fn udp_addrs(&self) -> &[SocketAddr] {
        &self.udp_addrs
    }

    /// Returns the actual bound `TCP` socket addresses.
    #[must_use]
    pub fn tcp_addrs(&self) -> &[SocketAddr] {
        &self.tcp_addrs
    }

    /// Returns the actual bound `DoT` (`853`) socket addresses.
    #[must_use]
    pub fn dot_addrs(&self) -> &[SocketAddr] {
        &self.dot_addrs
    }

    /// Returns the actual bound `DoH` (`443`) socket addresses.
    #[must_use]
    pub fn doh_addrs(&self) -> &[SocketAddr] {
        &self.doh_addrs
    }

    /// Returns the actual bound admin `HTTP` address (`/metrics` and `/healthz`), if enabled.
    #[must_use]
    pub const fn admin_addr(&self) -> Option<SocketAddr> {
        self.admin_addr
    }

    /// Returns a reference to the backing [`AuthoritativeEngine`].
    #[must_use]
    pub const fn engine(&self) -> &Arc<AuthoritativeEngine> {
        &self.engine
    }

    /// Returns a reference to the shared [`ShardedRrlLimiter`].
    #[must_use]
    pub const fn rrl(&self) -> &Arc<ShardedRrlLimiter> {
        &self.rrl
    }

    /// Returns a reference to the transport [`ServerMetrics`].
    #[must_use]
    pub const fn metrics(&self) -> &Arc<ServerMetrics> {
        &self.metrics
    }

    /// Returns a reference to the shared [`DiagnosticTracker`].
    #[must_use]
    pub const fn diagnostics(&self) -> &Arc<DiagnosticTracker> {
        &self.diagnostics
    }

    /// Hot-reloads observability settings and (when enabled) forwarder upstreams/TTLs in place.
    ///
    /// # Errors
    ///
    /// Returns [`ServerError::Config`] if the updated forwarder configuration is invalid.
    pub fn reload(
        &self,
        forward: &crate::forward::ForwardConfig,
        observability: &ObservabilityConfig,
    ) -> Result<(), ServerError> {
        if let Some(ref fwd) = self.forwarder
            && let Err(err) = fwd.reload(forward)
        {
            self.diagnostics.record_reload_err();
            return Err(err);
        }
        self.diagnostics.update_config(observability);
        self.diagnostics.record_reload_ok();
        Ok(())
    }

    /// Returns the live hot-reloadable `TLS` certificate resolver, if `DoT` or `DoH` is enabled.
    #[must_use]
    pub const fn tls_resolver(&self) -> Option<&Arc<HotReloadableCertResolver>> {
        self.tls_resolver.as_ref()
    }

    /// Returns the current number of active in-flight connections across all listeners.
    #[must_use]
    pub fn active_connections(&self) -> usize {
        self.drain.active_count()
    }

    /// Stops accepting new connections and waits up to `timeout` for all in-flight requests and
    /// connections to drain cleanly.
    pub async fn shutdown_and_drain(mut self, timeout: Duration) -> DrainReport {
        self.drain.mark_draining();
        let _ = self.shutdown_tx.send(true);
        let deadline = tokio::time::Instant::now() + timeout;

        let mut remaining_tasks = std::mem::take(&mut self.tasks);
        let tasks_finished = tokio::time::timeout_at(deadline, async {
            for handle in remaining_tasks.drain(..) {
                let _ = handle.await;
            }
        })
        .await
        .is_ok();

        if !tasks_finished {
            for handle in remaining_tasks {
                handle.abort();
            }
        }

        let remaining_budget = deadline.saturating_duration_since(tokio::time::Instant::now());
        let drained = self.drain.wait_drained(remaining_budget).await;
        let remaining_connections = self.drain.active_count();
        DrainReport {
            clean: tasks_finished && drained && remaining_connections == 0,
            remaining_connections,
        }
    }

    /// Signals shutdown and drains up to the configured default [`DnsServerConfig::drain_timeout`].
    pub async fn shutdown(self) -> DrainReport {
        let timeout = self.drain_timeout;
        self.shutdown_and_drain(timeout).await
    }
}

impl Drop for DnsServerHandle {
    fn drop(&mut self) {
        let _ = self.shutdown_tx.send(true);
    }
}
