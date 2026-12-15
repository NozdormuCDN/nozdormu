//! `DnsRuntime` orchestrating `Standalone` and `Cluster` `nozdormu-dns` instances with
//! `ActiveVipProber`, `DnsAgent`, multi-protocol `DnsServer`, and graceful drain.

use std::net::SocketAddr;
use std::sync::Arc;

use nozdormu_dns_agent::{DnsAgent, DnsAgentHandle};
use nozdormu_dns_geo::GeoEngine;
use nozdormu_dns_gslb::AuthoritativeEngine;
use nozdormu_dns_server::{DnsServer, DnsServerHandle, DrainReport};
use tokio::sync::watch;
use tokio::task::JoinHandle;

use crate::config::{DnsConfig, DnsMode};
use crate::error::DnsError;

/// Running `nozdormu-dns` daemon handle exposing bound addresses, [`AuthoritativeEngine`],
/// [`DnsServerHandle`], optional [`DnsAgentHandle`], and graceful drain shutdown.
#[derive(Debug)]
pub struct DnsDaemonHandle {
    engine: Arc<AuthoritativeEngine>,
    server: DnsServerHandle,
    agent: Option<DnsAgentHandle>,
    prober_shutdown_tx: watch::Sender<bool>,
    prober_task: Option<JoinHandle<()>>,
}

impl DnsDaemonHandle {
    /// Returns a reference to the backing [`AuthoritativeEngine`].
    #[must_use]
    pub const fn engine(&self) -> &Arc<AuthoritativeEngine> {
        &self.engine
    }

    /// Returns a reference to the underlying [`DnsServerHandle`].
    #[must_use]
    pub const fn server_handle(&self) -> &DnsServerHandle {
        &self.server
    }

    /// Returns the cluster [`DnsAgentHandle`] when running in [`DnsMode::Cluster`].
    #[must_use]
    pub const fn agent(&self) -> Option<&DnsAgentHandle> {
        self.agent.as_ref()
    }

    /// Returns the actual bound `UDP` socket addresses.
    #[must_use]
    pub fn udp_addrs(&self) -> &[SocketAddr] {
        self.server.udp_addrs()
    }

    /// Returns the actual bound `TCP` socket addresses.
    #[must_use]
    pub fn tcp_addrs(&self) -> &[SocketAddr] {
        self.server.tcp_addrs()
    }

    /// Returns the actual bound `DoT` socket addresses.
    #[must_use]
    pub fn dot_addrs(&self) -> &[SocketAddr] {
        self.server.dot_addrs()
    }

    /// Returns the actual bound `DoH` socket addresses.
    #[must_use]
    pub fn doh_addrs(&self) -> &[SocketAddr] {
        self.server.doh_addrs()
    }

    /// Returns the actual bound admin `HTTP` socket address (`/metrics` and `/healthz`).
    #[must_use]
    pub const fn admin_addr(&self) -> Option<SocketAddr> {
        self.server.admin_addr()
    }

    /// Stops the active `VIP` prober and `DnsAgent` (if present), then drains and shuts down the
    /// [`DnsServer`].
    pub async fn shutdown(mut self) -> DrainReport {
        let _ = self.prober_shutdown_tx.send(true);
        if let Some(prober_task) = self.prober_task.take() {
            let _ = prober_task.await;
        }
        if let Some(agent) = self.agent.take() {
            agent.shutdown().await;
        }
        self.server.shutdown().await
    }
}

/// Builder and launcher for `Standalone` and `Cluster` `nozdormu-dns` instances.
#[derive(Debug)]
pub struct DnsRuntime;

impl DnsRuntime {
    /// Starts `nozdormu-dns` asynchronously in either [`DnsMode::Standalone`] or
    /// [`DnsMode::Cluster`].
    ///
    /// # Errors
    ///
    /// Returns [`DnsError`] if configuration validation, `MMDB` loading, standalone zone/key
    /// compilation, cluster enrollment / `NOZDNSS1` snapshot recovery, or socket binding fails.
    pub async fn start(config: &DnsConfig) -> Result<DnsDaemonHandle, DnsError> {
        let server_cfg = config.to_server_config()?;
        let geo = Arc::new(if let Some(mmdb_path) = &config.geo.mmdb_path {
            GeoEngine::open_mmdb(mmdb_path)?
        } else {
            GeoEngine::new()
        });

        let engine = match config.mode {
            DnsMode::Standalone => {
                let snapshot = config.build_standalone_snapshot()?;
                Arc::new(AuthoritativeEngine::from_snapshot(geo, snapshot)?)
            }
            DnsMode::Cluster => Arc::new(AuthoritativeEngine::new(geo)),
        };

        let agent = match config.mode {
            DnsMode::Standalone => None,
            DnsMode::Cluster => {
                let cluster_cfg = config.cluster.as_ref().ok_or_else(|| {
                    DnsError::Config("`[cluster]` section is required in cluster mode".to_owned())
                })?;
                let agent_cfg = cluster_cfg.to_agent_config()?;
                Some(DnsAgent::start(agent_cfg, Arc::clone(&engine)).await?)
            }
        };

        let (prober_shutdown_tx, prober_shutdown_rx) = watch::channel(false);
        let prober_task = if config.prober.enabled {
            Some(engine.spawn_vip_prober(config.prober.to_prober_config(), prober_shutdown_rx))
        } else {
            None
        };

        let server = match DnsServer::new(Arc::clone(&engine), server_cfg)
            .start()
            .await
        {
            Ok(srv) => srv,
            Err(err) => {
                let _ = prober_shutdown_tx.send(true);
                if let Some(task) = prober_task {
                    let _ = task.await;
                }
                if let Some(a) = agent {
                    a.shutdown().await;
                }
                return Err(err.into());
            }
        };

        Ok(DnsDaemonHandle {
            engine,
            server,
            agent,
            prober_shutdown_tx,
            prober_task,
        })
    }
}
