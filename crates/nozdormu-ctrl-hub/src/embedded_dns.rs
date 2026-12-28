//! In-process `embedded-dns` authoritative `DNS` / `GSLB` service wired directly into
//! [`WatchHub`] via [`DnsSyncSink`].

use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use nozdormu_dns_geo::GeoEngine;
use nozdormu_dns_gslb::{ActiveVipProberConfig, AuthoritativeEngine};
use nozdormu_dns_server::{
    DnsServer, DnsServerConfig, DnsServerHandle, DrainReport, RrlConfig, ServerError,
    TlsIdentityConfig,
};
use nozdormu_proto::{
    Dns01ChallengeOp, DnsClusterSnapshot, DnsRevisionEvent, GslbHealthSnapshot,
    MeshGslbHealthSnapshotV1, Revision,
};
use tokio::sync::watch;
use tokio::task::JoinHandle;
use tracing::warn;

use crate::error::HubError;
use crate::hub::{DnsSyncSink, WatchHub};

/// Configuration for [`EmbeddedDnsService`].
#[derive(Debug, Clone)]
pub struct EmbeddedDnsServiceConfig {
    /// `UDP` listener socket addresses.
    pub udp_addrs: Vec<SocketAddr>,
    /// Number of `SO_REUSEPORT` `UDP` worker tasks per configured address.
    pub udp_workers: usize,
    /// `TCP` listener socket addresses.
    pub tcp_addrs: Vec<SocketAddr>,
    /// `DoT` (`TLS`) listener socket addresses.
    pub dot_addrs: Vec<SocketAddr>,
    /// `DoH` (`HTTPS` `/dns-query`) listener socket addresses.
    pub doh_addrs: Vec<SocketAddr>,
    /// Optional plaintext `HTTP` admin listener (`/metrics` and `/healthz`).
    pub admin_addr: Option<SocketAddr>,
    /// Server `TLS` identities for `DoT` and `DoH` listeners.
    pub tls_identities: Vec<TlsIdentityConfig>,
    /// Restrict `DoT` and `DoH` `TLS 1.3` key exchange strictly to `ML-KEM` groups.
    pub pqc_strict: bool,
    /// Optional path to a `MaxMind` `.mmdb` v2 database file.
    pub mmdb_path: Option<PathBuf>,
    /// `UDP` Response Rate Limiting (`RRL`) settings.
    pub rrl: RrlConfig,
    /// Graceful drain timeout used on shutdown.
    pub drain_timeout: Duration,
    /// Enables the background active `VIP` prober.
    pub prober_enabled: bool,
}

impl Default for EmbeddedDnsServiceConfig {
    fn default() -> Self {
        Self {
            udp_addrs: Vec::new(),
            udp_workers: 1,
            tcp_addrs: Vec::new(),
            dot_addrs: Vec::new(),
            doh_addrs: Vec::new(),
            admin_addr: None,
            tls_identities: Vec::new(),
            pqc_strict: false,
            mmdb_path: None,
            rrl: RrlConfig::default(),
            drain_timeout: Duration::from_secs(5),
            prober_enabled: true,
        }
    }
}

impl EmbeddedDnsServiceConfig {
    /// Appends a `TLS` server identity loaded from `PEM` files on disk.
    pub fn push_tls_files(&mut self, cert_path: PathBuf, key_path: PathBuf) {
        self.tls_identities
            .push(TlsIdentityConfig::from_files(cert_path, key_path));
    }

    /// Appends an in-memory `PEM` `TLS` server identity.
    pub fn push_tls_pem(&mut self, cert_chain_pem: String, key_pem: nozdormu_proto::SecretText) {
        self.tls_identities
            .push(TlsIdentityConfig::from_secret_pem(cert_chain_pem, key_pem));
    }

    /// Configures `UDP` Response Rate Limiting (`RRL`) parameters from plain values.
    #[allow(clippy::too_many_arguments)]
    pub const fn set_rrl(
        &mut self,
        enabled: bool,
        responses_per_sec: u32,
        burst: u32,
        slip_ratio: u32,
        ipv4_prefix_len: u8,
        ipv6_prefix_len: u8,
        max_entries_per_shard: usize,
    ) {
        self.rrl = RrlConfig {
            enabled,
            responses_per_sec,
            burst,
            slip_ratio,
            ipv4_prefix_len,
            ipv6_prefix_len,
            max_entries_per_shard,
        };
    }
}

struct HubDnsSyncSink {
    engine: Arc<AuthoritativeEngine>,
}

impl DnsSyncSink for HubDnsSyncSink {
    fn apply_snapshot(&self, snapshot: DnsClusterSnapshot) {
        if let Err(err) = self.engine.apply_cluster_snapshot(snapshot) {
            warn!(error = %err, "embedded-dns failed to apply full cluster snapshot");
        }
    }

    fn apply_delta_batch(
        &self,
        _from_rev: Revision,
        _to_rev: Revision,
        events: Vec<DnsRevisionEvent>,
    ) {
        let current = self.engine.revision();
        let filtered: Vec<DnsRevisionEvent> = events
            .into_iter()
            .filter(|ev| ev.revision > current)
            .collect();
        if filtered.is_empty() {
            return;
        }
        if let Err(err) = self.engine.apply_delta_events(&filtered) {
            warn!(error = %err, "embedded-dns failed to apply incremental delta batch");
        }
    }

    fn apply_health_snapshot(&self, health: GslbHealthSnapshot) {
        self.engine.apply_health_snapshot(health);
    }

    fn apply_mesh_gslb_health(&self, snapshot: MeshGslbHealthSnapshotV1) {
        self.engine.apply_mesh_gslb_health(snapshot);
    }

    fn apply_dns01_challenge(
        &self,
        _challenge_id: &str,
        op: &Dns01ChallengeOp,
    ) -> Result<(), String> {
        match op {
            Dns01ChallengeOp::Upsert(lease) => self
                .engine
                .upsert_acme_challenge(lease.clone())
                .map_err(|e| e.to_string()),
            Dns01ChallengeOp::Remove { challenge_id } => {
                let _ = self.engine.remove_acme_challenge(challenge_id);
                Ok(())
            }
        }
    }
}

/// Running in-process `embedded-dns` service handle.
#[derive(Debug)]
pub struct EmbeddedDnsHandle {
    engine: Arc<AuthoritativeEngine>,
    server: DnsServerHandle,
    prober_shutdown_tx: watch::Sender<bool>,
    prober_task: Option<JoinHandle<()>>,
}

impl EmbeddedDnsHandle {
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

    /// Returns the actual bound admin `HTTP` socket address, if enabled.
    #[must_use]
    pub const fn admin_addr(&self) -> Option<SocketAddr> {
        self.server.admin_addr()
    }

    /// Stops the active `VIP` prober and drains the embedded [`DnsServer`].
    pub async fn shutdown(mut self) -> DrainReport {
        let _ = self.prober_shutdown_tx.send(true);
        if let Some(task) = self.prober_task.take() {
            let _ = task.await;
        }
        self.server.shutdown().await
    }
}

/// Launcher for the in-process `embedded-dns` authoritative `DNS` service attached to [`WatchHub`].
#[derive(Debug)]
pub struct EmbeddedDnsService;

impl EmbeddedDnsService {
    /// Initializes [`AuthoritativeEngine`], attaches it to `hub` via
    /// [`WatchHub::attach_dns_sync_sink`], and starts `ActiveVipProber` + [`DnsServer`].
    ///
    /// # Errors
    ///
    /// Returns [`HubError`] if loading `.mmdb`, reading the initial snapshot, or binding listeners
    /// fails.
    pub async fn start(
        hub: &WatchHub,
        config: EmbeddedDnsServiceConfig,
    ) -> Result<EmbeddedDnsHandle, HubError> {
        let geo = Arc::new(match &config.mmdb_path {
            Some(path) => GeoEngine::open_mmdb(path)
                .map_err(|e| HubError::Io(std::io::Error::other(e.to_string())))?,
            None => GeoEngine::new(),
        });
        let engine = Arc::new(AuthoritativeEngine::new(geo));

        let sink: Arc<dyn DnsSyncSink> = Arc::new(HubDnsSyncSink {
            engine: Arc::clone(&engine),
        });
        hub.attach_dns_sync_sink(sink).await?;

        let server_cfg = DnsServerConfig {
            udp_addrs: config.udp_addrs,
            udp_workers: config.udp_workers,
            tcp_addrs: config.tcp_addrs,
            dot_addrs: config.dot_addrs,
            doh_addrs: config.doh_addrs,
            admin_addr: config.admin_addr,
            tls_identities: config.tls_identities,
            tls_resolver: None,
            pqc_strict: config.pqc_strict,
            rrl: config.rrl,
            drain_timeout: config.drain_timeout,
            ..DnsServerConfig::default()
        };

        let (prober_shutdown_tx, prober_shutdown_rx) = watch::channel(false);
        let prober_task = if config.prober_enabled {
            Some(engine.spawn_vip_prober(ActiveVipProberConfig::default(), prober_shutdown_rx))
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
                return Err(map_server_error(err));
            }
        };

        Ok(EmbeddedDnsHandle {
            engine,
            server,
            prober_shutdown_tx,
            prober_task,
        })
    }
}

fn map_server_error(err: ServerError) -> HubError {
    match err {
        ServerError::Io { source, .. } => HubError::Io(source),
        ServerError::Tls(msg) => HubError::Tls(msg),
        ServerError::Certificate(err) => HubError::Tls(err.to_string()),
        other @ ServerError::Config(_) => HubError::Io(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            other.to_string(),
        )),
    }
}
