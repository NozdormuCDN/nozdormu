//! Pure-Rust PostgreSQL [`CtrlStore`] implementation using `tokio-postgres` and
//! `tokio-postgres-rustls` (`aws-lc-rs`).
//!
//! Features:
//! - Idempotent SQL DDL migrations (`ctrl_tenants`, `ctrl_api_tokens`, `ctrl_sites`,
//!   `ctrl_upstreams`, `ctrl_waf_profiles`, `ctrl_certs`, `ctrl_purges`, `ctrl_prefetches`,
//!   `ctrl_join_tokens`, `ctrl_nodes`, `ctrl_acme_accounts`, `ctrl_acme_certs`,
//!   `ctrl_acme_renewal_state`, `ctrl_cluster_meta`, `ctrl_changelog`, `ctrl_leases`).
//! - Transactional entity mutations + monotonic `Revision` increment + `pg_notify` inside the
//!   same SQL transaction.
//! - Dedicated `LISTEN nozdormu_ctrl_events` background task broadcasting committed revisions.
//! - Atomic `ctrl_leases` leader election via `INSERT ... ON CONFLICT ... WHERE`.

use std::fmt;
use std::future::poll_fn;
use std::sync::Arc;

use nozdormu_proto::{
    ApiTokenDto, ApiTokenRole, CertId, CertificateBundleDto, DnsClusterSnapshot,
    DnsClusterSnapshotV2, DnsRecordConfig, DnsRecordId, DnsZoneConfig, DnsZoneId,
    DnssecKeyMaterial, EdgeClusterSnapshot, EdgeClusterSnapshotV2, GeoOverrideRule, GslbPoolConfig,
    GslbPoolId, JoinTokenInfo, NodeId, NodeStatusDto, PrefetchRequest, PurgeRequest, Revision,
    SiteConfig, SiteId, TenantConfig, TenantId, UpstreamPoolConfig, UpstreamPoolId,
    WafProfileConfig, WafProfileId,
};
use rustls::ClientConfig;
use rustls_pki_types::CertificateDer;
use rustls_pki_types::pem::PemObject as _;
use tokio::sync::{Mutex, Semaphore, broadcast, watch};
use tokio::task::JoinHandle;
use tokio_postgres::{AsyncMessage, Client, NoTls};
use tokio_postgres_rustls::MakeRustlsConnect;

use crate::cipher::{EnvelopeCipher, sha256_bytes};
use crate::error::StoreError;
use crate::store::{
    CtrlStore, StoreFuture, project_certificate, project_certificate_for_limit,
    project_dns_revision_event, project_dnssec_key, project_event_for_limit,
    project_revision_event, project_site, project_site_for_limit, project_upstream,
    project_upstream_for_limit, validate_edge_commit_limits,
};
use crate::types::{
    ClusterCaState, CreateJoinToken, CtrlDeltaOp, DeltaResult, DnsDeltaResult, MigrationState,
    StoredAcmeAccountRecord, StoredAcmeCertRecord, StoredDnsDeltaOp, StoredDnsRevisionEvent,
    StoredRevisionEvent, now_unix_ms,
};

/// PostgreSQL `LISTEN/NOTIFY` channel used for configuration revision notifications.
pub const PG_NOTIFY_CHANNEL: &str = "nozdormu_ctrl_events";

/// Ordered idempotent DDL statements creating all control-plane PostgreSQL tables and indexes.
pub const MIGRATION_STATEMENTS: &[&str] = &[
    "CREATE TABLE IF NOT EXISTS ctrl_cluster_meta (
        id SMALLINT PRIMARY KEY CHECK (id = 1),
        current_revision BIGINT NOT NULL DEFAULT 0,
        earliest_retained_revision BIGINT NOT NULL DEFAULT 1,
        node_auth_epoch BIGINT NOT NULL DEFAULT 1,
        ca_state_json TEXT
    )",
    "INSERT INTO ctrl_cluster_meta (id, current_revision, earliest_retained_revision, node_auth_epoch)
     VALUES (1, 0, 1, 1)
     ON CONFLICT (id) DO NOTHING",
    "CREATE TABLE IF NOT EXISTS ctrl_tenants (
        id TEXT PRIMARY KEY,
        payload_json TEXT NOT NULL
    )",
    "CREATE TABLE IF NOT EXISTS ctrl_api_tokens (
        id TEXT PRIMARY KEY,
        token_sha256 BYTEA NOT NULL UNIQUE,
        tenant_id TEXT,
        role TEXT NOT NULL,
        expires_at_ms BIGINT,
        revoked BOOLEAN NOT NULL DEFAULT FALSE,
        payload_json TEXT NOT NULL
    )",
    "CREATE INDEX IF NOT EXISTS idx_ctrl_api_tokens_tenant ON ctrl_api_tokens (tenant_id)",
    "CREATE TABLE IF NOT EXISTS ctrl_sites (
        id TEXT PRIMARY KEY,
        tenant_id TEXT NOT NULL,
        payload_json TEXT NOT NULL
    )",
    "CREATE INDEX IF NOT EXISTS idx_ctrl_sites_tenant ON ctrl_sites (tenant_id)",
    "CREATE TABLE IF NOT EXISTS ctrl_upstreams (
        id TEXT PRIMARY KEY,
        tenant_id TEXT NOT NULL,
        payload_json TEXT NOT NULL
    )",
    "CREATE INDEX IF NOT EXISTS idx_ctrl_upstreams_tenant ON ctrl_upstreams (tenant_id)",
    "CREATE TABLE IF NOT EXISTS ctrl_waf_profiles (
        id TEXT PRIMARY KEY,
        tenant_id TEXT,
        payload_json TEXT NOT NULL
    )",
    "CREATE TABLE IF NOT EXISTS ctrl_certs (
        id TEXT PRIMARY KEY,
        tenant_id TEXT NOT NULL,
        payload_json TEXT NOT NULL
    )",
    "CREATE INDEX IF NOT EXISTS idx_ctrl_certs_tenant ON ctrl_certs (tenant_id)",
    "CREATE TABLE IF NOT EXISTS ctrl_purges (
        revision BIGINT PRIMARY KEY,
        site_id TEXT NOT NULL,
        payload_json TEXT NOT NULL
    )",
    "CREATE INDEX IF NOT EXISTS idx_ctrl_purges_site ON ctrl_purges (site_id, revision DESC)",
    "CREATE TABLE IF NOT EXISTS ctrl_prefetches (
        revision BIGINT PRIMARY KEY,
        site_id TEXT NOT NULL,
        payload_json TEXT NOT NULL
    )",
    "CREATE INDEX IF NOT EXISTS idx_ctrl_prefetches_site ON ctrl_prefetches (site_id, revision DESC)",
    "CREATE TABLE IF NOT EXISTS ctrl_join_tokens (
        token_id TEXT PRIMARY KEY,
        token_sha256 BYTEA NOT NULL UNIQUE,
        node_id TEXT,
        created_at_ms BIGINT NOT NULL,
        expires_at_ms BIGINT NOT NULL,
        consumed BOOLEAN NOT NULL DEFAULT FALSE
    )",
    "CREATE TABLE IF NOT EXISTS ctrl_nodes (
        node_id TEXT PRIMARY KEY,
        payload_json TEXT NOT NULL
    )",
    "CREATE TABLE IF NOT EXISTS ctrl_acme_accounts (
        account_id TEXT PRIMARY KEY,
        payload_json TEXT NOT NULL
    )",
    "CREATE TABLE IF NOT EXISTS ctrl_acme_certs (
        cert_name TEXT PRIMARY KEY,
        payload_json TEXT NOT NULL
    )",
    "CREATE TABLE IF NOT EXISTS ctrl_acme_renewal_state (
        cert_name TEXT PRIMARY KEY,
        state_json TEXT NOT NULL
    )",
    "CREATE TABLE IF NOT EXISTS ctrl_changelog (
        revision BIGINT PRIMARY KEY,
        timestamp_ms BIGINT NOT NULL,
        op_json TEXT NOT NULL
    )",
    "CREATE TABLE IF NOT EXISTS ctrl_leases (
        lease_name TEXT PRIMARY KEY,
        holder TEXT NOT NULL,
        expires_at_ms BIGINT NOT NULL
    )",
    "ALTER TABLE ctrl_cluster_meta ADD COLUMN IF NOT EXISTS dns_current_revision BIGINT NOT NULL DEFAULT 0",
    "ALTER TABLE ctrl_cluster_meta ADD COLUMN IF NOT EXISTS dns_earliest_retained_revision BIGINT NOT NULL DEFAULT 1",
    "CREATE TABLE IF NOT EXISTS ctrl_dns_zones (
        id TEXT PRIMARY KEY,
        tenant_id TEXT NOT NULL,
        origin TEXT NOT NULL,
        payload_json TEXT NOT NULL
    )",
    "CREATE INDEX IF NOT EXISTS idx_ctrl_dns_zones_tenant ON ctrl_dns_zones (tenant_id)",
    "CREATE INDEX IF NOT EXISTS idx_ctrl_dns_zones_origin ON ctrl_dns_zones (origin)",
    "CREATE TABLE IF NOT EXISTS ctrl_dns_records (
        id TEXT PRIMARY KEY,
        zone_id TEXT NOT NULL,
        tenant_id TEXT NOT NULL,
        payload_json TEXT NOT NULL
    )",
    "CREATE INDEX IF NOT EXISTS idx_ctrl_dns_records_zone ON ctrl_dns_records (zone_id)",
    "CREATE INDEX IF NOT EXISTS idx_ctrl_dns_records_tenant ON ctrl_dns_records (tenant_id)",
    "CREATE TABLE IF NOT EXISTS ctrl_gslb_pools (
        id TEXT PRIMARY KEY,
        tenant_id TEXT NOT NULL,
        payload_json TEXT NOT NULL
    )",
    "CREATE INDEX IF NOT EXISTS idx_ctrl_gslb_pools_tenant ON ctrl_gslb_pools (tenant_id)",
    "CREATE TABLE IF NOT EXISTS ctrl_dnssec_keys (
        key_id TEXT PRIMARY KEY,
        zone_id TEXT NOT NULL,
        tenant_id TEXT NOT NULL,
        payload_json TEXT NOT NULL
    )",
    "CREATE INDEX IF NOT EXISTS idx_ctrl_dnssec_keys_zone ON ctrl_dnssec_keys (zone_id)",
    "CREATE TABLE IF NOT EXISTS ctrl_geo_overrides (
        id TEXT PRIMARY KEY,
        payload_json TEXT NOT NULL
    )",
    "CREATE TABLE IF NOT EXISTS ctrl_dns_changelog (
        revision BIGINT PRIMARY KEY,
        timestamp_ms BIGINT NOT NULL,
        op_json TEXT NOT NULL
    )",
];

/// Returns the full idempotent PostgreSQL DDL migration script.
#[must_use]
pub fn migration_sql() -> String {
    MIGRATION_STATEMENTS.join(";\n")
}

/// TLS transport configuration for [`PgCtrlStore`].
#[derive(Clone, Default)]
pub enum PgTlsMode {
    /// Plaintext TCP/Unix connection (intended for local loopback or isolated networks).
    #[default]
    Disable,
    /// Verified TLS via `rustls` (`aws-lc-rs`) trusting the provided PEM root CA bundle.
    RustlsCaPem(String),
    /// Caller-provided `rustls::ClientConfig` (must use `aws-lc-rs` provider).
    RustlsConfig(Arc<ClientConfig>),
}

impl fmt::Debug for PgTlsMode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Disable => f.write_str("PgTlsMode::Disable"),
            Self::RustlsCaPem(pem) => f
                .debug_struct("PgTlsMode::RustlsCaPem")
                .field("pem_len", &pem.len())
                .finish(),
            Self::RustlsConfig(_) => f.write_str("PgTlsMode::RustlsConfig(..)"),
        }
    }
}

/// Explicit configuration for connecting [`PgCtrlStore`] (never reads process env vars).
#[derive(Clone, Debug)]
pub struct PgStoreConfig {
    /// PostgreSQL connection URI / key-value DSN.
    pub dsn: String,
    /// TLS mode (`Disable` or `rustls` with `aws-lc-rs`).
    pub tls: PgTlsMode,
    /// Maximum pooled connections for concurrent queries and transactions.
    pub max_connections: usize,
    /// Whether to spawn a background `LISTEN nozdormu_ctrl_events` task.
    pub enable_listen_notify: bool,
    /// When `true` and [`PgTlsMode::RustlsCaPem`] is used, restrict TLS key exchange strictly to
    /// post-quantum/hybrid `ML-KEM` groups (`PQC_KX_GROUPS`). When `false` (default), prioritize
    /// post-quantum `ML-KEM` groups with classical ECDHE fallback.
    pub pqc_strict: bool,
}

impl PgStoreConfig {
    /// Constructs a [`PgStoreConfig`] with default pool size (`8`), `LISTEN/NOTIFY` enabled, and
    /// `pqc_strict = false` (PQC priority with classical fallback).
    #[must_use]
    pub fn new(dsn: impl Into<String>, tls: PgTlsMode) -> Self {
        Self {
            dsn: dsn.into(),
            tls,
            max_connections: 8,
            enable_listen_notify: true,
            pqc_strict: false,
        }
    }

    /// Sets `pqc_strict` on this configuration.
    #[must_use]
    pub const fn with_pqc_strict(mut self, pqc_strict: bool) -> Self {
        self.pqc_strict = pqc_strict;
        self
    }
}

/// Builds a `rustls::ClientConfig` bound exclusively to `aws-lc-rs` trusting `ca_pem`,
/// prioritizing post-quantum `ML-KEM` key-exchange groups with classical ECDHE fallback
/// (`pqc_strict = false`).
///
/// # Errors
///
/// Returns [`StoreError::PostgresConfig`] if `ca_pem` contains no valid certificates or
/// `rustls` rejects the configuration.
pub fn build_rustls_client_config(ca_pem: &str) -> Result<Arc<ClientConfig>, StoreError> {
    build_rustls_client_config_with_pqc(ca_pem, false)
}

/// Builds a `rustls::ClientConfig` bound exclusively to `aws-lc-rs` trusting `ca_pem`,
/// configuring key exchange via [`nozdormu_proto::tls::provider_for_pqc_strict`].
///
/// # Errors
///
/// Returns [`StoreError::PostgresConfig`] if `ca_pem` contains no valid certificates or
/// `rustls` rejects the configuration.
pub fn build_rustls_client_config_with_pqc(
    ca_pem: &str,
    pqc_strict: bool,
) -> Result<Arc<ClientConfig>, StoreError> {
    let certs = CertificateDer::pem_slice_iter(ca_pem.as_bytes())
        .collect::<Result<Vec<CertificateDer<'static>>, _>>()
        .map_err(|e| StoreError::PostgresConfig(format!("invalid PostgreSQL CA PEM: {e}")))?;
    if certs.is_empty() {
        return Err(StoreError::PostgresConfig(
            "PostgreSQL CA PEM contained zero certificates".to_owned(),
        ));
    }
    let mut roots = rustls::RootCertStore::empty();
    for cert in certs {
        roots
            .add(cert)
            .map_err(|e| StoreError::PostgresConfig(format!("invalid PostgreSQL CA cert: {e}")))?;
    }
    let cfg = ClientConfig::builder_with_provider(nozdormu_proto::tls::provider_for_pqc_strict(
        pqc_strict,
    ))
    .with_safe_default_protocol_versions()
    .map_err(|e| StoreError::PostgresConfig(format!("rustls protocol setup failed: {e}")))?
    .with_root_certificates(roots)
    .with_no_client_auth();
    Ok(Arc::new(cfg))
}

struct PgPool {
    dsn: String,
    tls: PgTlsMode,
    pqc_strict: bool,
    clients: Mutex<Vec<Client>>,
    permits: Semaphore,
}

impl PgPool {
    fn new(dsn: String, tls: PgTlsMode, max_connections: usize, pqc_strict: bool) -> Self {
        let cap = max_connections.max(1);
        Self {
            dsn,
            tls,
            pqc_strict,
            clients: Mutex::new(Vec::with_capacity(cap)),
            permits: Semaphore::new(cap),
        }
    }

    async fn connect_raw(
        dsn: &str,
        tls: &PgTlsMode,
        pqc_strict: bool,
    ) -> Result<Client, StoreError> {
        match tls {
            PgTlsMode::Disable => {
                let (client, connection) = tokio_postgres::connect(dsn, NoTls).await?;
                tokio::spawn(async move {
                    if let Err(err) = connection.await {
                        tracing::warn!(error = %err, "postgres connection terminated");
                    }
                });
                Ok(client)
            }
            PgTlsMode::RustlsCaPem(pem) => {
                let cfg = build_rustls_client_config_with_pqc(pem, pqc_strict)?;
                let tls_conn = MakeRustlsConnect::new((*cfg).clone());
                let (client, connection) = tokio_postgres::connect(dsn, tls_conn).await?;
                tokio::spawn(async move {
                    if let Err(err) = connection.await {
                        tracing::warn!(error = %err, "postgres TLS connection terminated");
                    }
                });
                Ok(client)
            }
            PgTlsMode::RustlsConfig(cfg) => {
                let tls_conn = MakeRustlsConnect::new((**cfg).clone());
                let (client, connection) = tokio_postgres::connect(dsn, tls_conn).await?;
                tokio::spawn(async move {
                    if let Err(err) = connection.await {
                        tracing::warn!(error = %err, "postgres TLS connection terminated");
                    }
                });
                Ok(client)
            }
        }
    }

    async fn checkout(&self) -> Result<PooledClient<'_>, StoreError> {
        let permit =
            self.permits.acquire().await.map_err(|_| {
                StoreError::PostgresConfig("postgres pool semaphore closed".to_owned())
            })?;
        let existing = {
            let mut guard = self.clients.lock().await;
            let mut picked = None;
            while let Some(c) = guard.pop() {
                if !c.is_closed() {
                    picked = Some(c);
                    break;
                }
            }
            picked
        };
        let client = match existing {
            Some(c) => c,
            None => Self::connect_raw(&self.dsn, &self.tls, self.pqc_strict).await?,
        };
        Ok(PooledClient {
            pool: self,
            client: Some(client),
            _permit: permit,
        })
    }
}

struct PooledClient<'a> {
    pool: &'a PgPool,
    client: Option<Client>,
    _permit: tokio::sync::SemaphorePermit<'a>,
}

impl PooledClient<'_> {
    fn client_mut(&mut self) -> Result<&mut Client, StoreError> {
        self.client
            .as_mut()
            .ok_or_else(|| StoreError::PostgresConfig("pooled client missing".to_owned()))
    }

    fn client(&self) -> Result<&Client, StoreError> {
        self.client
            .as_ref()
            .ok_or_else(|| StoreError::PostgresConfig("pooled client missing".to_owned()))
    }
}

impl Drop for PooledClient<'_> {
    fn drop(&mut self) {
        if let Some(client) = self.client.take()
            && !client.is_closed()
            && let Ok(mut guard) = self.pool.clients.try_lock()
        {
            guard.push(client);
        }
    }
}

struct ListenerHandle {
    shutdown_tx: watch::Sender<bool>,
    task: JoinHandle<()>,
}

impl Drop for ListenerHandle {
    fn drop(&mut self) {
        let _ = self.shutdown_tx.send(true);
        self.task.abort();
    }
}

/// PostgreSQL-backed [`CtrlStore`] using pure-Rust `tokio-postgres` + `tokio-postgres-rustls`.
#[derive(Clone)]
pub struct PgCtrlStore {
    pool: Arc<PgPool>,
    rev_tx: broadcast::Sender<Revision>,
    pg_notify_tx: broadcast::Sender<Revision>,
    dns_rev_tx: broadcast::Sender<Revision>,
    pg_dns_notify_tx: broadcast::Sender<Revision>,
    listener: Option<Arc<ListenerHandle>>,
    edge_commit_lock: Arc<Mutex<()>>,
}

impl fmt::Debug for PgCtrlStore {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PgCtrlStore")
            .field("has_listener", &self.listener.is_some())
            .finish_non_exhaustive()
    }
}

impl PgCtrlStore {
    /// Connects to PostgreSQL, executes idempotent DDL migrations, and optionally starts the
    /// `LISTEN nozdormu_ctrl_events` notification task.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError::Postgres`] or [`StoreError::PostgresConfig`] if connecting,
    /// migrating, or starting the listener fails.
    pub async fn connect(config: PgStoreConfig) -> Result<Self, StoreError> {
        let pool = Arc::new(PgPool::new(
            config.dsn.clone(),
            config.tls.clone(),
            config.max_connections,
            config.pqc_strict,
        ));
        {
            let conn = pool.checkout().await?;
            let client = conn.client()?;
            for stmt in MIGRATION_STATEMENTS {
                client.batch_execute(stmt).await?;
            }
            client
                .batch_execute(
                    "CREATE TABLE IF NOT EXISTS ctrl_migration_state (
                        id SMALLINT PRIMARY KEY CHECK (id = 1),
                        payload_json TEXT NOT NULL
                    )",
                )
                .await?;
        }

        let (rev_tx, _) = broadcast::channel(256);
        let (pg_notify_tx, _) = broadcast::channel(256);
        let (dns_rev_tx, _) = broadcast::channel(256);
        let (pg_dns_notify_tx, _) = broadcast::channel(256);

        let listener = if config.enable_listen_notify {
            Some(Arc::new(
                Self::spawn_listener(
                    config.dsn,
                    config.tls,
                    config.pqc_strict,
                    rev_tx.clone(),
                    pg_notify_tx.clone(),
                    dns_rev_tx.clone(),
                    pg_dns_notify_tx.clone(),
                )
                .await?,
            ))
        } else {
            None
        };

        Ok(Self {
            pool,
            rev_tx,
            pg_notify_tx,
            dns_rev_tx,
            pg_dns_notify_tx,
            listener,
            edge_commit_lock: Arc::new(Mutex::new(())),
        })
    }

    /// Subscribes exclusively to revisions delivered via PostgreSQL `LISTEN/NOTIFY`.
    #[must_use]
    pub fn subscribe_pg_notifications(&self) -> broadcast::Receiver<Revision> {
        self.pg_notify_tx.subscribe()
    }

    /// Subscribes exclusively to DNS revisions (`"dns:<rev>"`) delivered via PostgreSQL `LISTEN/NOTIFY`.
    #[must_use]
    pub fn subscribe_pg_dns_notifications(&self) -> broadcast::Receiver<Revision> {
        self.pg_dns_notify_tx.subscribe()
    }

    #[allow(clippy::too_many_arguments)]
    async fn spawn_listener(
        dsn: String,
        tls: PgTlsMode,
        pqc_strict: bool,
        rev_tx: broadcast::Sender<Revision>,
        pg_notify_tx: broadcast::Sender<Revision>,
        dns_rev_tx: broadcast::Sender<Revision>,
        pg_dns_notify_tx: broadcast::Sender<Revision>,
    ) -> Result<ListenerHandle, StoreError> {
        let (shutdown_tx, mut shutdown_rx) = watch::channel(false);
        let (ready_tx, ready_rx) = tokio::sync::oneshot::channel::<Result<(), StoreError>>();

        let task = tokio::spawn(async move {
            let mut ready_tx = Some(ready_tx);
            loop {
                if *shutdown_rx.borrow() {
                    break;
                }
                let res = run_listen_loop(
                    &dsn,
                    &tls,
                    pqc_strict,
                    &rev_tx,
                    &pg_notify_tx,
                    &dns_rev_tx,
                    &pg_dns_notify_tx,
                    &mut shutdown_rx,
                    &mut ready_tx,
                )
                .await;
                if let Err(err) = res {
                    if let Some(tx) = ready_tx.take() {
                        let _ = tx.send(Err(err));
                        break;
                    }
                    tracing::warn!(error = %err, "postgres LISTEN loop disconnected; retrying");
                    tokio::select! {
                        () = tokio::time::sleep(std::time::Duration::from_millis(250)) => {}
                        _ = shutdown_rx.changed() => break,
                    }
                } else {
                    break;
                }
            }
        });

        match ready_rx.await {
            Ok(Ok(())) => Ok(ListenerHandle { shutdown_tx, task }),
            Ok(Err(err)) => Err(err),
            Err(_) => Err(StoreError::PostgresConfig(
                "postgres LISTEN task exited before ready".to_owned(),
            )),
        }
    }

    fn notify_local(&self, rev: Revision) {
        let _ = self.rev_tx.send(rev);
    }

    fn notify_dns_local(&self, rev: Revision) {
        let _ = self.dns_rev_tx.send(rev);
    }
}

trait PgConnectionPoll {
    fn poll_next_msg(
        &mut self,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<Option<Result<AsyncMessage, tokio_postgres::Error>>>;
}

impl<S, T> PgConnectionPoll for tokio_postgres::Connection<S, T>
where
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin,
    T: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin,
{
    fn poll_next_msg(
        &mut self,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<Option<Result<AsyncMessage, tokio_postgres::Error>>> {
        self.poll_message(cx)
    }
}

#[allow(clippy::too_many_arguments)]
async fn run_listen_loop(
    dsn: &str,
    tls: &PgTlsMode,
    pqc_strict: bool,
    rev_tx: &broadcast::Sender<Revision>,
    pg_notify_tx: &broadcast::Sender<Revision>,
    dns_rev_tx: &broadcast::Sender<Revision>,
    pg_dns_notify_tx: &broadcast::Sender<Revision>,
    shutdown_rx: &mut watch::Receiver<bool>,
    ready_tx: &mut Option<tokio::sync::oneshot::Sender<Result<(), StoreError>>>,
) -> Result<(), StoreError> {
    match tls {
        PgTlsMode::Disable => {
            let (client, mut connection) = tokio_postgres::connect(dsn, NoTls).await?;
            drive_listener(
                client,
                &mut connection,
                rev_tx,
                pg_notify_tx,
                dns_rev_tx,
                pg_dns_notify_tx,
                shutdown_rx,
                ready_tx,
            )
            .await
        }
        PgTlsMode::RustlsCaPem(pem) => {
            let cfg = build_rustls_client_config_with_pqc(pem, pqc_strict)?;
            let tls_conn = MakeRustlsConnect::new((*cfg).clone());
            let (client, mut connection) = tokio_postgres::connect(dsn, tls_conn).await?;
            drive_listener(
                client,
                &mut connection,
                rev_tx,
                pg_notify_tx,
                dns_rev_tx,
                pg_dns_notify_tx,
                shutdown_rx,
                ready_tx,
            )
            .await
        }
        PgTlsMode::RustlsConfig(cfg) => {
            let tls_conn = MakeRustlsConnect::new((**cfg).clone());
            let (client, mut connection) = tokio_postgres::connect(dsn, tls_conn).await?;
            drive_listener(
                client,
                &mut connection,
                rev_tx,
                pg_notify_tx,
                dns_rev_tx,
                pg_dns_notify_tx,
                shutdown_rx,
                ready_tx,
            )
            .await
        }
    }
}

#[allow(clippy::too_many_arguments)]
async fn drive_listener<C: PgConnectionPoll>(
    client: Client,
    connection: &mut C,
    rev_tx: &broadcast::Sender<Revision>,
    pg_notify_tx: &broadcast::Sender<Revision>,
    dns_rev_tx: &broadcast::Sender<Revision>,
    pg_dns_notify_tx: &broadcast::Sender<Revision>,
    shutdown_rx: &mut watch::Receiver<bool>,
    ready_tx: &mut Option<tokio::sync::oneshot::Sender<Result<(), StoreError>>>,
) -> Result<(), StoreError> {
    let listen_sql = format!("LISTEN {PG_NOTIFY_CHANNEL}");
    let listen_fut = client.batch_execute(&listen_sql);
    tokio::pin!(listen_fut);

    let mut listen_done = false;
    loop {
        tokio::select! {
            res = &mut listen_fut, if !listen_done => {
                res?;
                listen_done = true;
                if let Some(tx) = ready_tx.take() {
                    let _ = tx.send(Ok(()));
                }
            }
            msg = poll_fn(|cx| connection.poll_next_msg(cx)) => {
                match msg {
                    Some(Ok(AsyncMessage::Notification(notif))) => {
                        if notif.channel() == PG_NOTIFY_CHANNEL {
                            let payload = notif.payload();
                            if let Some(dns_rev_str) = payload.strip_prefix("dns:") {
                                if let Ok(rev) = dns_rev_str.parse::<u64>() {
                                    let revision = Revision::new(rev);
                                    let _ = pg_dns_notify_tx.send(revision);
                                    let _ = dns_rev_tx.send(revision);
                                }
                            } else if let Ok(rev) = payload.parse::<u64>() {
                                let revision = Revision::new(rev);
                                let _ = pg_notify_tx.send(revision);
                                let _ = rev_tx.send(revision);
                            }
                        }
                    }
                    Some(Ok(_)) => {}
                    Some(Err(err)) => return Err(StoreError::Postgres(err)),
                    None => {
                        return Err(StoreError::PostgresConfig(
                            "postgres LISTEN connection closed".to_owned(),
                        ));
                    }
                }
            }
            _ = shutdown_rx.changed() => {
                if *shutdown_rx.borrow() {
                    return Ok(());
                }
            }
        }
    }
}

fn to_pg_i64(val: u64, field: &str) -> Result<i64, StoreError> {
    i64::try_from(val).map_err(|_| {
        StoreError::InvalidInput(format!("value `{val}` for `{field}` exceeds BIGINT range"))
    })
}

fn from_pg_u64(val: i64, field: &str) -> Result<u64, StoreError> {
    u64::try_from(val)
        .map_err(|_| StoreError::PostgresConfig(format!("negative BIGINT `{val}` in `{field}`")))
}

fn role_str(role: ApiTokenRole) -> &'static str {
    match role {
        ApiTokenRole::Admin => "Admin",
        ApiTokenRole::TenantOperator => "TenantOperator",
        ApiTokenRole::ReadOnly => "ReadOnly",
    }
}

async fn read_pg_migration_state(
    txn: &tokio_postgres::Transaction<'_>,
) -> Result<MigrationState, StoreError> {
    let row = txn
        .query_opt(
            "SELECT payload_json FROM ctrl_migration_state WHERE id = 1",
            &[],
        )
        .await?;
    match row {
        Some(r) => Ok(serde_json::from_str(r.get::<_, &str>(0))?),
        None => Ok(MigrationState::default()),
    }
}

async fn write_pg_migration_state(
    txn: &tokio_postgres::Transaction<'_>,
    state: &MigrationState,
) -> Result<(), StoreError> {
    let payload = serde_json::to_string(state)?;
    txn.execute(
        "INSERT INTO ctrl_migration_state (id, payload_json) VALUES (1, $1)
         ON CONFLICT (id) DO UPDATE SET payload_json = EXCLUDED.payload_json",
        &[&payload],
    )
    .await?;
    Ok(())
}

async fn validate_pg_edge_commit(
    txn: &tokio_postgres::Transaction<'_>,
    event: &StoredRevisionEvent,
) -> Result<(), StoreError> {
    let meta_row = txn
        .query_one(
            "SELECT current_revision, node_auth_epoch FROM ctrl_cluster_meta WHERE id = 1",
            &[],
        )
        .await?;
    let current_rev = from_pg_u64(meta_row.get(0), "current_revision")?;
    let node_auth_epoch = from_pg_u64(meta_row.get(1), "node_auth_epoch")?;
    let mig = read_pg_migration_state(txn).await?;

    let site_rows = txn
        .query("SELECT payload_json FROM ctrl_sites ORDER BY id ASC", &[])
        .await?;
    let mut sites = Vec::with_capacity(site_rows.len());
    for row in site_rows {
        let s: SiteConfig = serde_json::from_str(row.get::<_, &str>(0))?;
        sites.push(project_site_for_limit(&s));
    }

    let upstream_rows = txn
        .query(
            "SELECT payload_json FROM ctrl_upstreams ORDER BY id ASC",
            &[],
        )
        .await?;
    let mut upstreams = Vec::with_capacity(upstream_rows.len());
    for row in upstream_rows {
        let u: UpstreamPoolConfig = serde_json::from_str(row.get::<_, &str>(0))?;
        upstreams.push(project_upstream_for_limit(&u));
    }

    let waf_rows = txn
        .query(
            "SELECT payload_json FROM ctrl_waf_profiles ORDER BY id ASC",
            &[],
        )
        .await?;
    let mut waf_profiles = Vec::with_capacity(waf_rows.len());
    for row in waf_rows {
        waf_profiles.push(serde_json::from_str(row.get::<_, &str>(0))?);
    }

    let cert_rows = txn
        .query("SELECT payload_json FROM ctrl_certs ORDER BY id ASC", &[])
        .await?;
    let mut certificates = Vec::with_capacity(cert_rows.len());
    for row in cert_rows {
        let c: CertificateBundleDto = serde_json::from_str(row.get::<_, &str>(0))?;
        certificates.push(project_certificate_for_limit(&c));
    }

    let purge_rows = txn
        .query(
            "SELECT payload_json FROM ctrl_purges ORDER BY revision ASC",
            &[],
        )
        .await?;
    let mut purge_watermarks = Vec::with_capacity(purge_rows.len());
    for row in purge_rows {
        purge_watermarks.push(serde_json::from_str(row.get::<_, &str>(0))?);
    }

    let snapshot = EdgeClusterSnapshot {
        revision: Revision::new(current_rev),
        sites,
        upstreams,
        waf_profiles,
        certificates,
        purge_watermarks,
        node_auth_epoch,
    };
    let projected_event = project_event_for_limit(event);
    validate_edge_commit_limits(
        &snapshot,
        mig.cache_epoch,
        mig.earliest_valid_cache_epoch,
        &projected_event,
    )
}

async fn append_pg_changelog(
    txn: &tokio_postgres::Transaction<'_>,
    op: CtrlDeltaOp,
) -> Result<StoredRevisionEvent, StoreError> {
    let row = txn
        .query_one(
            "UPDATE ctrl_cluster_meta
             SET current_revision = current_revision + 1
             WHERE id = 1
             RETURNING current_revision",
            &[],
        )
        .await?;
    let rev_i64: i64 = row.get(0);
    let revision_num = from_pg_u64(rev_i64, "current_revision")?;
    let rev = Revision::new(revision_num);
    let ts_ms = now_unix_ms();
    let ts_i64 = to_pg_i64(ts_ms, "timestamp_ms")?;
    let event = StoredRevisionEvent {
        revision: rev,
        timestamp_ms: ts_ms,
        op,
    };
    let op_json = serde_json::to_string(&event)?;
    txn.execute(
        "INSERT INTO ctrl_changelog (revision, timestamp_ms, op_json) VALUES ($1, $2, $3)",
        &[&rev_i64, &ts_i64, &op_json],
    )
    .await?;
    let rev_str = revision_num.to_string();
    txn.execute("SELECT pg_notify($1, $2)", &[&PG_NOTIFY_CHANNEL, &rev_str])
        .await?;
    Ok(event)
}

async fn append_pg_dns_changelog(
    txn: &tokio_postgres::Transaction<'_>,
    op: StoredDnsDeltaOp,
) -> Result<Revision, StoreError> {
    let row = txn
        .query_one(
            "UPDATE ctrl_cluster_meta
             SET dns_current_revision = dns_current_revision + 1
             WHERE id = 1
             RETURNING dns_current_revision",
            &[],
        )
        .await?;
    let rev_i64: i64 = row.get(0);
    let revision_num = from_pg_u64(rev_i64, "dns_current_revision")?;
    let rev = Revision::new(revision_num);
    let ts_ms = now_unix_ms();
    let ts_i64 = to_pg_i64(ts_ms, "timestamp_ms")?;
    let event = StoredDnsRevisionEvent {
        revision: rev,
        timestamp_ms: ts_ms,
        op,
    };
    let op_json = serde_json::to_string(&event)?;
    txn.execute(
        "INSERT INTO ctrl_dns_changelog (revision, timestamp_ms, op_json) VALUES ($1, $2, $3)",
        &[&rev_i64, &ts_i64, &op_json],
    )
    .await?;
    let payload = format!("dns:{revision_num}");
    txn.execute("SELECT pg_notify($1, $2)", &[&PG_NOTIFY_CHANNEL, &payload])
        .await?;
    Ok(rev)
}

impl CtrlStore for PgCtrlStore {
    fn upsert_tenant(&self, tenant: TenantConfig) -> StoreFuture<'_, ()> {
        Box::pin(async move {
            let payload_json = serde_json::to_string(&tenant)?;
            let conn = self.pool.checkout().await?;
            conn.client()?
                .execute(
                    "INSERT INTO ctrl_tenants (id, payload_json) VALUES ($1, $2)
                     ON CONFLICT (id) DO UPDATE SET payload_json = EXCLUDED.payload_json",
                    &[&tenant.id.as_str(), &payload_json],
                )
                .await?;
            Ok(())
        })
    }

    fn get_tenant(&self, id: &TenantId) -> StoreFuture<'_, Option<TenantConfig>> {
        let id = id.clone();
        Box::pin(async move {
            let conn = self.pool.checkout().await?;
            let row = conn
                .client()?
                .query_opt(
                    "SELECT payload_json FROM ctrl_tenants WHERE id = $1",
                    &[&id.as_str()],
                )
                .await?;
            row.map(|r| serde_json::from_str(r.get::<_, &str>(0)))
                .transpose()
                .map_err(Into::into)
        })
    }

    fn list_tenants(&self) -> StoreFuture<'_, Vec<TenantConfig>> {
        Box::pin(async move {
            let conn = self.pool.checkout().await?;
            let rows = conn
                .client()?
                .query("SELECT payload_json FROM ctrl_tenants ORDER BY id ASC", &[])
                .await?;
            rows.into_iter()
                .map(|r| serde_json::from_str(r.get::<_, &str>(0)).map_err(StoreError::from))
                .collect()
        })
    }

    fn delete_tenant(&self, id: &TenantId) -> StoreFuture<'_, bool> {
        let id = id.clone();
        Box::pin(async move {
            let conn = self.pool.checkout().await?;
            let affected = conn
                .client()?
                .execute("DELETE FROM ctrl_tenants WHERE id = $1", &[&id.as_str()])
                .await?;
            Ok(affected > 0)
        })
    }

    fn create_token(
        &self,
        dto: ApiTokenDto,
        token_sha256: [u8; 32],
    ) -> StoreFuture<'_, ApiTokenDto> {
        Box::pin(async move {
            let payload_json = serde_json::to_string(&dto)?;
            let tenant_id = dto.tenant_id.as_ref().map(|t| t.as_str().to_owned());
            let expires_at_ms = dto
                .expires_at_ms
                .map(|v| to_pg_i64(v, "expires_at_ms"))
                .transpose()?;
            let role = role_str(dto.role);
            let hash_slice: &[u8] = &token_sha256;
            let conn = self.pool.checkout().await?;
            conn.client()?
                .execute(
                    "INSERT INTO ctrl_api_tokens (id, token_sha256, tenant_id, role, expires_at_ms, revoked, payload_json)
                     VALUES ($1, $2, $3, $4, $5, FALSE, $6)",
                    &[
                        &dto.id,
                        &hash_slice,
                        &tenant_id,
                        &role,
                        &expires_at_ms,
                        &payload_json,
                    ],
                )
                .await?;
            Ok(dto)
        })
    }

    fn verify_token(&self, raw_token: &str, now_ms: u64) -> StoreFuture<'_, Option<ApiTokenDto>> {
        let digest = sha256_bytes(raw_token.as_bytes());
        Box::pin(async move {
            let now_i64 = to_pg_i64(now_ms, "now_ms")?;
            let hash_slice: &[u8] = &digest;
            let conn = self.pool.checkout().await?;
            let row = conn
                .client()?
                .query_opt(
                    "SELECT payload_json FROM ctrl_api_tokens
                     WHERE token_sha256 = $1
                       AND revoked = FALSE
                       AND (expires_at_ms IS NULL OR expires_at_ms > $2)",
                    &[&hash_slice, &now_i64],
                )
                .await?;
            row.map(|r| serde_json::from_str(r.get::<_, &str>(0)))
                .transpose()
                .map_err(Into::into)
        })
    }

    fn list_tokens(&self, tenant_id: Option<&TenantId>) -> StoreFuture<'_, Vec<ApiTokenDto>> {
        let tenant_id = tenant_id.map(|t| t.as_str().to_owned());
        Box::pin(async move {
            let conn = self.pool.checkout().await?;
            let rows = match tenant_id {
                Some(ref tid) => {
                    conn.client()?
                        .query(
                            "SELECT payload_json FROM ctrl_api_tokens
                             WHERE revoked = FALSE AND tenant_id = $1
                             ORDER BY id ASC",
                            &[tid],
                        )
                        .await?
                }
                None => {
                    conn.client()?
                        .query(
                            "SELECT payload_json FROM ctrl_api_tokens
                             WHERE revoked = FALSE
                             ORDER BY id ASC",
                            &[],
                        )
                        .await?
                }
            };
            rows.into_iter()
                .map(|r| serde_json::from_str(r.get::<_, &str>(0)).map_err(StoreError::from))
                .collect()
        })
    }

    fn revoke_token(&self, token_id: &str) -> StoreFuture<'_, bool> {
        let token_id = token_id.to_owned();
        Box::pin(async move {
            let conn = self.pool.checkout().await?;
            let affected = conn
                .client()?
                .execute(
                    "UPDATE ctrl_api_tokens SET revoked = TRUE WHERE id = $1 AND revoked = FALSE",
                    &[&token_id],
                )
                .await?;
            Ok(affected > 0)
        })
    }

    fn has_any_admin_token(&self, now_ms: u64) -> StoreFuture<'_, bool> {
        Box::pin(async move {
            let now_i64 = to_pg_i64(now_ms, "now_ms")?;
            let conn = self.pool.checkout().await?;
            let row = conn
                .client()?
                .query_opt(
                    "SELECT 1 FROM ctrl_api_tokens
                     WHERE role = 'Admin' AND revoked = FALSE
                       AND (expires_at_ms IS NULL OR expires_at_ms > $1)
                     LIMIT 1",
                    &[&now_i64],
                )
                .await?;
            Ok(row.is_some())
        })
    }

    fn ensure_bootstrap_admin_token(
        &self,
        dto: ApiTokenDto,
        token_sha256: [u8; 32],
        now_ms: u64,
    ) -> StoreFuture<'_, bool> {
        Box::pin(async move {
            if dto.role != ApiTokenRole::Admin {
                return Err(StoreError::InvalidInput(
                    "bootstrap token must have Admin role".to_owned(),
                ));
            }
            let now_i64 = to_pg_i64(now_ms, "now_ms")?;
            let payload_json = serde_json::to_string(&dto)?;
            let tenant_id = dto.tenant_id.as_ref().map(|t| t.as_str().to_owned());
            let expires_at_ms = dto
                .expires_at_ms
                .map(|v| to_pg_i64(v, "expires_at_ms"))
                .transpose()?;
            let hash_slice: &[u8] = &token_sha256;

            let mut conn = self.pool.checkout().await?;
            let txn = conn.client_mut()?.transaction().await?;
            txn.execute(
                "LOCK TABLE ctrl_api_tokens IN SHARE ROW EXCLUSIVE MODE",
                &[],
            )
            .await?;
            let existing = txn
                .query_opt(
                    "SELECT 1 FROM ctrl_api_tokens
                     WHERE role = 'Admin' AND revoked = FALSE
                       AND (expires_at_ms IS NULL OR expires_at_ms > $1)
                     LIMIT 1",
                    &[&now_i64],
                )
                .await?;
            if existing.is_some() {
                txn.commit().await?;
                return Ok(false);
            }
            txn.execute(
                "INSERT INTO ctrl_api_tokens (id, token_sha256, tenant_id, role, expires_at_ms, revoked, payload_json)
                 VALUES ($1, $2, $3, 'Admin', $4, FALSE, $5)",
                &[&dto.id, &hash_slice, &tenant_id, &expires_at_ms, &payload_json],
            )
            .await?;
            txn.commit().await?;
            Ok(true)
        })
    }

    fn upsert_site(&self, site: SiteConfig) -> StoreFuture<'_, Revision> {
        Box::pin(async move {
            let _commit_guard = self.edge_commit_lock.lock().await;
            let payload_json = serde_json::to_string(&site)?;
            let site_id = site.id.as_str().to_owned();
            let tenant_id = site.tenant_id.as_str().to_owned();
            let rev = {
                let mut conn = self.pool.checkout().await?;
                let txn = conn.client_mut()?.transaction().await?;
                txn.execute(
                    "INSERT INTO ctrl_sites (id, tenant_id, payload_json) VALUES ($1, $2, $3)
                     ON CONFLICT (id) DO UPDATE
                     SET tenant_id = EXCLUDED.tenant_id, payload_json = EXCLUDED.payload_json",
                    &[&site_id, &tenant_id, &payload_json],
                )
                .await?;
                let event =
                    append_pg_changelog(&txn, CtrlDeltaOp::UpsertSite(Box::new(site))).await?;
                validate_pg_edge_commit(&txn, &event).await?;
                txn.commit().await?;
                event.revision
            };
            self.notify_local(rev);
            Ok(rev)
        })
    }

    fn get_site(&self, id: &SiteId) -> StoreFuture<'_, Option<SiteConfig>> {
        let id = id.clone();
        Box::pin(async move {
            let conn = self.pool.checkout().await?;
            let row = conn
                .client()?
                .query_opt(
                    "SELECT payload_json FROM ctrl_sites WHERE id = $1",
                    &[&id.as_str()],
                )
                .await?;
            row.map(|r| serde_json::from_str(r.get::<_, &str>(0)))
                .transpose()
                .map_err(Into::into)
        })
    }

    fn list_sites(&self, tenant_id: Option<&TenantId>) -> StoreFuture<'_, Vec<SiteConfig>> {
        let tenant_id = tenant_id.map(|t| t.as_str().to_owned());
        Box::pin(async move {
            let conn = self.pool.checkout().await?;
            let rows = match tenant_id {
                Some(ref tid) => conn
                    .client()?
                    .query(
                        "SELECT payload_json FROM ctrl_sites WHERE tenant_id = $1 ORDER BY id ASC",
                        &[tid],
                    )
                    .await?,
                None => {
                    conn.client()?
                        .query("SELECT payload_json FROM ctrl_sites ORDER BY id ASC", &[])
                        .await?
                }
            };
            rows.into_iter()
                .map(|r| serde_json::from_str(r.get::<_, &str>(0)).map_err(StoreError::from))
                .collect()
        })
    }

    fn delete_site(&self, id: &SiteId) -> StoreFuture<'_, Option<Revision>> {
        let id = id.clone();
        Box::pin(async move {
            let _commit_guard = self.edge_commit_lock.lock().await;
            let rev = {
                let mut conn = self.pool.checkout().await?;
                let txn = conn.client_mut()?.transaction().await?;
                let deleted = txn
                    .execute("DELETE FROM ctrl_sites WHERE id = $1", &[&id.as_str()])
                    .await?;
                if deleted == 0 {
                    txn.commit().await?;
                    return Ok(None);
                }
                let event = append_pg_changelog(&txn, CtrlDeltaOp::DeleteSite(id)).await?;
                validate_pg_edge_commit(&txn, &event).await?;
                txn.commit().await?;
                event.revision
            };
            self.notify_local(rev);
            Ok(Some(rev))
        })
    }

    fn upsert_upstream_pool(&self, pool_cfg: UpstreamPoolConfig) -> StoreFuture<'_, Revision> {
        Box::pin(async move {
            let _commit_guard = self.edge_commit_lock.lock().await;
            let payload_json = serde_json::to_string(&pool_cfg)?;
            let pool_id = pool_cfg.id.as_str().to_owned();
            let tenant_id = pool_cfg.tenant_id.as_str().to_owned();
            let rev = {
                let mut conn = self.pool.checkout().await?;
                let txn = conn.client_mut()?.transaction().await?;
                txn.execute(
                    "INSERT INTO ctrl_upstreams (id, tenant_id, payload_json) VALUES ($1, $2, $3)
                     ON CONFLICT (id) DO UPDATE
                     SET tenant_id = EXCLUDED.tenant_id, payload_json = EXCLUDED.payload_json",
                    &[&pool_id, &tenant_id, &payload_json],
                )
                .await?;
                let event =
                    append_pg_changelog(&txn, CtrlDeltaOp::UpsertUpstream(Box::new(pool_cfg)))
                        .await?;
                validate_pg_edge_commit(&txn, &event).await?;
                txn.commit().await?;
                event.revision
            };
            self.notify_local(rev);
            Ok(rev)
        })
    }

    fn get_upstream_pool(
        &self,
        id: &UpstreamPoolId,
    ) -> StoreFuture<'_, Option<UpstreamPoolConfig>> {
        let id = id.clone();
        Box::pin(async move {
            let conn = self.pool.checkout().await?;
            let row = conn
                .client()?
                .query_opt(
                    "SELECT payload_json FROM ctrl_upstreams WHERE id = $1",
                    &[&id.as_str()],
                )
                .await?;
            row.map(|r| serde_json::from_str(r.get::<_, &str>(0)))
                .transpose()
                .map_err(Into::into)
        })
    }

    fn list_upstream_pools(
        &self,
        tenant_id: Option<&TenantId>,
    ) -> StoreFuture<'_, Vec<UpstreamPoolConfig>> {
        let tenant_id = tenant_id.map(|t| t.as_str().to_owned());
        Box::pin(async move {
            let conn = self.pool.checkout().await?;
            let rows = match tenant_id {
                Some(ref tid) => {
                    conn.client()?
                        .query(
                            "SELECT payload_json FROM ctrl_upstreams WHERE tenant_id = $1 ORDER BY id ASC",
                            &[tid],
                        )
                        .await?
                }
                None => {
                    conn.client()?
                        .query("SELECT payload_json FROM ctrl_upstreams ORDER BY id ASC", &[])
                        .await?
                }
            };
            rows.into_iter()
                .map(|r| serde_json::from_str(r.get::<_, &str>(0)).map_err(StoreError::from))
                .collect()
        })
    }

    fn delete_upstream_pool(&self, id: &UpstreamPoolId) -> StoreFuture<'_, Option<Revision>> {
        let id = id.clone();
        Box::pin(async move {
            let _commit_guard = self.edge_commit_lock.lock().await;
            let rev = {
                let mut conn = self.pool.checkout().await?;
                let txn = conn.client_mut()?.transaction().await?;
                let deleted = txn
                    .execute("DELETE FROM ctrl_upstreams WHERE id = $1", &[&id.as_str()])
                    .await?;
                if deleted == 0 {
                    txn.commit().await?;
                    return Ok(None);
                }
                let event = append_pg_changelog(&txn, CtrlDeltaOp::DeleteUpstream(id)).await?;
                validate_pg_edge_commit(&txn, &event).await?;
                txn.commit().await?;
                event.revision
            };
            self.notify_local(rev);
            Ok(Some(rev))
        })
    }

    fn upsert_waf_profile(&self, profile: WafProfileConfig) -> StoreFuture<'_, Revision> {
        Box::pin(async move {
            let _commit_guard = self.edge_commit_lock.lock().await;
            let payload_json = serde_json::to_string(&profile)?;
            let profile_id = profile.id.as_str().to_owned();
            let tenant_id = profile.tenant_id.as_ref().map(|t| t.as_str().to_owned());
            let rev = {
                let mut conn = self.pool.checkout().await?;
                let txn = conn.client_mut()?.transaction().await?;
                txn.execute(
                    "INSERT INTO ctrl_waf_profiles (id, tenant_id, payload_json) VALUES ($1, $2, $3)
                     ON CONFLICT (id) DO UPDATE
                     SET tenant_id = EXCLUDED.tenant_id, payload_json = EXCLUDED.payload_json",
                    &[&profile_id, &tenant_id, &payload_json],
                )
                .await?;
                let event =
                    append_pg_changelog(&txn, CtrlDeltaOp::UpsertWafProfile(Box::new(profile)))
                        .await?;
                validate_pg_edge_commit(&txn, &event).await?;
                txn.commit().await?;
                event.revision
            };
            self.notify_local(rev);
            Ok(rev)
        })
    }

    fn get_waf_profile(&self, id: &WafProfileId) -> StoreFuture<'_, Option<WafProfileConfig>> {
        let id = id.clone();
        Box::pin(async move {
            let conn = self.pool.checkout().await?;
            let row = conn
                .client()?
                .query_opt(
                    "SELECT payload_json FROM ctrl_waf_profiles WHERE id = $1",
                    &[&id.as_str()],
                )
                .await?;
            row.map(|r| serde_json::from_str(r.get::<_, &str>(0)))
                .transpose()
                .map_err(Into::into)
        })
    }

    fn list_waf_profiles(
        &self,
        tenant_id: Option<&TenantId>,
    ) -> StoreFuture<'_, Vec<WafProfileConfig>> {
        let tenant_id = tenant_id.map(|t| t.as_str().to_owned());
        Box::pin(async move {
            let conn = self.pool.checkout().await?;
            let rows = match tenant_id {
                Some(ref tid) => {
                    conn.client()?
                        .query(
                            "SELECT payload_json FROM ctrl_waf_profiles WHERE tenant_id = $1 ORDER BY id ASC",
                            &[tid],
                        )
                        .await?
                }
                None => {
                    conn.client()?
                        .query(
                            "SELECT payload_json FROM ctrl_waf_profiles ORDER BY id ASC",
                            &[],
                        )
                        .await?
                }
            };
            rows.into_iter()
                .map(|r| serde_json::from_str(r.get::<_, &str>(0)).map_err(StoreError::from))
                .collect()
        })
    }

    fn delete_waf_profile(&self, id: &WafProfileId) -> StoreFuture<'_, Option<Revision>> {
        let id = id.clone();
        Box::pin(async move {
            let _commit_guard = self.edge_commit_lock.lock().await;
            let rev = {
                let mut conn = self.pool.checkout().await?;
                let txn = conn.client_mut()?.transaction().await?;
                let deleted = txn
                    .execute(
                        "DELETE FROM ctrl_waf_profiles WHERE id = $1",
                        &[&id.as_str()],
                    )
                    .await?;
                if deleted == 0 {
                    txn.commit().await?;
                    return Ok(None);
                }
                let event = append_pg_changelog(&txn, CtrlDeltaOp::DeleteWafProfile(id)).await?;
                validate_pg_edge_commit(&txn, &event).await?;
                txn.commit().await?;
                event.revision
            };
            self.notify_local(rev);
            Ok(Some(rev))
        })
    }

    fn upsert_certificate(&self, cert: CertificateBundleDto) -> StoreFuture<'_, Revision> {
        Box::pin(async move {
            let _commit_guard = self.edge_commit_lock.lock().await;
            let payload_json = serde_json::to_string(&cert)?;
            let cert_id = cert.id.as_str().to_owned();
            let tenant_id = cert.tenant_id.as_str().to_owned();
            let rev = {
                let mut conn = self.pool.checkout().await?;
                let txn = conn.client_mut()?.transaction().await?;
                txn.execute(
                    "INSERT INTO ctrl_certs (id, tenant_id, payload_json) VALUES ($1, $2, $3)
                     ON CONFLICT (id) DO UPDATE
                     SET tenant_id = EXCLUDED.tenant_id, payload_json = EXCLUDED.payload_json",
                    &[&cert_id, &tenant_id, &payload_json],
                )
                .await?;
                let event =
                    append_pg_changelog(&txn, CtrlDeltaOp::UpsertCert(Box::new(cert))).await?;
                validate_pg_edge_commit(&txn, &event).await?;
                txn.commit().await?;
                event.revision
            };
            self.notify_local(rev);
            Ok(rev)
        })
    }

    fn get_certificate(&self, id: &CertId) -> StoreFuture<'_, Option<CertificateBundleDto>> {
        let id = id.clone();
        Box::pin(async move {
            let conn = self.pool.checkout().await?;
            let row = conn
                .client()?
                .query_opt(
                    "SELECT payload_json FROM ctrl_certs WHERE id = $1",
                    &[&id.as_str()],
                )
                .await?;
            row.map(|r| serde_json::from_str(r.get::<_, &str>(0)))
                .transpose()
                .map_err(Into::into)
        })
    }

    fn list_certificates(
        &self,
        tenant_id: Option<&TenantId>,
    ) -> StoreFuture<'_, Vec<CertificateBundleDto>> {
        let tenant_id = tenant_id.map(|t| t.as_str().to_owned());
        Box::pin(async move {
            let conn = self.pool.checkout().await?;
            let rows = match tenant_id {
                Some(ref tid) => conn
                    .client()?
                    .query(
                        "SELECT payload_json FROM ctrl_certs WHERE tenant_id = $1 ORDER BY id ASC",
                        &[tid],
                    )
                    .await?,
                None => {
                    conn.client()?
                        .query("SELECT payload_json FROM ctrl_certs ORDER BY id ASC", &[])
                        .await?
                }
            };
            rows.into_iter()
                .map(|r| serde_json::from_str(r.get::<_, &str>(0)).map_err(StoreError::from))
                .collect()
        })
    }

    fn delete_certificate(&self, id: &CertId) -> StoreFuture<'_, Option<Revision>> {
        let id = id.clone();
        Box::pin(async move {
            let _commit_guard = self.edge_commit_lock.lock().await;
            let rev = {
                let mut conn = self.pool.checkout().await?;
                let txn = conn.client_mut()?.transaction().await?;
                let deleted = txn
                    .execute("DELETE FROM ctrl_certs WHERE id = $1", &[&id.as_str()])
                    .await?;
                if deleted == 0 {
                    txn.commit().await?;
                    return Ok(None);
                }
                let event = append_pg_changelog(&txn, CtrlDeltaOp::DeleteCert(id)).await?;
                validate_pg_edge_commit(&txn, &event).await?;
                txn.commit().await?;
                event.revision
            };
            self.notify_local(rev);
            Ok(Some(rev))
        })
    }

    fn record_purge(&self, purge: PurgeRequest) -> StoreFuture<'_, Revision> {
        Box::pin(async move {
            let _commit_guard = self.edge_commit_lock.lock().await;
            let payload_json = serde_json::to_string(&purge)?;
            let site_id = purge.site_id.as_str().to_owned();
            let rev = {
                let mut conn = self.pool.checkout().await?;
                let txn = conn.client_mut()?.transaction().await?;
                let event = append_pg_changelog(&txn, CtrlDeltaOp::Purge(purge)).await?;
                let rev_i64 = to_pg_i64(event.revision.as_u64(), "revision")?;
                txn.execute(
                    "INSERT INTO ctrl_purges (revision, site_id, payload_json) VALUES ($1, $2, $3)",
                    &[&rev_i64, &site_id, &payload_json],
                )
                .await?;
                validate_pg_edge_commit(&txn, &event).await?;
                txn.commit().await?;
                event.revision
            };
            self.notify_local(rev);
            Ok(rev)
        })
    }

    fn list_purges(
        &self,
        site_id: Option<&SiteId>,
        limit: usize,
    ) -> StoreFuture<'_, Vec<PurgeRequest>> {
        let site_id = site_id.map(|s| s.as_str().to_owned());
        Box::pin(async move {
            let lim = i64::try_from(limit).unwrap_or(i64::MAX);
            let conn = self.pool.checkout().await?;
            let rows = match site_id {
                Some(ref sid) => {
                    conn.client()?
                        .query(
                            "SELECT payload_json FROM ctrl_purges
                             WHERE site_id = $1 ORDER BY revision DESC LIMIT $2",
                            &[sid, &lim],
                        )
                        .await?
                }
                None => {
                    conn.client()?
                        .query(
                            "SELECT payload_json FROM ctrl_purges ORDER BY revision DESC LIMIT $1",
                            &[&lim],
                        )
                        .await?
                }
            };
            rows.into_iter()
                .map(|r| serde_json::from_str(r.get::<_, &str>(0)).map_err(StoreError::from))
                .collect()
        })
    }

    fn record_prefetch(&self, prefetch: PrefetchRequest) -> StoreFuture<'_, Revision> {
        Box::pin(async move {
            let _commit_guard = self.edge_commit_lock.lock().await;
            let payload_json = serde_json::to_string(&prefetch)?;
            let site_id = prefetch.site_id.as_str().to_owned();
            let rev = {
                let mut conn = self.pool.checkout().await?;
                let txn = conn.client_mut()?.transaction().await?;
                let event = append_pg_changelog(&txn, CtrlDeltaOp::Prefetch(prefetch)).await?;
                let rev_i64 = to_pg_i64(event.revision.as_u64(), "revision")?;
                txn.execute(
                    "INSERT INTO ctrl_prefetches (revision, site_id, payload_json) VALUES ($1, $2, $3)",
                    &[&rev_i64, &site_id, &payload_json],
                )
                .await?;
                validate_pg_edge_commit(&txn, &event).await?;
                txn.commit().await?;
                event.revision
            };
            self.notify_local(rev);
            Ok(rev)
        })
    }

    fn list_prefetches(
        &self,
        site_id: Option<&SiteId>,
        limit: usize,
    ) -> StoreFuture<'_, Vec<PrefetchRequest>> {
        let site_id = site_id.map(|s| s.as_str().to_owned());
        Box::pin(async move {
            let lim = i64::try_from(limit).unwrap_or(i64::MAX);
            let conn = self.pool.checkout().await?;
            let rows = match site_id {
                Some(ref sid) => {
                    conn.client()?
                        .query(
                            "SELECT payload_json FROM ctrl_prefetches
                             WHERE site_id = $1 ORDER BY revision DESC LIMIT $2",
                            &[sid, &lim],
                        )
                        .await?
                }
                None => conn
                    .client()?
                    .query(
                        "SELECT payload_json FROM ctrl_prefetches ORDER BY revision DESC LIMIT $1",
                        &[&lim],
                    )
                    .await?,
            };
            rows.into_iter()
                .map(|r| serde_json::from_str(r.get::<_, &str>(0)).map_err(StoreError::from))
                .collect()
        })
    }

    fn create_join_token(&self, token: CreateJoinToken) -> StoreFuture<'_, JoinTokenInfo> {
        Box::pin(async move {
            let created_i64 = to_pg_i64(token.created_at_ms, "created_at_ms")?;
            let expires_i64 = to_pg_i64(token.expires_at_ms, "expires_at_ms")?;
            let node_str = token.node_id.as_ref().map(|n| n.as_str().to_owned());
            let hash_slice: &[u8] = &token.token_sha256;
            let conn = self.pool.checkout().await?;
            conn.client()?
                .execute(
                    "INSERT INTO ctrl_join_tokens
                     (token_id, token_sha256, node_id, created_at_ms, expires_at_ms, consumed)
                     VALUES ($1, $2, $3, $4, $5, FALSE)",
                    &[
                        &token.token_id,
                        &hash_slice,
                        &node_str,
                        &created_i64,
                        &expires_i64,
                    ],
                )
                .await?;
            Ok(JoinTokenInfo {
                token_id: token.token_id,
                node_id: token.node_id,
                created_at_ms: token.created_at_ms,
                expires_at_ms: token.expires_at_ms,
                consumed: false,
            })
        })
    }

    fn list_join_tokens(&self) -> StoreFuture<'_, Vec<JoinTokenInfo>> {
        Box::pin(async move {
            let conn = self.pool.checkout().await?;
            let rows = conn
                .client()?
                .query(
                    "SELECT token_id, node_id, created_at_ms, expires_at_ms, consumed
                     FROM ctrl_join_tokens ORDER BY created_at_ms ASC, token_id ASC",
                    &[],
                )
                .await?;
            let mut out = Vec::with_capacity(rows.len());
            for row in rows {
                let node_opt: Option<String> = row.get(1);
                out.push(JoinTokenInfo {
                    token_id: row.get(0),
                    node_id: node_opt.map(NodeId::new),
                    created_at_ms: from_pg_u64(row.get(2), "created_at_ms")?,
                    expires_at_ms: from_pg_u64(row.get(3), "expires_at_ms")?,
                    consumed: row.get(4),
                });
            }
            Ok(out)
        })
    }

    fn consume_join_token_and_enroll(
        &self,
        raw_join_token: &str,
        node_id: &NodeId,
        now_ms: u64,
    ) -> StoreFuture<'_, JoinTokenInfo> {
        let digest = sha256_bytes(raw_join_token.as_bytes());
        let node_id = node_id.clone();
        Box::pin(async move {
            let hash_slice: &[u8] = &digest;
            let mut conn = self.pool.checkout().await?;
            let txn = conn.client_mut()?.transaction().await?;

            let Some(row) = txn
                .query_opt(
                    "SELECT token_id, node_id, created_at_ms, expires_at_ms, consumed
                     FROM ctrl_join_tokens
                     WHERE token_sha256 = $1
                     FOR UPDATE",
                    &[&hash_slice],
                )
                .await?
            else {
                txn.commit().await?;
                return Err(StoreError::InvalidJoinToken);
            };

            let token_id: String = row.get(0);
            let bound_node: Option<String> = row.get(1);
            let created_at_ms = from_pg_u64(row.get(2), "created_at_ms")?;
            let expires_at_ms = from_pg_u64(row.get(3), "expires_at_ms")?;
            let consumed: bool = row.get(4);

            if consumed {
                txn.commit().await?;
                return Err(StoreError::JoinTokenAlreadyUsed);
            }
            if now_ms > expires_at_ms {
                txn.commit().await?;
                return Err(StoreError::JoinTokenExpired);
            }
            if let Some(ref expected) = bound_node
                && expected != node_id.as_str()
            {
                txn.commit().await?;
                return Err(StoreError::JoinTokenNodeMismatch {
                    expected: expected.clone(),
                    actual: node_id.to_string(),
                });
            }

            txn.execute(
                "UPDATE ctrl_join_tokens SET consumed = TRUE WHERE token_id = $1",
                &[&token_id],
            )
            .await?;

            let existing_node = txn
                .query_opt(
                    "SELECT payload_json FROM ctrl_nodes WHERE node_id = $1 FOR UPDATE",
                    &[&node_id.as_str()],
                )
                .await?;
            let node_status = match existing_node {
                Some(r) => {
                    let mut prev: NodeStatusDto = serde_json::from_str(r.get::<_, &str>(0))?;
                    prev.last_seen_ms = now_ms;
                    prev
                }
                None => NodeStatusDto {
                    node_id: node_id.clone(),
                    applied_rev: Revision::ZERO,
                    uptime_secs: 0,
                    active_conns: 0,
                    last_seen_ms: now_ms,
                    connected: false,
                    cert_not_after_unix: None,
                    capabilities: Vec::new(),
                },
            };
            let node_json = serde_json::to_string(&node_status)?;
            txn.execute(
                "INSERT INTO ctrl_nodes (node_id, payload_json) VALUES ($1, $2)
                 ON CONFLICT (node_id) DO UPDATE SET payload_json = EXCLUDED.payload_json",
                &[&node_id.as_str(), &node_json],
            )
            .await?;

            txn.commit().await?;
            Ok(JoinTokenInfo {
                token_id,
                node_id: bound_node.map(NodeId::new),
                created_at_ms,
                expires_at_ms,
                consumed: true,
            })
        })
    }

    fn upsert_node_status(&self, status: NodeStatusDto) -> StoreFuture<'_, ()> {
        Box::pin(async move {
            let payload_json = serde_json::to_string(&status)?;
            let conn = self.pool.checkout().await?;
            conn.client()?
                .execute(
                    "INSERT INTO ctrl_nodes (node_id, payload_json) VALUES ($1, $2)
                     ON CONFLICT (node_id) DO UPDATE SET payload_json = EXCLUDED.payload_json",
                    &[&status.node_id.as_str(), &payload_json],
                )
                .await?;
            Ok(())
        })
    }

    fn get_node(&self, node_id: &NodeId) -> StoreFuture<'_, Option<NodeStatusDto>> {
        let node_id = node_id.clone();
        Box::pin(async move {
            let conn = self.pool.checkout().await?;
            let row = conn
                .client()?
                .query_opt(
                    "SELECT payload_json FROM ctrl_nodes WHERE node_id = $1",
                    &[&node_id.as_str()],
                )
                .await?;
            row.map(|r| serde_json::from_str(r.get::<_, &str>(0)))
                .transpose()
                .map_err(Into::into)
        })
    }

    fn list_nodes(&self) -> StoreFuture<'_, Vec<NodeStatusDto>> {
        Box::pin(async move {
            let conn = self.pool.checkout().await?;
            let rows = conn
                .client()?
                .query(
                    "SELECT payload_json FROM ctrl_nodes ORDER BY node_id ASC",
                    &[],
                )
                .await?;
            rows.into_iter()
                .map(|r| serde_json::from_str(r.get::<_, &str>(0)).map_err(StoreError::from))
                .collect()
        })
    }

    fn load_acme_account(
        &self,
        account_id: &str,
    ) -> StoreFuture<'_, Option<StoredAcmeAccountRecord>> {
        let account_id = account_id.to_owned();
        Box::pin(async move {
            let conn = self.pool.checkout().await?;
            let row = conn
                .client()?
                .query_opt(
                    "SELECT payload_json FROM ctrl_acme_accounts WHERE account_id = $1",
                    &[&account_id],
                )
                .await?;
            row.map(|r| serde_json::from_str(r.get::<_, &str>(0)))
                .transpose()
                .map_err(Into::into)
        })
    }

    fn save_acme_account(&self, record: StoredAcmeAccountRecord) -> StoreFuture<'_, ()> {
        Box::pin(async move {
            let payload_json = serde_json::to_string(&record)?;
            let conn = self.pool.checkout().await?;
            conn.client()?
                .execute(
                    "INSERT INTO ctrl_acme_accounts (account_id, payload_json) VALUES ($1, $2)
                     ON CONFLICT (account_id) DO UPDATE SET payload_json = EXCLUDED.payload_json",
                    &[&record.account_id, &payload_json],
                )
                .await?;
            Ok(())
        })
    }

    fn load_acme_cert(&self, cert_name: &str) -> StoreFuture<'_, Option<StoredAcmeCertRecord>> {
        let cert_name = cert_name.to_owned();
        Box::pin(async move {
            let conn = self.pool.checkout().await?;
            let row = conn
                .client()?
                .query_opt(
                    "SELECT payload_json FROM ctrl_acme_certs WHERE cert_name = $1",
                    &[&cert_name],
                )
                .await?;
            row.map(|r| serde_json::from_str(r.get::<_, &str>(0)))
                .transpose()
                .map_err(Into::into)
        })
    }

    fn save_acme_cert(&self, record: StoredAcmeCertRecord) -> StoreFuture<'_, ()> {
        Box::pin(async move {
            let payload_json = serde_json::to_string(&record)?;
            let conn = self.pool.checkout().await?;
            conn.client()?
                .execute(
                    "INSERT INTO ctrl_acme_certs (cert_name, payload_json) VALUES ($1, $2)
                     ON CONFLICT (cert_name) DO UPDATE SET payload_json = EXCLUDED.payload_json",
                    &[&record.cert_name, &payload_json],
                )
                .await?;
            Ok(())
        })
    }

    fn list_acme_certs(&self) -> StoreFuture<'_, Vec<String>> {
        Box::pin(async move {
            let conn = self.pool.checkout().await?;
            let rows = conn
                .client()?
                .query(
                    "SELECT cert_name FROM ctrl_acme_certs ORDER BY cert_name ASC",
                    &[],
                )
                .await?;
            Ok(rows.into_iter().map(|r| r.get(0)).collect())
        })
    }

    fn load_acme_renewal_state(&self, cert_name: &str) -> StoreFuture<'_, Option<String>> {
        let cert_name = cert_name.to_owned();
        Box::pin(async move {
            let conn = self.pool.checkout().await?;
            let row = conn
                .client()?
                .query_opt(
                    "SELECT state_json FROM ctrl_acme_renewal_state WHERE cert_name = $1",
                    &[&cert_name],
                )
                .await?;
            Ok(row.map(|r| r.get(0)))
        })
    }

    fn save_acme_renewal_state(&self, cert_name: &str, state_json: &str) -> StoreFuture<'_, ()> {
        let cert_name = cert_name.to_owned();
        let state_json = state_json.to_owned();
        Box::pin(async move {
            let conn = self.pool.checkout().await?;
            conn.client()?
                .execute(
                    "INSERT INTO ctrl_acme_renewal_state (cert_name, state_json) VALUES ($1, $2)
                     ON CONFLICT (cert_name) DO UPDATE SET state_json = EXCLUDED.state_json",
                    &[&cert_name, &state_json],
                )
                .await?;
            Ok(())
        })
    }

    fn get_cluster_ca(&self) -> StoreFuture<'_, Option<ClusterCaState>> {
        Box::pin(async move {
            let conn = self.pool.checkout().await?;
            let row = conn
                .client()?
                .query_opt(
                    "SELECT ca_state_json FROM ctrl_cluster_meta WHERE id = 1",
                    &[],
                )
                .await?;
            match row.and_then(|r| r.get::<_, Option<String>>(0)) {
                Some(json) => Ok(Some(serde_json::from_str(&json)?)),
                None => Ok(None),
            }
        })
    }

    fn save_cluster_ca_if_absent(&self, state: ClusterCaState) -> StoreFuture<'_, ClusterCaState> {
        Box::pin(async move {
            let state_json = serde_json::to_string(&state)?;
            let mut conn = self.pool.checkout().await?;
            let txn = conn.client_mut()?.transaction().await?;
            let row = txn
                .query_one(
                    "SELECT ca_state_json FROM ctrl_cluster_meta WHERE id = 1 FOR UPDATE",
                    &[],
                )
                .await?;
            if let Some(existing) = row.get::<_, Option<String>>(0) {
                txn.commit().await?;
                return Ok(serde_json::from_str(&existing)?);
            }
            txn.execute(
                "UPDATE ctrl_cluster_meta SET ca_state_json = $1 WHERE id = 1",
                &[&state_json],
            )
            .await?;
            txn.commit().await?;
            Ok(state)
        })
    }

    fn set_cluster_ca(&self, state: ClusterCaState) -> StoreFuture<'_, ()> {
        Box::pin(async move {
            let state_json = serde_json::to_string(&state)?;
            let conn = self.pool.checkout().await?;
            conn.client()?
                .execute(
                    "UPDATE ctrl_cluster_meta SET ca_state_json = $1 WHERE id = 1",
                    &[&state_json],
                )
                .await?;
            Ok(())
        })
    }

    fn current_revision(&self) -> StoreFuture<'_, Revision> {
        Box::pin(async move {
            let conn = self.pool.checkout().await?;
            let row = conn
                .client()?
                .query_one(
                    "SELECT current_revision FROM ctrl_cluster_meta WHERE id = 1",
                    &[],
                )
                .await?;
            let rev = from_pg_u64(row.get(0), "current_revision")?;
            Ok(Revision::new(rev))
        })
    }

    fn list_events_since<'a>(
        &'a self,
        since: Revision,
        cipher: &'a EnvelopeCipher,
    ) -> StoreFuture<'a, DeltaResult> {
        Box::pin(async move {
            let mut conn = self.pool.checkout().await?;
            let txn = conn.client_mut()?.transaction().await?;
            txn.execute(
                "SET TRANSACTION ISOLATION LEVEL REPEATABLE READ READ ONLY",
                &[],
            )
            .await?;
            let meta_row = txn
                .query_one(
                    "SELECT current_revision, earliest_retained_revision
                     FROM ctrl_cluster_meta WHERE id = 1",
                    &[],
                )
                .await?;
            let current_rev = from_pg_u64(meta_row.get(0), "current_revision")?;
            let earliest_retained = from_pg_u64(meta_row.get(1), "earliest_retained_revision")?;

            if since.as_u64() > current_rev {
                txn.commit().await?;
                return Ok(DeltaResult::SnapshotRequired);
            }
            if since.as_u64() == current_rev {
                txn.commit().await?;
                return Ok(DeltaResult::Deltas(Vec::new()));
            }
            let needed_first = since.as_u64().saturating_add(1);
            if needed_first < earliest_retained {
                txn.commit().await?;
                return Ok(DeltaResult::SnapshotRequired);
            }

            let start_i64 = to_pg_i64(needed_first, "needed_first")?;
            let end_i64 = to_pg_i64(current_rev, "current_rev")?;
            let rows = txn
                .query(
                    "SELECT revision, op_json FROM ctrl_changelog
                     WHERE revision >= $1 AND revision <= $2
                     ORDER BY revision ASC",
                    &[&start_i64, &end_i64],
                )
                .await?;
            txn.commit().await?;

            let expected_count = usize::try_from(current_rev - since.as_u64())
                .map_err(|_| StoreError::RevisionOverflow)?;
            if rows.len() != expected_count {
                return Ok(DeltaResult::SnapshotRequired);
            }

            let mut projected = Vec::with_capacity(rows.len());
            for (idx, row) in rows.iter().enumerate() {
                let row_rev = from_pg_u64(row.get(0), "revision")?;
                let expected_rev = needed_first + u64::try_from(idx).unwrap_or(u64::MAX);
                if row_rev != expected_rev {
                    return Ok(DeltaResult::SnapshotRequired);
                }
                let ev: StoredRevisionEvent = serde_json::from_str(row.get::<_, &str>(1))?;
                projected.push(project_revision_event(&ev, cipher)?);
            }
            Ok(DeltaResult::Deltas(projected))
        })
    }

    fn build_edge_snapshot<'a>(
        &'a self,
        cipher: &'a EnvelopeCipher,
    ) -> StoreFuture<'a, EdgeClusterSnapshot> {
        Box::pin(async move {
            let mut conn = self.pool.checkout().await?;
            let txn = conn.client_mut()?.transaction().await?;
            txn.execute(
                "SET TRANSACTION ISOLATION LEVEL REPEATABLE READ READ ONLY",
                &[],
            )
            .await?;

            let meta_row = txn
                .query_one(
                    "SELECT current_revision, node_auth_epoch FROM ctrl_cluster_meta WHERE id = 1",
                    &[],
                )
                .await?;
            let current_rev = from_pg_u64(meta_row.get(0), "current_revision")?;
            let node_auth_epoch = from_pg_u64(meta_row.get(1), "node_auth_epoch")?;

            let site_rows = txn
                .query("SELECT payload_json FROM ctrl_sites ORDER BY id ASC", &[])
                .await?;
            let upstream_rows = txn
                .query(
                    "SELECT payload_json FROM ctrl_upstreams ORDER BY id ASC",
                    &[],
                )
                .await?;
            let waf_rows = txn
                .query(
                    "SELECT payload_json FROM ctrl_waf_profiles ORDER BY id ASC",
                    &[],
                )
                .await?;
            let cert_rows = txn
                .query("SELECT payload_json FROM ctrl_certs ORDER BY id ASC", &[])
                .await?;
            let purge_rows = txn
                .query(
                    "SELECT payload_json FROM ctrl_purges ORDER BY revision ASC",
                    &[],
                )
                .await?;
            txn.commit().await?;

            let mut sites = Vec::with_capacity(site_rows.len());
            for row in site_rows {
                let s: SiteConfig = serde_json::from_str(row.get::<_, &str>(0))?;
                sites.push(project_site(&s, cipher)?);
            }

            let mut upstreams = Vec::with_capacity(upstream_rows.len());
            for row in upstream_rows {
                let u: UpstreamPoolConfig = serde_json::from_str(row.get::<_, &str>(0))?;
                upstreams.push(project_upstream(&u, cipher)?);
            }

            let mut waf_profiles = Vec::with_capacity(waf_rows.len());
            for row in waf_rows {
                waf_profiles.push(serde_json::from_str(row.get::<_, &str>(0))?);
            }

            let mut certificates = Vec::with_capacity(cert_rows.len());
            for row in cert_rows {
                let c: CertificateBundleDto = serde_json::from_str(row.get::<_, &str>(0))?;
                certificates.push(project_certificate(&c, cipher)?);
            }

            let mut purge_watermarks = Vec::with_capacity(purge_rows.len());
            for row in purge_rows {
                purge_watermarks.push(serde_json::from_str(row.get::<_, &str>(0))?);
            }

            Ok(EdgeClusterSnapshot {
                revision: Revision::new(current_rev),
                sites,
                upstreams,
                waf_profiles,
                certificates,
                purge_watermarks,
                node_auth_epoch,
            })
        })
    }

    fn compact_changelog_before(&self, keep_from_rev: Revision) -> StoreFuture<'_, u64> {
        Box::pin(async move {
            let mut conn = self.pool.checkout().await?;
            let txn = conn.client_mut()?.transaction().await?;
            let row = txn
                .query_one(
                    "SELECT current_revision, earliest_retained_revision
                     FROM ctrl_cluster_meta WHERE id = 1 FOR UPDATE",
                    &[],
                )
                .await?;
            let current_rev = from_pg_u64(row.get(0), "current_revision")?;
            let prev_earliest = from_pg_u64(row.get(1), "earliest_retained_revision")?;
            let target = keep_from_rev
                .as_u64()
                .min(current_rev.saturating_add(1))
                .max(prev_earliest);
            let target_i64 = to_pg_i64(target, "earliest_retained_revision")?;
            txn.execute(
                "UPDATE ctrl_cluster_meta SET earliest_retained_revision = $1 WHERE id = 1",
                &[&target_i64],
            )
            .await?;
            let deleted = txn
                .execute(
                    "DELETE FROM ctrl_changelog WHERE revision < $1",
                    &[&target_i64],
                )
                .await?;
            txn.commit().await?;
            Ok(deleted)
        })
    }

    fn subscribe_revisions(&self) -> Option<broadcast::Receiver<Revision>> {
        Some(self.rev_tx.subscribe())
    }

    fn upsert_dns_zone(&self, zone: DnsZoneConfig) -> StoreFuture<'_, Revision> {
        Box::pin(async move {
            let payload_json = serde_json::to_string(&zone)?;
            let zone_id = zone.id.as_str().to_owned();
            let tenant_id = zone.tenant_id.as_str().to_owned();
            let origin = zone.canonical_origin();
            let rev = {
                let mut conn = self.pool.checkout().await?;
                let txn = conn.client_mut()?.transaction().await?;
                txn.execute(
                    "INSERT INTO ctrl_dns_zones (id, tenant_id, origin, payload_json) VALUES ($1, $2, $3, $4)
                     ON CONFLICT (id) DO UPDATE
                     SET tenant_id = EXCLUDED.tenant_id, origin = EXCLUDED.origin, payload_json = EXCLUDED.payload_json",
                    &[&zone_id, &tenant_id, &origin, &payload_json],
                )
                .await?;
                let rev =
                    append_pg_dns_changelog(&txn, StoredDnsDeltaOp::UpsertZone(Box::new(zone)))
                        .await?;
                txn.commit().await?;
                rev
            };
            self.notify_dns_local(rev);
            Ok(rev)
        })
    }

    fn get_dns_zone(&self, id: &DnsZoneId) -> StoreFuture<'_, Option<DnsZoneConfig>> {
        let id = id.clone();
        Box::pin(async move {
            let conn = self.pool.checkout().await?;
            let row = conn
                .client()?
                .query_opt(
                    "SELECT payload_json FROM ctrl_dns_zones WHERE id = $1",
                    &[&id.as_str()],
                )
                .await?;
            row.map(|r| serde_json::from_str(r.get::<_, &str>(0)))
                .transpose()
                .map_err(Into::into)
        })
    }

    fn list_dns_zones(&self, tenant_id: Option<&TenantId>) -> StoreFuture<'_, Vec<DnsZoneConfig>> {
        let tenant_id = tenant_id.map(|t| t.as_str().to_owned());
        Box::pin(async move {
            let conn = self.pool.checkout().await?;
            let rows = match tenant_id {
                Some(ref tid) => conn
                    .client()?
                    .query(
                        "SELECT payload_json FROM ctrl_dns_zones WHERE tenant_id = $1 ORDER BY id ASC",
                        &[tid],
                    )
                    .await?,
                None => conn
                    .client()?
                    .query(
                        "SELECT payload_json FROM ctrl_dns_zones ORDER BY id ASC",
                        &[],
                    )
                    .await?,
            };
            rows.into_iter()
                .map(|r| serde_json::from_str(r.get::<_, &str>(0)).map_err(StoreError::from))
                .collect()
        })
    }

    fn delete_dns_zone(&self, id: &DnsZoneId) -> StoreFuture<'_, Option<Revision>> {
        let id = id.clone();
        Box::pin(async move {
            let rev = {
                let mut conn = self.pool.checkout().await?;
                let txn = conn.client_mut()?.transaction().await?;
                let deleted = txn
                    .execute("DELETE FROM ctrl_dns_zones WHERE id = $1", &[&id.as_str()])
                    .await?;
                if deleted == 0 {
                    txn.commit().await?;
                    return Ok(None);
                }
                txn.execute(
                    "DELETE FROM ctrl_dns_records WHERE zone_id = $1",
                    &[&id.as_str()],
                )
                .await?;
                txn.execute(
                    "DELETE FROM ctrl_dnssec_keys WHERE zone_id = $1",
                    &[&id.as_str()],
                )
                .await?;
                let rev = append_pg_dns_changelog(&txn, StoredDnsDeltaOp::DeleteZone(id)).await?;
                txn.commit().await?;
                rev
            };
            self.notify_dns_local(rev);
            Ok(Some(rev))
        })
    }

    fn upsert_dns_record(&self, record: DnsRecordConfig) -> StoreFuture<'_, Revision> {
        Box::pin(async move {
            let payload_json = serde_json::to_string(&record)?;
            let record_id = record.id.as_str().to_owned();
            let zone_id = record.zone_id.as_str().to_owned();
            let tenant_id = record.tenant_id.as_str().to_owned();
            let rev = {
                let mut conn = self.pool.checkout().await?;
                let txn = conn.client_mut()?.transaction().await?;
                txn.execute(
                    "INSERT INTO ctrl_dns_records (id, zone_id, tenant_id, payload_json) VALUES ($1, $2, $3, $4)
                     ON CONFLICT (id) DO UPDATE
                     SET zone_id = EXCLUDED.zone_id, tenant_id = EXCLUDED.tenant_id, payload_json = EXCLUDED.payload_json",
                    &[&record_id, &zone_id, &tenant_id, &payload_json],
                )
                .await?;
                let rev =
                    append_pg_dns_changelog(&txn, StoredDnsDeltaOp::UpsertRecord(Box::new(record)))
                        .await?;
                txn.commit().await?;
                rev
            };
            self.notify_dns_local(rev);
            Ok(rev)
        })
    }

    fn get_dns_record(&self, id: &DnsRecordId) -> StoreFuture<'_, Option<DnsRecordConfig>> {
        let id = id.clone();
        Box::pin(async move {
            let conn = self.pool.checkout().await?;
            let row = conn
                .client()?
                .query_opt(
                    "SELECT payload_json FROM ctrl_dns_records WHERE id = $1",
                    &[&id.as_str()],
                )
                .await?;
            row.map(|r| serde_json::from_str(r.get::<_, &str>(0)))
                .transpose()
                .map_err(Into::into)
        })
    }

    fn list_dns_records(
        &self,
        zone_id: Option<&DnsZoneId>,
        tenant_id: Option<&TenantId>,
    ) -> StoreFuture<'_, Vec<DnsRecordConfig>> {
        let zone_id = zone_id.map(|z| z.as_str().to_owned());
        let tenant_id = tenant_id.map(|t| t.as_str().to_owned());
        Box::pin(async move {
            let conn = self.pool.checkout().await?;
            let rows = match (zone_id, tenant_id) {
                (Some(ref zid), Some(ref tid)) => {
                    conn.client()?
                        .query(
                            "SELECT payload_json FROM ctrl_dns_records WHERE zone_id = $1 AND tenant_id = $2 ORDER BY id ASC",
                            &[zid, tid],
                        )
                        .await?
                }
                (Some(ref zid), None) => {
                    conn.client()?
                        .query(
                            "SELECT payload_json FROM ctrl_dns_records WHERE zone_id = $1 ORDER BY id ASC",
                            &[zid],
                        )
                        .await?
                }
                (None, Some(ref tid)) => {
                    conn.client()?
                        .query(
                            "SELECT payload_json FROM ctrl_dns_records WHERE tenant_id = $1 ORDER BY id ASC",
                            &[tid],
                        )
                        .await?
                }
                (None, None) => {
                    conn.client()?
                        .query(
                            "SELECT payload_json FROM ctrl_dns_records ORDER BY id ASC",
                            &[],
                        )
                        .await?
                }
            };
            rows.into_iter()
                .map(|r| serde_json::from_str(r.get::<_, &str>(0)).map_err(StoreError::from))
                .collect()
        })
    }

    fn delete_dns_record(&self, id: &DnsRecordId) -> StoreFuture<'_, Option<Revision>> {
        let id = id.clone();
        Box::pin(async move {
            let rev = {
                let mut conn = self.pool.checkout().await?;
                let txn = conn.client_mut()?.transaction().await?;
                let deleted = txn
                    .execute(
                        "DELETE FROM ctrl_dns_records WHERE id = $1",
                        &[&id.as_str()],
                    )
                    .await?;
                if deleted == 0 {
                    txn.commit().await?;
                    return Ok(None);
                }
                let rev = append_pg_dns_changelog(&txn, StoredDnsDeltaOp::DeleteRecord(id)).await?;
                txn.commit().await?;
                rev
            };
            self.notify_dns_local(rev);
            Ok(Some(rev))
        })
    }

    fn upsert_gslb_pool(&self, pool_cfg: GslbPoolConfig) -> StoreFuture<'_, Revision> {
        Box::pin(async move {
            let payload_json = serde_json::to_string(&pool_cfg)?;
            let pool_id = pool_cfg.id.as_str().to_owned();
            let tenant_id = pool_cfg.tenant_id.as_str().to_owned();
            let rev = {
                let mut conn = self.pool.checkout().await?;
                let txn = conn.client_mut()?.transaction().await?;
                txn.execute(
                    "INSERT INTO ctrl_gslb_pools (id, tenant_id, payload_json) VALUES ($1, $2, $3)
                     ON CONFLICT (id) DO UPDATE
                     SET tenant_id = EXCLUDED.tenant_id, payload_json = EXCLUDED.payload_json",
                    &[&pool_id, &tenant_id, &payload_json],
                )
                .await?;
                let rev = append_pg_dns_changelog(
                    &txn,
                    StoredDnsDeltaOp::UpsertGslbPool(Box::new(pool_cfg)),
                )
                .await?;
                txn.commit().await?;
                rev
            };
            self.notify_dns_local(rev);
            Ok(rev)
        })
    }

    fn get_gslb_pool(&self, id: &GslbPoolId) -> StoreFuture<'_, Option<GslbPoolConfig>> {
        let id = id.clone();
        Box::pin(async move {
            let conn = self.pool.checkout().await?;
            let row = conn
                .client()?
                .query_opt(
                    "SELECT payload_json FROM ctrl_gslb_pools WHERE id = $1",
                    &[&id.as_str()],
                )
                .await?;
            row.map(|r| serde_json::from_str(r.get::<_, &str>(0)))
                .transpose()
                .map_err(Into::into)
        })
    }

    fn list_gslb_pools(
        &self,
        tenant_id: Option<&TenantId>,
    ) -> StoreFuture<'_, Vec<GslbPoolConfig>> {
        let tenant_id = tenant_id.map(|t| t.as_str().to_owned());
        Box::pin(async move {
            let conn = self.pool.checkout().await?;
            let rows = match tenant_id {
                Some(ref tid) => conn
                    .client()?
                    .query(
                        "SELECT payload_json FROM ctrl_gslb_pools WHERE tenant_id = $1 ORDER BY id ASC",
                        &[tid],
                    )
                    .await?,
                None => conn
                    .client()?
                    .query(
                        "SELECT payload_json FROM ctrl_gslb_pools ORDER BY id ASC",
                        &[],
                    )
                    .await?,
            };
            rows.into_iter()
                .map(|r| serde_json::from_str(r.get::<_, &str>(0)).map_err(StoreError::from))
                .collect()
        })
    }

    fn delete_gslb_pool(&self, id: &GslbPoolId) -> StoreFuture<'_, Option<Revision>> {
        let id = id.clone();
        Box::pin(async move {
            let rev = {
                let mut conn = self.pool.checkout().await?;
                let txn = conn.client_mut()?.transaction().await?;
                let deleted = txn
                    .execute("DELETE FROM ctrl_gslb_pools WHERE id = $1", &[&id.as_str()])
                    .await?;
                if deleted == 0 {
                    txn.commit().await?;
                    return Ok(None);
                }
                let rev =
                    append_pg_dns_changelog(&txn, StoredDnsDeltaOp::DeleteGslbPool(id)).await?;
                txn.commit().await?;
                rev
            };
            self.notify_dns_local(rev);
            Ok(Some(rev))
        })
    }

    fn upsert_dnssec_key(&self, key: DnssecKeyMaterial) -> StoreFuture<'_, Revision> {
        Box::pin(async move {
            let payload_json = serde_json::to_string(&key)?;
            let key_id = key.key_id.clone();
            let zone_id = key.zone_id.as_str().to_owned();
            let tenant_id = key.tenant_id.as_str().to_owned();
            let rev = {
                let mut conn = self.pool.checkout().await?;
                let txn = conn.client_mut()?.transaction().await?;
                txn.execute(
                    "INSERT INTO ctrl_dnssec_keys (key_id, zone_id, tenant_id, payload_json) VALUES ($1, $2, $3, $4)
                     ON CONFLICT (key_id) DO UPDATE
                     SET zone_id = EXCLUDED.zone_id, tenant_id = EXCLUDED.tenant_id, payload_json = EXCLUDED.payload_json",
                    &[&key_id, &zone_id, &tenant_id, &payload_json],
                )
                .await?;
                let rev =
                    append_pg_dns_changelog(&txn, StoredDnsDeltaOp::UpsertDnssecKey(Box::new(key)))
                        .await?;
                txn.commit().await?;
                rev
            };
            self.notify_dns_local(rev);
            Ok(rev)
        })
    }

    fn get_dnssec_key(&self, key_id: &str) -> StoreFuture<'_, Option<DnssecKeyMaterial>> {
        let key_id = key_id.to_owned();
        Box::pin(async move {
            let conn = self.pool.checkout().await?;
            let row = conn
                .client()?
                .query_opt(
                    "SELECT payload_json FROM ctrl_dnssec_keys WHERE key_id = $1",
                    &[&key_id],
                )
                .await?;
            row.map(|r| serde_json::from_str(r.get::<_, &str>(0)))
                .transpose()
                .map_err(Into::into)
        })
    }

    fn list_dnssec_keys(
        &self,
        zone_id: Option<&DnsZoneId>,
    ) -> StoreFuture<'_, Vec<DnssecKeyMaterial>> {
        let zone_id = zone_id.map(|z| z.as_str().to_owned());
        Box::pin(async move {
            let conn = self.pool.checkout().await?;
            let rows = match zone_id {
                Some(ref zid) => conn
                    .client()?
                    .query(
                        "SELECT payload_json FROM ctrl_dnssec_keys WHERE zone_id = $1 ORDER BY key_id ASC",
                        &[zid],
                    )
                    .await?,
                None => conn
                    .client()?
                    .query(
                        "SELECT payload_json FROM ctrl_dnssec_keys ORDER BY key_id ASC",
                        &[],
                    )
                    .await?,
            };
            rows.into_iter()
                .map(|r| serde_json::from_str(r.get::<_, &str>(0)).map_err(StoreError::from))
                .collect()
        })
    }

    fn delete_dnssec_key(&self, key_id: &str) -> StoreFuture<'_, Option<Revision>> {
        let key_id = key_id.to_owned();
        Box::pin(async move {
            let rev = {
                let mut conn = self.pool.checkout().await?;
                let txn = conn.client_mut()?.transaction().await?;
                let deleted = txn
                    .execute("DELETE FROM ctrl_dnssec_keys WHERE key_id = $1", &[&key_id])
                    .await?;
                if deleted == 0 {
                    txn.commit().await?;
                    return Ok(None);
                }
                let rev = append_pg_dns_changelog(&txn, StoredDnsDeltaOp::DeleteDnssecKey(key_id))
                    .await?;
                txn.commit().await?;
                rev
            };
            self.notify_dns_local(rev);
            Ok(Some(rev))
        })
    }

    fn delete_dnssec_keys_for_zone(
        &self,
        zone_id: &DnsZoneId,
    ) -> StoreFuture<'_, Option<Revision>> {
        let zone_id = zone_id.clone();
        Box::pin(async move {
            let rev = {
                let mut conn = self.pool.checkout().await?;
                let txn = conn.client_mut()?.transaction().await?;
                let deleted = txn
                    .execute(
                        "DELETE FROM ctrl_dnssec_keys WHERE zone_id = $1",
                        &[&zone_id.as_str()],
                    )
                    .await?;
                if deleted == 0 {
                    txn.commit().await?;
                    return Ok(None);
                }
                let rev = append_pg_dns_changelog(
                    &txn,
                    StoredDnsDeltaOp::DeleteDnssecKeysForZone(zone_id),
                )
                .await?;
                txn.commit().await?;
                rev
            };
            self.notify_dns_local(rev);
            Ok(Some(rev))
        })
    }

    fn upsert_geo_override(&self, rule: GeoOverrideRule) -> StoreFuture<'_, Revision> {
        Box::pin(async move {
            let payload_json = serde_json::to_string(&rule)?;
            let id = rule.id.clone();
            let rev = {
                let mut conn = self.pool.checkout().await?;
                let txn = conn.client_mut()?.transaction().await?;
                txn.execute(
                    "INSERT INTO ctrl_geo_overrides (id, payload_json) VALUES ($1, $2)
                     ON CONFLICT (id) DO UPDATE SET payload_json = EXCLUDED.payload_json",
                    &[&id, &payload_json],
                )
                .await?;
                let rev = append_pg_dns_changelog(&txn, StoredDnsDeltaOp::UpsertGeoOverride(rule))
                    .await?;
                txn.commit().await?;
                rev
            };
            self.notify_dns_local(rev);
            Ok(rev)
        })
    }

    fn get_geo_override(&self, id: &str) -> StoreFuture<'_, Option<GeoOverrideRule>> {
        let id = id.to_owned();
        Box::pin(async move {
            let conn = self.pool.checkout().await?;
            let row = conn
                .client()?
                .query_opt(
                    "SELECT payload_json FROM ctrl_geo_overrides WHERE id = $1",
                    &[&id],
                )
                .await?;
            row.map(|r| serde_json::from_str(r.get::<_, &str>(0)))
                .transpose()
                .map_err(Into::into)
        })
    }

    fn list_geo_overrides(&self) -> StoreFuture<'_, Vec<GeoOverrideRule>> {
        Box::pin(async move {
            let conn = self.pool.checkout().await?;
            let rows = conn
                .client()?
                .query(
                    "SELECT payload_json FROM ctrl_geo_overrides ORDER BY id ASC",
                    &[],
                )
                .await?;
            rows.into_iter()
                .map(|r| serde_json::from_str(r.get::<_, &str>(0)).map_err(StoreError::from))
                .collect()
        })
    }

    fn delete_geo_override(&self, id: &str) -> StoreFuture<'_, Option<Revision>> {
        let id = id.to_owned();
        Box::pin(async move {
            let rev = {
                let mut conn = self.pool.checkout().await?;
                let txn = conn.client_mut()?.transaction().await?;
                let deleted = txn
                    .execute("DELETE FROM ctrl_geo_overrides WHERE id = $1", &[&id])
                    .await?;
                if deleted == 0 {
                    txn.commit().await?;
                    return Ok(None);
                }
                let rev =
                    append_pg_dns_changelog(&txn, StoredDnsDeltaOp::DeleteGeoOverride(id)).await?;
                txn.commit().await?;
                rev
            };
            self.notify_dns_local(rev);
            Ok(Some(rev))
        })
    }

    fn current_dns_revision(&self) -> StoreFuture<'_, Revision> {
        Box::pin(async move {
            let conn = self.pool.checkout().await?;
            let row = conn
                .client()?
                .query_one(
                    "SELECT dns_current_revision FROM ctrl_cluster_meta WHERE id = 1",
                    &[],
                )
                .await?;
            let rev = from_pg_u64(row.get(0), "dns_current_revision")?;
            Ok(Revision::new(rev))
        })
    }

    fn list_dns_events_since<'a>(
        &'a self,
        since: Revision,
        cipher: &'a EnvelopeCipher,
    ) -> StoreFuture<'a, DnsDeltaResult> {
        Box::pin(async move {
            let mut conn = self.pool.checkout().await?;
            let txn = conn.client_mut()?.transaction().await?;
            txn.execute(
                "SET TRANSACTION ISOLATION LEVEL REPEATABLE READ READ ONLY",
                &[],
            )
            .await?;
            let meta_row = txn
                .query_one(
                    "SELECT dns_current_revision, dns_earliest_retained_revision
                     FROM ctrl_cluster_meta WHERE id = 1",
                    &[],
                )
                .await?;
            let current_rev = from_pg_u64(meta_row.get(0), "dns_current_revision")?;
            let earliest_retained = from_pg_u64(meta_row.get(1), "dns_earliest_retained_revision")?;

            if since.as_u64() > current_rev {
                txn.commit().await?;
                return Ok(DnsDeltaResult::SnapshotRequired);
            }
            if since.as_u64() == current_rev {
                txn.commit().await?;
                return Ok(DnsDeltaResult::Deltas(Vec::new()));
            }
            let needed_first = since.as_u64().saturating_add(1);
            if needed_first < earliest_retained {
                txn.commit().await?;
                return Ok(DnsDeltaResult::SnapshotRequired);
            }

            let start_i64 = to_pg_i64(needed_first, "needed_first")?;
            let end_i64 = to_pg_i64(current_rev, "current_rev")?;
            let rows = txn
                .query(
                    "SELECT revision, op_json FROM ctrl_dns_changelog
                     WHERE revision >= $1 AND revision <= $2
                     ORDER BY revision ASC",
                    &[&start_i64, &end_i64],
                )
                .await?;
            txn.commit().await?;

            let expected_count = usize::try_from(current_rev - since.as_u64())
                .map_err(|_| StoreError::RevisionOverflow)?;
            if rows.len() != expected_count {
                return Ok(DnsDeltaResult::SnapshotRequired);
            }

            let mut projected = Vec::with_capacity(rows.len());
            for (idx, row) in rows.iter().enumerate() {
                let row_rev = from_pg_u64(row.get(0), "revision")?;
                let expected_rev = needed_first + u64::try_from(idx).unwrap_or(u64::MAX);
                if row_rev != expected_rev {
                    return Ok(DnsDeltaResult::SnapshotRequired);
                }
                let ev: StoredDnsRevisionEvent = serde_json::from_str(row.get::<_, &str>(1))?;
                projected.push(project_dns_revision_event(&ev, cipher)?);
            }
            Ok(DnsDeltaResult::Deltas(projected))
        })
    }

    fn build_dns_snapshot<'a>(
        &'a self,
        cipher: &'a EnvelopeCipher,
    ) -> StoreFuture<'a, DnsClusterSnapshot> {
        Box::pin(async move {
            let mut conn = self.pool.checkout().await?;
            let txn = conn.client_mut()?.transaction().await?;
            txn.execute(
                "SET TRANSACTION ISOLATION LEVEL REPEATABLE READ READ ONLY",
                &[],
            )
            .await?;

            let meta_row = txn
                .query_one(
                    "SELECT dns_current_revision FROM ctrl_cluster_meta WHERE id = 1",
                    &[],
                )
                .await?;
            let current_rev = from_pg_u64(meta_row.get(0), "dns_current_revision")?;

            let zone_rows = txn
                .query(
                    "SELECT payload_json FROM ctrl_dns_zones ORDER BY id ASC",
                    &[],
                )
                .await?;
            let record_rows = txn
                .query(
                    "SELECT payload_json FROM ctrl_dns_records ORDER BY id ASC",
                    &[],
                )
                .await?;
            let pool_rows = txn
                .query(
                    "SELECT payload_json FROM ctrl_gslb_pools ORDER BY id ASC",
                    &[],
                )
                .await?;
            let key_rows = txn
                .query(
                    "SELECT payload_json FROM ctrl_dnssec_keys ORDER BY key_id ASC",
                    &[],
                )
                .await?;
            let geo_rows = txn
                .query(
                    "SELECT payload_json FROM ctrl_geo_overrides ORDER BY id ASC",
                    &[],
                )
                .await?;
            txn.commit().await?;

            let mut zones = Vec::with_capacity(zone_rows.len());
            for row in zone_rows {
                zones.push(serde_json::from_str(row.get::<_, &str>(0))?);
            }

            let mut records = Vec::with_capacity(record_rows.len());
            for row in record_rows {
                records.push(serde_json::from_str(row.get::<_, &str>(0))?);
            }

            let mut gslb_pools = Vec::with_capacity(pool_rows.len());
            for row in pool_rows {
                gslb_pools.push(serde_json::from_str(row.get::<_, &str>(0))?);
            }

            let mut dnssec_keys = Vec::with_capacity(key_rows.len());
            for row in key_rows {
                let k: DnssecKeyMaterial = serde_json::from_str(row.get::<_, &str>(0))?;
                dnssec_keys.push(project_dnssec_key(&k, cipher)?);
            }

            let mut geo_overrides = Vec::with_capacity(geo_rows.len());
            for row in geo_rows {
                geo_overrides.push(serde_json::from_str(row.get::<_, &str>(0))?);
            }

            Ok(DnsClusterSnapshot {
                revision: Revision::new(current_rev),
                zones,
                records,
                gslb_pools,
                dnssec_keys,
                geo_overrides,
                health: None,
            })
        })
    }

    fn compact_dns_changelog_before(&self, keep_from_rev: Revision) -> StoreFuture<'_, u64> {
        Box::pin(async move {
            let mut conn = self.pool.checkout().await?;
            let txn = conn.client_mut()?.transaction().await?;
            let row = txn
                .query_one(
                    "SELECT dns_current_revision, dns_earliest_retained_revision
                     FROM ctrl_cluster_meta WHERE id = 1 FOR UPDATE",
                    &[],
                )
                .await?;
            let current_rev = from_pg_u64(row.get(0), "dns_current_revision")?;
            let prev_earliest = from_pg_u64(row.get(1), "dns_earliest_retained_revision")?;
            let target = keep_from_rev
                .as_u64()
                .min(current_rev.saturating_add(1))
                .max(prev_earliest);
            let target_i64 = to_pg_i64(target, "dns_earliest_retained_revision")?;
            txn.execute(
                "UPDATE ctrl_cluster_meta SET dns_earliest_retained_revision = $1 WHERE id = 1",
                &[&target_i64],
            )
            .await?;
            let deleted = txn
                .execute(
                    "DELETE FROM ctrl_dns_changelog WHERE revision < $1",
                    &[&target_i64],
                )
                .await?;
            txn.commit().await?;
            Ok(deleted)
        })
    }

    fn subscribe_dns_revisions(&self) -> Option<broadcast::Receiver<Revision>> {
        Some(self.dns_rev_tx.subscribe())
    }

    fn try_acquire_named_lease(
        &self,
        lease_name: &str,
        holder: &str,
        ttl_secs: u64,
        now_ms: u64,
    ) -> StoreFuture<'_, bool> {
        let lease_name = lease_name.to_owned();
        let holder = holder.to_owned();
        Box::pin(async move {
            let now_i64 = to_pg_i64(now_ms, "now_ms")?;
            let expires_ms = now_ms.saturating_add(ttl_secs.saturating_mul(1000));
            let expires_i64 = to_pg_i64(expires_ms, "expires_at_ms")?;
            let conn = self.pool.checkout().await?;
            let row = conn
                .client()?
                .query_opt(
                    "INSERT INTO ctrl_leases (lease_name, holder, expires_at_ms)
                     VALUES ($1, $2, $3)
                     ON CONFLICT (lease_name) DO UPDATE
                     SET holder = EXCLUDED.holder, expires_at_ms = EXCLUDED.expires_at_ms
                     WHERE ctrl_leases.holder = EXCLUDED.holder
                        OR ctrl_leases.expires_at_ms <= $4
                     RETURNING holder",
                    &[&lease_name, &holder, &expires_i64, &now_i64],
                )
                .await?;
            Ok(row.is_some())
        })
    }

    fn release_lease(&self, lease_name: &str, holder: &str) -> StoreFuture<'_, bool> {
        let lease_name = lease_name.to_owned();
        let holder = holder.to_owned();
        Box::pin(async move {
            let conn = self.pool.checkout().await?;
            let affected = conn
                .client()?
                .execute(
                    "DELETE FROM ctrl_leases WHERE lease_name = $1 AND holder = $2",
                    &[&lease_name, &holder],
                )
                .await?;
            Ok(affected > 0)
        })
    }

    fn get_migration_state(&self) -> StoreFuture<'_, MigrationState> {
        Box::pin(async move {
            let mut conn = self.pool.checkout().await?;
            let txn = conn.client_mut()?.transaction().await?;
            let state = read_pg_migration_state(&txn).await?;
            txn.commit().await?;
            Ok(state)
        })
    }

    fn set_migration_committed(&self, committed: bool) -> StoreFuture<'_, MigrationState> {
        Box::pin(async move {
            let _commit_guard = self.edge_commit_lock.lock().await;
            let mut conn = self.pool.checkout().await?;
            let txn = conn.client_mut()?.transaction().await?;
            let mut state = read_pg_migration_state(&txn).await?;
            state.migration_committed = committed;
            write_pg_migration_state(&txn, &state).await?;
            txn.commit().await?;
            Ok(state)
        })
    }

    fn record_node_cache_epoch_ack(
        &self,
        node_id: &NodeId,
        cache_epoch: u64,
    ) -> StoreFuture<'_, ()> {
        let node_key = node_id.as_str().to_owned();
        Box::pin(async move {
            let mut conn = self.pool.checkout().await?;
            let txn = conn.client_mut()?.transaction().await?;
            let mut state = read_pg_migration_state(&txn).await?;
            let entry = state.node_epoch_acks.entry(node_key).or_insert(0);
            if cache_epoch > *entry {
                *entry = cache_epoch;
            }
            write_pg_migration_state(&txn, &state).await?;
            txn.commit().await?;
            Ok(())
        })
    }

    fn build_edge_snapshot_v2<'a>(
        &'a self,
        cipher: &'a EnvelopeCipher,
    ) -> StoreFuture<'a, EdgeClusterSnapshotV2> {
        Box::pin(async move {
            let mig = self.get_migration_state().await?;
            let snapshot = self.build_edge_snapshot(cipher).await?;
            Ok(EdgeClusterSnapshotV2 {
                snapshot,
                cache_epoch: mig.cache_epoch,
                earliest_valid_cache_epoch: mig.earliest_valid_cache_epoch,
            })
        })
    }

    fn build_dns_snapshot_v2<'a>(
        &'a self,
        cipher: &'a EnvelopeCipher,
    ) -> StoreFuture<'a, DnsClusterSnapshotV2> {
        Box::pin(async move {
            let mig = self.get_migration_state().await?;
            let snapshot = self.build_dns_snapshot(cipher).await?;
            Ok(DnsClusterSnapshotV2 {
                snapshot,
                cache_epoch: mig.cache_epoch,
            })
        })
    }

    fn compact_purge_history_with_epoch_gate(
        &self,
        keep_from_rev: Revision,
        fence_unconfirmed: bool,
    ) -> StoreFuture<'_, (u64, MigrationState)> {
        Box::pin(async move {
            let _commit_guard = self.edge_commit_lock.lock().await;
            let (removed, state, rev) = {
                let mut conn = self.pool.checkout().await?;
                let txn = conn.client_mut()?.transaction().await?;
                let mut state = read_pg_migration_state(&txn).await?;
                if !state.migration_committed {
                    return Err(StoreError::MigrationBlocked(
                        "cannot compact purge history across cache epochs before migration_committed".to_owned(),
                    ));
                }

                let node_rows = txn
                    .query(
                        "SELECT payload_json FROM ctrl_nodes ORDER BY node_id ASC",
                        &[],
                    )
                    .await?;
                let mut unconfirmed = Vec::new();
                for row in node_rows {
                    let node: NodeStatusDto = serde_json::from_str(row.get::<_, &str>(0))?;
                    let acked = state
                        .node_epoch_acks
                        .get(node.node_id.as_str())
                        .copied()
                        .unwrap_or(0);
                    if acked < state.cache_epoch {
                        unconfirmed.push(node.node_id.as_str().to_owned());
                    }
                }
                if !unconfirmed.is_empty() && !fence_unconfirmed {
                    return Err(StoreError::MigrationBlocked(format!(
                        "nodes have not confirmed cache_epoch {}: {:?}",
                        state.cache_epoch, unconfirmed
                    )));
                }

                let meta_row = txn
                    .query_one(
                        "SELECT current_revision, earliest_retained_revision, node_auth_epoch
                         FROM ctrl_cluster_meta WHERE id = 1 FOR UPDATE",
                        &[],
                    )
                    .await?;
                let current_rev = from_pg_u64(meta_row.get(0), "current_revision")?;
                let prev_earliest = from_pg_u64(meta_row.get(1), "earliest_retained_revision")?;
                let mut node_auth_epoch = from_pg_u64(meta_row.get(2), "node_auth_epoch")?;
                if !unconfirmed.is_empty() {
                    node_auth_epoch = node_auth_epoch.saturating_add(1);
                }

                let next_epoch = state.cache_epoch.saturating_add(1);
                state.cache_epoch = next_epoch;
                state.earliest_valid_cache_epoch = next_epoch;

                let target = keep_from_rev.as_u64().min(current_rev.saturating_add(1));
                let target_i64 = to_pg_i64(target, "keep_from_rev")?;
                let earliest_i64 =
                    to_pg_i64(target.max(prev_earliest), "earliest_retained_revision")?;
                let auth_i64 = to_pg_i64(node_auth_epoch, "node_auth_epoch")?;

                txn.execute(
                    "UPDATE ctrl_cluster_meta
                     SET earliest_retained_revision = $1, node_auth_epoch = $2
                     WHERE id = 1",
                    &[&earliest_i64, &auth_i64],
                )
                .await?;

                let removed = txn
                    .execute(
                        "DELETE FROM ctrl_purges WHERE revision < $1",
                        &[&target_i64],
                    )
                    .await?;
                txn.execute(
                    "DELETE FROM ctrl_changelog WHERE revision < $1",
                    &[&target_i64],
                )
                .await?;
                write_pg_migration_state(&txn, &state).await?;
                txn.commit().await?;
                (removed, state, Revision::new(current_rev))
            };
            self.notify_local(rev);
            Ok((removed, state))
        })
    }
}
