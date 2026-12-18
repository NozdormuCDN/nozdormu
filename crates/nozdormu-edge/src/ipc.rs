//! Shared IPC protocol definitions for `--role front` <-> `--role worker` handover.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::path::PathBuf;

use nozdormu_proto::EdgeClusterSnapshotV2;
use serde::{Deserialize, Serialize};
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};

/// Fixed binary header length for handed-over TCP client connections over `UnixStream`.
pub const TCP_HANDOFF_HEADER_LEN: usize = 58;
const TCP_HANDOFF_MAGIC: [u8; 4] = *b"NZT1";

/// Metadata framing a single client TCP connection handed from `Front` to `Worker`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TcpHandoffHeader {
    /// True if listener is HTTPS (`:443`), false if plain HTTP (`:80`).
    pub is_tls: bool,
    /// Client peer address.
    pub client_addr: SocketAddr,
    /// Local listener socket address owned by `Front`.
    pub local_addr: SocketAddr,
    /// Lease epoch authorizing the target `Worker` when this stream was accepted.
    pub lease_epoch: u64,
    /// Expected `Worker` incarnation.
    pub worker_incarnation: u64,
}

impl TcpHandoffHeader {
    /// Serializes this header into `58` bytes.
    #[must_use]
    pub fn encode(&self) -> [u8; TCP_HANDOFF_HEADER_LEN] {
        let mut buf = [0u8; TCP_HANDOFF_HEADER_LEN];
        buf[0..4].copy_from_slice(&TCP_HANDOFF_MAGIC);
        buf[4] = u8::from(self.is_tls);
        let mut fam = 0u8;
        match self.client_addr.ip() {
            IpAddr::V4(v4) => {
                buf[6..10].copy_from_slice(&v4.octets());
            }
            IpAddr::V6(v6) => {
                fam |= 0x01;
                buf[6..22].copy_from_slice(&v6.octets());
            }
        }
        buf[22..24].copy_from_slice(&self.client_addr.port().to_be_bytes());
        match self.local_addr.ip() {
            IpAddr::V4(v4) => {
                buf[24..28].copy_from_slice(&v4.octets());
            }
            IpAddr::V6(v6) => {
                fam |= 0x02;
                buf[24..40].copy_from_slice(&v6.octets());
            }
        }
        buf[5] = fam;
        buf[40..42].copy_from_slice(&self.local_addr.port().to_be_bytes());
        buf[42..50].copy_from_slice(&self.lease_epoch.to_be_bytes());
        buf[50..58].copy_from_slice(&self.worker_incarnation.to_be_bytes());
        buf
    }

    /// Reads and validates a [`TcpHandoffHeader`] from `stream`.
    ///
    /// # Errors
    ///
    /// Returns an I/O error on EOF, truncated read, or bad magic/family tag.
    pub async fn read_from<R: tokio::io::AsyncRead + Unpin>(
        stream: &mut R,
    ) -> std::io::Result<Self> {
        let mut buf = [0u8; TCP_HANDOFF_HEADER_LEN];
        stream.read_exact(&mut buf).await?;
        if buf[0..4] != TCP_HANDOFF_MAGIC {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "invalid TCP handoff magic",
            ));
        }
        let is_tls = buf[4] != 0;
        let client_is_v6 = (buf[5] & 0x01) != 0 || buf[5] == 6;
        let local_is_v6 = (buf[5] & 0x02) != 0 || buf[5] == 6;
        let client_ip = if client_is_v6 {
            let b: [u8; 16] = buf[6..22].try_into().map_err(|_| bad_hdr())?;
            IpAddr::V6(Ipv6Addr::from(b))
        } else {
            let b: [u8; 4] = buf[6..10].try_into().map_err(|_| bad_hdr())?;
            IpAddr::V4(Ipv4Addr::from(b))
        };
        let client_port = u16::from_be_bytes([buf[22], buf[23]]);
        let local_ip = if local_is_v6 {
            let b: [u8; 16] = buf[24..40].try_into().map_err(|_| bad_hdr())?;
            IpAddr::V6(Ipv6Addr::from(b))
        } else {
            let b: [u8; 4] = buf[24..28].try_into().map_err(|_| bad_hdr())?;
            IpAddr::V4(Ipv4Addr::from(b))
        };
        let local_port = u16::from_be_bytes([buf[40], buf[41]]);
        let lease_epoch = u64::from_be_bytes(buf[42..50].try_into().map_err(|_| bad_hdr())?);
        let worker_incarnation = u64::from_be_bytes(buf[50..58].try_into().map_err(|_| bad_hdr())?);
        Ok(Self {
            is_tls,
            client_addr: SocketAddr::new(client_ip, client_port),
            local_addr: SocketAddr::new(local_ip, local_port),
            lease_epoch,
            worker_incarnation,
        })
    }

    /// Writes this [`TcpHandoffHeader`] to `stream`.
    ///
    /// # Errors
    ///
    /// Returns an I/O error if writing fails.
    pub async fn write_to<W: tokio::io::AsyncWrite + Unpin>(
        &self,
        stream: &mut W,
    ) -> std::io::Result<()> {
        stream.write_all(&self.encode()).await
    }
}

fn bad_hdr() -> std::io::Error {
    std::io::Error::new(
        std::io::ErrorKind::InvalidData,
        "corrupt TCP handoff header",
    )
}

/// Bootstrap parameters assigned by `Front` for a single H3 router shard.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ShardBootstrap {
    /// Shard index (`0..shard_count`).
    pub shard_id: u16,
    /// `Front`'s bound Unix datagram socket path for this shard.
    pub front_dgram_path: PathBuf,
    /// External listener socket address represented by this shard.
    pub local_addr: SocketAddr,
    /// 32-byte `RouteKey` seed for CID generation.
    pub route_seed: [u8; 32],
}

/// Messages sent from `Worker` -> `Front` over `front_ctrl.sock`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum WorkerToFrontMsg {
    /// Initial worker registration after binding local IPC sockets.
    Hello {
        /// Monotonic or explicitly assigned worker incarnation.
        incarnation: u64,
        /// Worker's Unix stream socket accepting handed-over TCP connections.
        data_sock: PathBuf,
        /// Worker's per-shard Unix datagram socket paths (`>= 4`).
        h3_dgram_paths: Vec<PathBuf>,
        /// Whether worker internal pipelines are ready to serve traffic.
        ready: bool,
        /// Whether `WatchHub` registration/initial state readiness succeeded.
        watchhub_registered: bool,
        /// Latest applied revision.
        applied_rev: u64,
        /// Latest active `cache_epoch`.
        cache_epoch: u64,
        /// Hex-encoded binary SHA-256.
        binary_sha256: String,
    },
    /// Confirmation that worker prepared H3 shard endpoints and is ready for admission.
    PrepareAck {
        /// Handover operation ID.
        op_id: u64,
        /// Lease epoch assigned by `Front`.
        lease_epoch: u64,
        /// Worker incarnation.
        incarnation: u64,
        /// Worker readiness state.
        ready: bool,
        /// WatchHub registration state.
        watchhub_registered: bool,
        /// Optional snapshot to replicate read-only into draining worker.
        snapshot_v2: Option<EdgeClusterSnapshotV2>,
    },
    /// Draining worker's confirmation that active state & `Purge`/`cache_epoch` were synced read-only.
    ReadonlySyncAck {
        /// Handover operation ID.
        op_id: u64,
        /// Lease epoch.
        lease_epoch: u64,
        /// Draining worker incarnation.
        incarnation: u64,
        /// Applied revision after sync.
        applied_rev: u64,
        /// Cache epoch after sync.
        cache_epoch: u64,
        /// Flushed & persisted L2 checkpoint sequence number (`0` when L2 disabled).
        #[serde(default)]
        l2_checkpoint_seq: u64,
    },
    /// Draining worker's completion acknowledgement after active drain.
    DrainAck {
        /// Handover operation ID.
        op_id: u64,
        /// Lease epoch.
        lease_epoch: u64,
        /// Draining worker incarnation.
        incarnation: u64,
        /// True when both TCP connections and H3 endpoints reached natural idle.
        idle: bool,
        /// Remaining active TCP/H3 connections if `idle == false`.
        active_conns: u64,
    },
    /// Periodic status ping from worker to `Front`.
    StatusPing {
        /// Worker incarnation.
        incarnation: u64,
        /// Latest applied revision.
        applied_rev: u64,
        /// Active `cache_epoch`.
        cache_epoch: u64,
        /// Current active connections.
        active_conns: u64,
    },
}

/// Messages sent from `Front` -> `Worker` over `front_ctrl.sock`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum FrontToWorkerMsg {
    /// Stage 1 `Prepare`: configure H3 shard sockets & confirm readiness.
    Prepare {
        /// Monotonic handover operation ID.
        op_id: u64,
        /// Monotonic lease epoch.
        lease_epoch: u64,
        /// Per-shard CID router bootstrap parameters (`>= 4` shards).
        shard_bootstraps: Vec<ShardBootstrap>,
    },
    /// Stage 2 `LeaseHandover & Admit`: worker is now the sole admitted writer.
    Admit {
        /// Handover operation ID.
        op_id: u64,
        /// Lease epoch.
        lease_epoch: u64,
    },
    /// Active -> Draining full read-only state synchronization command.
    ReadonlySync {
        /// Handover operation ID.
        op_id: u64,
        /// Lease epoch of the new writer authorizing this sync.
        lease_epoch: u64,
        /// Authoritative cluster state (sites, upstreams, WAF, certs, Purge watermarks, `cache_epoch`).
        snapshot_v2: Option<EdgeClusterSnapshotV2>,
    },
    /// Stage 3 `Seal`: enter `draining_readonly`, reject new admissions, drain existing work.
    Seal {
        /// Handover operation ID.
        op_id: u64,
        /// Fenced lease epoch.
        lease_epoch: u64,
    },
    /// Stage 4 `Drain`: wait up to `timeout_ms` for natural idle completion.
    Drain {
        /// Handover operation ID.
        op_id: u64,
        /// Fenced lease epoch.
        lease_epoch: u64,
        /// Maximum drain wait budget in milliseconds.
        timeout_ms: u64,
    },
    /// Stage 5 `Retire`: all connections drained; exit cleanly.
    Retire {
        /// Handover operation ID.
        op_id: u64,
        /// Fenced lease epoch.
        lease_epoch: u64,
    },
    /// Lease/readiness rejection (`not-ready`, `late-ACK`, `WatchHub-register-fail`, etc.).
    Reject {
        /// Current authoritative lease epoch on `Front`.
        lease_epoch: u64,
        /// Human-readable diagnostic reason.
        reason: String,
    },
}

/// Handover protocol stage persisted in `handover.log` (`D1`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum HandoverStage {
    /// Crash recovery fence bump (`lease_epoch += 1`).
    Recovery,
    /// Stage 1: New worker prepared.
    Prepare,
    /// Stage 2: Lease transferred and new worker admitted.
    LeaseHandoverAndAdmit,
    /// Stage 3: Previous worker sealed (`draining_readonly`).
    Seal,
    /// Stage 4: Draining existing streams.
    Drain,
    /// Stage 5: Worker retired cleanly after natural idle.
    Retire,
    /// Handover aborted/rolled back safely.
    Rollback,
    /// Drain exceeded timeout; worker left non-retired.
    DrainTimeout,
}

/// Persistent JSON-lines phase log entry written & `sync_all()`'d by `Front`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HandoverLogEntry {
    /// Sequential entry counter.
    pub seq: u64,
    /// Handover operation identifier.
    pub op_id: u64,
    /// Lease epoch for this stage.
    pub lease_epoch: u64,
    /// Target worker incarnation.
    pub worker_incarnation: u64,
    /// Handover stage.
    pub stage: HandoverStage,
    /// Number of H3 router shards bound (`>= 4`).
    pub shard_count: usize,
    /// Final applied cluster revision at this stage (`0` in standalone).
    #[serde(default)]
    pub final_revision: u64,
    /// Active `cache_epoch` at this stage.
    #[serde(default)]
    pub cache_epoch: u64,
    /// L2 `NVMe` checkpoint sequence number flushed/confirmed at this stage.
    #[serde(default)]
    pub l2_checkpoint_seq: u64,
    /// Timestamp in Unix nanoseconds.
    pub ts_ns: u64,
    /// Short diagnostic label.
    pub detail: String,
}
