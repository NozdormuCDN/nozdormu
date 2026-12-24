//! 3-tier adaptive request-body spooling and cut-through streaming for full-payload WAF Phase 2.
//!
//! - **Tier 1 (`<= 64 KiB`)** & **Tier 2 (`64 KiB ..= in_memory_limit_bytes`)**:
//!   zero extra copy in `Vec<Bytes>` while feeding chunks incrementally into `zephrys`.
//! - **Tier 3a (`> in_memory_limit_bytes`, [`WafOverflowMode::TempFile`], default)**:
//!   flushes to an unlinked temporary file inside `spool_dir` via `spawn_blocking`, immediately
//!   drops the in-memory `Vec<Bytes>`, continues streaming WAF inspection over the rest of the
//!   body, returns `403` with **0 bytes sent to origin** on block, and replays the file in `64 KiB`
//!   chunks with exact `Content-Length` on allow.
//! - **Tier 3b (`> in_memory_limit_bytes`, [`WafOverflowMode::CutThrough`], opt-in)**:
//!   forwards the already-inspected prefix and streams subsequent chunks to origin strictly after
//!   each chunk passes `waf_tx.write_request_body`, aborting the upstream stream on mid-stream block.

use std::fs::File;
use std::io::{Read as _, Seek as _, SeekFrom, Write as _};
use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::task::{Context, Poll};

use bytes::Bytes;
use hyper::body::{Body, Frame};
use nozdormu_edge_upstream::{BoxBody, UpstreamError};
use nozdormu_edge_waf::WafTransaction;
use serde::{Deserialize, Serialize};
use tokio::sync::{OwnedSemaphorePermit, Semaphore, mpsc};

/// Chunk size used when flushing to and replaying from a spooled temporary file (`64 KiB`).
pub(crate) const SPOOL_CHUNK_BYTES: usize = 64 * 1024;

/// Batch size for blocking spool read/write syscalls (`256 KiB` = `4 * SPOOL_CHUNK_BYTES`).
pub(crate) const SPOOL_IO_BATCH_BYTES: usize = 256 * 1024;

/// Default in-memory buffering ceiling before overflowing into Tier 3 (`1 MiB`).
pub const DEFAULT_WAF_IN_MEMORY_LIMIT_BYTES: usize = 1024 * 1024;

/// Default directory for unlinked WAF temporary body spool files.
pub const DEFAULT_WAF_SPOOL_DIR: &str = "/var/tmp/nozdormu-waf-spool";

/// Default maximum number of concurrent spooled request bodies.
pub const DEFAULT_MAX_CONCURRENT_SPOOLS: usize = 256;

/// Default global disk quota across all active spooled request bodies (`4 GiB`).
pub const DEFAULT_MAX_TOTAL_SPOOL_BYTES: u64 = 4 * 1024 * 1024 * 1024;

/// Strategy when a WAF-inspected request body exceeds `in_memory_limit_bytes`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum WafOverflowMode {
    /// Spool overflowing bodies to an unlinked temp file; guarantees 0 dirty bytes reach origin on block.
    #[default]
    TempFile,
    /// Forward inspected chunks to origin immediately and abort the upstream stream on mid-stream block.
    CutThrough,
}

/// Configuration for the 3-tier WAF Phase 2 request-body spooling governor.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WafSpoolConfig {
    /// Tier 2 in-memory limit (`Vec<Bytes>`) before overflowing to Tier 3.
    #[serde(default = "default_in_memory_limit_bytes")]
    pub in_memory_limit_bytes: usize,
    /// Tier 3 overflow mode (`temp_file` or `cut_through`).
    #[serde(default)]
    pub overflow_mode: WafOverflowMode,
    /// Directory where unlinked temp spool files are created.
    #[serde(default = "default_spool_dir")]
    pub spool_dir: PathBuf,
    /// Maximum number of concurrent active spooled bodies.
    #[serde(default = "default_max_concurrent_spools")]
    pub max_concurrent_spools: usize,
    /// Maximum aggregate bytes held across all active spooled bodies.
    #[serde(default = "default_max_total_spool_bytes")]
    pub max_total_spool_bytes: u64,
}

const fn default_in_memory_limit_bytes() -> usize {
    DEFAULT_WAF_IN_MEMORY_LIMIT_BYTES
}

fn default_spool_dir() -> PathBuf {
    PathBuf::from(DEFAULT_WAF_SPOOL_DIR)
}

const fn default_max_concurrent_spools() -> usize {
    DEFAULT_MAX_CONCURRENT_SPOOLS
}

const fn default_max_total_spool_bytes() -> u64 {
    DEFAULT_MAX_TOTAL_SPOOL_BYTES
}

impl Default for WafSpoolConfig {
    fn default() -> Self {
        Self {
            in_memory_limit_bytes: DEFAULT_WAF_IN_MEMORY_LIMIT_BYTES,
            overflow_mode: WafOverflowMode::TempFile,
            spool_dir: PathBuf::from(DEFAULT_WAF_SPOOL_DIR),
            max_concurrent_spools: DEFAULT_MAX_CONCURRENT_SPOOLS,
            max_total_spool_bytes: DEFAULT_MAX_TOTAL_SPOOL_BYTES,
        }
    }
}

/// Shared concurrency and disk-byte quota governor for Tier 3 temp-file spools.
#[derive(Debug)]
pub struct WafSpoolGovernor {
    config: WafSpoolConfig,
    semaphore: Arc<Semaphore>,
    active_bytes: AtomicU64,
}

impl WafSpoolGovernor {
    /// Creates a new [`WafSpoolGovernor`], creating `spool_dir` if absent and warning if it
    /// resides on an in-memory filesystem (`tmpfs` / `ramfs`).
    #[must_use]
    pub fn new(config: WafSpoolConfig) -> Self {
        let _ = std::fs::create_dir_all(&config.spool_dir);
        warn_if_ram_backed(&config.spool_dir);
        let permits = config.max_concurrent_spools.max(1);
        Self {
            config,
            semaphore: Arc::new(Semaphore::new(permits)),
            active_bytes: AtomicU64::new(0),
        }
    }

    /// Returns the active [`WafSpoolConfig`].
    #[must_use]
    pub const fn config(&self) -> &WafSpoolConfig {
        &self.config
    }

    /// Returns the configured spool directory path.
    #[must_use]
    pub fn spool_dir(&self) -> &Path {
        &self.config.spool_dir
    }

    /// Returns the total bytes currently reserved across all active spool files.
    #[must_use]
    pub fn active_bytes(&self) -> u64 {
        self.active_bytes.load(Ordering::Relaxed)
    }

    /// Attempts to acquire a concurrency permit and reserve `initial_bytes` from the global quota.
    #[must_use]
    pub fn try_begin_spool(self: &Arc<Self>, initial_bytes: u64) -> Option<SpoolQuotaGuard> {
        let permit = Arc::clone(&self.semaphore).try_acquire_owned().ok()?;
        let mut guard = SpoolQuotaGuard {
            _permit: permit,
            governor: Arc::clone(self),
            reserved_bytes: 0,
        };
        if !guard.try_add_bytes(initial_bytes) {
            return None;
        }
        Some(guard)
    }

    fn try_reserve_bytes(&self, delta: u64) -> bool {
        if delta == 0 {
            return true;
        }
        let max = self.config.max_total_spool_bytes;
        let mut cur = self.active_bytes.load(Ordering::Relaxed);
        loop {
            let Some(next) = cur.checked_add(delta) else {
                return false;
            };
            if next > max {
                return false;
            }
            match self.active_bytes.compare_exchange_weak(
                cur,
                next,
                Ordering::AcqRel,
                Ordering::Relaxed,
            ) {
                Ok(_) => return true,
                Err(observed) => cur = observed,
            }
        }
    }
}

/// RAII lease representing one active Tier 3 temp-file spool and its reserved byte count.
#[derive(Debug)]
pub struct SpoolQuotaGuard {
    _permit: OwnedSemaphorePermit,
    governor: Arc<WafSpoolGovernor>,
    reserved_bytes: u64,
}

impl SpoolQuotaGuard {
    /// Reserves an additional `delta` bytes against the global spool quota.
    #[must_use]
    pub fn try_add_bytes(&mut self, delta: u64) -> bool {
        if self.governor.try_reserve_bytes(delta) {
            self.reserved_bytes = self.reserved_bytes.saturating_add(delta);
            true
        } else {
            false
        }
    }
}

impl Drop for SpoolQuotaGuard {
    fn drop(&mut self) {
        if self.reserved_bytes > 0 {
            self.governor
                .active_bytes
                .fetch_sub(self.reserved_bytes, Ordering::AcqRel);
        }
    }
}

/// Opens an unlinked temporary file inside `spool_dir` and sequentially writes all `frames`.
/// Takes ownership of `frames` so the `Vec<Bytes>` memory is freed as soon as the flush completes.
pub(crate) async fn open_and_write_spool(
    spool_dir: PathBuf,
    frames: Vec<Bytes>,
) -> std::io::Result<File> {
    tokio::task::spawn_blocking(move || {
        std::fs::create_dir_all(&spool_dir)?;
        let mut file = tempfile::tempfile_in(&spool_dir)?;
        for chunk in frames {
            file.write_all(&chunk)?;
        }
        Ok(file)
    })
    .await
    .map_err(std::io::Error::other)?
}

/// Appends a batch of buffered `Bytes` frames to an existing spool file via `spawn_blocking`.
pub(crate) async fn write_spool_batch(mut file: File, batch: Vec<Bytes>) -> std::io::Result<File> {
    tokio::task::spawn_blocking(move || {
        for chunk in batch {
            file.write_all(&chunk)?;
        }
        Ok(file)
    })
    .await
    .map_err(std::io::Error::other)?
}

/// Streaming HTTP body that replays a spooled `std::fs::File` in `64 KiB` chunks (reading in
/// `256 KiB` blocking batches) and retains the [`SpoolQuotaGuard`] until EOF or drop.
pub(crate) struct SpooledFileBody {
    rx: mpsc::Receiver<Result<Frame<Bytes>, UpstreamError>>,
    remaining: u64,
    eof: bool,
    guard: Option<SpoolQuotaGuard>,
}

impl SpooledFileBody {
    /// Spawns a sequential `256 KiB`-batched blocking reader task slicing zero-copy `64 KiB`
    /// frames into a bounded `mpsc(2)` pipe.
    pub(crate) fn spawn(mut file: File, total_bytes: u64, guard: SpoolQuotaGuard) -> Self {
        let (tx, rx) = mpsc::channel(2);
        tokio::task::spawn(async move {
            let rewind = tokio::task::spawn_blocking(move || {
                file.seek(SeekFrom::Start(0))?;
                Ok::<File, std::io::Error>(file)
            })
            .await;
            let mut file = match rewind {
                Ok(Ok(f)) => f,
                Ok(Err(err)) => {
                    let _ = tx.send(Err(UpstreamError::Connect(err))).await;
                    return;
                }
                Err(err) => {
                    let _ = tx
                        .send(Err(UpstreamError::Protocol(format!(
                            "spool rewind task failed: {err}"
                        ))))
                        .await;
                    return;
                }
            };

            let mut buf = vec![0u8; SPOOL_IO_BATCH_BYTES];
            loop {
                if tx.is_closed() {
                    return;
                }
                let read_res = tokio::task::spawn_blocking(move || {
                    let n = file.read(&mut buf)?;
                    Ok::<(File, Vec<u8>, usize), std::io::Error>((file, buf, n))
                })
                .await;
                match read_res {
                    Ok(Ok((f, b, 0))) => {
                        let _ = (f, b);
                        return;
                    }
                    Ok(Ok((f, b, n))) => {
                        file = f;
                        let batch = Bytes::copy_from_slice(&b[..n]);
                        buf = b;
                        let mut offset = 0usize;
                        while offset < n {
                            let end = (offset + SPOOL_CHUNK_BYTES).min(n);
                            if tx
                                .send(Ok(Frame::data(batch.slice(offset..end))))
                                .await
                                .is_err()
                            {
                                return;
                            }
                            offset = end;
                        }
                    }
                    Ok(Err(err)) => {
                        let _ = tx.send(Err(UpstreamError::Connect(err))).await;
                        return;
                    }
                    Err(err) => {
                        let _ = tx
                            .send(Err(UpstreamError::Protocol(format!(
                                "spool read task failed: {err}"
                            ))))
                            .await;
                        return;
                    }
                }
            }
        });
        Self {
            rx,
            remaining: total_bytes,
            eof: false,
            guard: Some(guard),
        }
    }
}

impl Body for SpooledFileBody {
    type Data = Bytes;
    type Error = UpstreamError;

    fn poll_frame(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Self::Data>, Self::Error>>> {
        let this = self.get_mut();
        let poll = this.rx.poll_recv(cx);
        match poll {
            Poll::Ready(Some(Ok(ref frame))) => {
                if let Some(data) = frame.data_ref() {
                    this.remaining = this.remaining.saturating_sub(data.len() as u64);
                }
            }
            Poll::Ready(None | Some(Err(_))) => {
                this.remaining = 0;
                this.eof = true;
                this.guard = None;
            }
            Poll::Pending => {}
        }
        poll
    }

    fn is_end_stream(&self) -> bool {
        self.eof
    }

    fn size_hint(&self) -> hyper::body::SizeHint {
        hyper::body::SizeHint::with_exact(self.remaining)
    }
}

/// Opt-in cut-through streaming body that forwards already-inspected chunks upstream and inspects
/// subsequent downstream chunks strictly before forwarding them, aborting on mid-stream block.
pub(crate) struct CutThroughWafBody {
    rx: mpsc::Receiver<Result<Frame<Bytes>, UpstreamError>>,
}

impl CutThroughWafBody {
    /// Spawns the cut-through inspection task feeding a bounded `mpsc(2)` pipe.
    #[allow(clippy::too_many_lines)]
    pub(crate) fn spawn(
        prefix: Vec<Bytes>,
        mut downstream: BoxBody,
        mut waf_tx: WafTransaction,
        initial_bytes: usize,
        limit: usize,
    ) -> Self {
        use http_body_util::BodyExt as _;

        let (tx, rx) = mpsc::channel(2);
        tokio::task::spawn(async move {
            for frame in prefix {
                if tx.send(Ok(Frame::data(frame))).await.is_err() {
                    waf_tx.finish_logging();
                    return;
                }
            }

            let mut total_bytes = initial_bytes;
            let reject_on_limit = waf_tx.request_body_reject_on_limit();
            while let Some(frame_res) = downstream.frame().await {
                let frame = match frame_res {
                    Ok(f) => f,
                    Err(err) => {
                        waf_tx.finish_logging();
                        let _ = tx.send(Err(err)).await;
                        return;
                    }
                };
                let Some(data) = frame.into_data().ok().filter(|d| !d.is_empty()) else {
                    continue;
                };
                let next_total = total_bytes.saturating_add(data.len());
                if next_total > limit {
                    if reject_on_limit {
                        waf_tx.finish_logging();
                        let _ = tx
                            .send(Err(UpstreamError::Protocol(
                                "request body exceeded SecRequestBodyLimit".to_owned(),
                            )))
                            .await;
                        return;
                    }
                    let rem = limit.saturating_sub(total_bytes);
                    if rem > 0 {
                        match waf_tx.write_request_body(&data[..rem]) {
                            Ok((Some(intr), _)) => {
                                waf_tx.finish_logging();
                                let _ = tx
                                    .send(Err(UpstreamError::Protocol(format!(
                                        "cut-through WAF blocked rule {}",
                                        intr.rule_id
                                    ))))
                                    .await;
                                return;
                            }
                            Ok((None, _)) => {}
                            Err(err) => {
                                waf_tx.finish_logging();
                                let _ = tx
                                    .send(Err(UpstreamError::Protocol(format!(
                                        "cut-through WAF error: {err}"
                                    ))))
                                    .await;
                                return;
                            }
                        }
                    }
                    if tx.send(Ok(Frame::data(data))).await.is_err() {
                        waf_tx.finish_logging();
                        return;
                    }
                    break;
                }
                match waf_tx.write_request_body(&data) {
                    Ok((Some(intr), _)) => {
                        waf_tx.finish_logging();
                        let _ = tx
                            .send(Err(UpstreamError::Protocol(format!(
                                "cut-through WAF blocked rule {}",
                                intr.rule_id
                            ))))
                            .await;
                        return;
                    }
                    Ok((None, _)) => {}
                    Err(err) => {
                        waf_tx.finish_logging();
                        let _ = tx
                            .send(Err(UpstreamError::Protocol(format!(
                                "cut-through WAF error: {err}"
                            ))))
                            .await;
                        return;
                    }
                }
                total_bytes = next_total;
                if tx.send(Ok(Frame::data(data))).await.is_err() {
                    waf_tx.finish_logging();
                    return;
                }
            }

            match waf_tx.process_request_body() {
                Ok(Some(intr)) => {
                    waf_tx.finish_logging();
                    let _ = tx
                        .send(Err(UpstreamError::Protocol(format!(
                            "cut-through WAF blocked rule {} at EOF",
                            intr.rule_id
                        ))))
                        .await;
                }
                Ok(None) => {
                    waf_tx.finish_logging();
                }
                Err(err) => {
                    waf_tx.finish_logging();
                    let _ = tx
                        .send(Err(UpstreamError::Protocol(format!(
                            "cut-through WAF finalize error: {err}"
                        ))))
                        .await;
                }
            }
        });
        Self { rx }
    }
}

impl Body for CutThroughWafBody {
    type Data = Bytes;
    type Error = UpstreamError;

    fn poll_frame(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Self::Data>, Self::Error>>> {
        self.get_mut().rx.poll_recv(cx)
    }
}

fn warn_if_ram_backed(spool_dir: &Path) {
    let Ok(mounts) = std::fs::read_to_string("/proc/mounts") else {
        return;
    };
    let canonical = std::fs::canonicalize(spool_dir).unwrap_or_else(|_| spool_dir.to_path_buf());
    let path_str = canonical.to_string_lossy();
    let mut best_len = 0usize;
    let mut best_fstype: Option<&str> = None;
    let mut best_mount: Option<&str> = None;
    for line in mounts.lines() {
        let mut fields = line.split_whitespace();
        let _dev = fields.next();
        let Some(mount_point) = fields.next() else {
            continue;
        };
        let Some(fstype) = fields.next() else {
            continue;
        };
        if path_str.starts_with(mount_point) && mount_point.len() >= best_len {
            let boundary_ok = mount_point == "/"
                || path_str.len() == mount_point.len()
                || path_str.as_bytes().get(mount_point.len()) == Some(&b'/');
            if boundary_ok {
                best_len = mount_point.len();
                best_fstype = Some(fstype);
                best_mount = Some(mount_point);
            }
        }
    }
    if let (Some(fstype), Some(mount)) = (best_fstype, best_mount)
        && matches!(fstype, "tmpfs" | "ramfs")
    {
        tracing::warn!(
            spool_dir = %canonical.display(),
            mount_point = mount,
            fstype,
            "WAF spool directory is backed by an in-memory filesystem; large concurrent uploads will consume RAM"
        );
    }
}
