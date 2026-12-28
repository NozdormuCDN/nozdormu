//! Content-hashed polling + `SIGHUP` hot-reload watcher with debounce and last-good rollback.

use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use aws_lc_rs::digest::{Context as DigestContext, SHA256};
use nozdormu_gateway_ir::{GatewaySnapshot, ProviderEvent};
use parking_lot::Mutex;
use tokio::sync::{Notify, mpsc, watch};
use tokio::task::JoinHandle;

use crate::error::FileProviderError;
use crate::schema::{GatewayFileConfig, collect_config_files};

/// Options controlling [`FileWatchProvider`].
#[derive(Debug, Clone)]
pub struct FileWatchOptions {
    /// Single `.toml`/`.yaml`/`.yml` file or directory of config fragments.
    pub path: PathBuf,
    /// Polling cadence for content fingerprint checks.
    pub poll_interval: Duration,
    /// Debounce window before reading and compiling after a detected change.
    pub debounce: Duration,
    /// Listen for Unix `SIGHUP` to trigger an immediate reload.
    pub enable_sighup: bool,
    #[doc = "Honor the process-wide automatic HTTPS kill switch before compiling any revision."]
    pub allow_automatic_https: bool,
}

impl FileWatchOptions {
    fn compile(&self, generation: u64) -> Result<GatewaySnapshot, FileProviderError> {
        let mut cfg = GatewayFileConfig::load_path(&self.path)?;
        if !self.allow_automatic_https {
            cfg.features.auto_tls = nozdormu_gateway_ir::GlobalFeatureMode::Off;
        }
        if !cfg.features.auto_tls.allows_activation() {
            cfg.auto_tls = None;
        }
        cfg.compile_to_snapshot(generation, generation)
    }

    /// Builds default watcher options for `path` (`500ms` poll, `150ms` debounce).
    #[must_use]
    pub fn new(path: impl Into<PathBuf>) -> Self {
        Self {
            path: path.into(),
            poll_interval: Duration::from_millis(500),
            debounce: Duration::from_millis(150),
            enable_sighup: false,
            allow_automatic_https: true,
        }
    }
}

/// Handle controlling a running [`FileWatchProvider`] background task.
#[derive(Debug)]
pub struct FileWatchHandle {
    reload_notify: Arc<Notify>,
    generation: Arc<AtomicU64>,
    reload_count: Arc<AtomicU64>,
    error_count: Arc<AtomicU64>,
    last_error: Arc<Mutex<Option<String>>>,
    task: JoinHandle<()>,
}

impl FileWatchHandle {
    /// Forces an immediate reload check (used by tests and admin endpoints).
    pub fn trigger_reload(&self) {
        self.reload_notify.notify_one();
    }

    /// Returns the latest successfully published snapshot generation.
    #[must_use]
    pub fn generation(&self) -> u64 {
        self.generation.load(Ordering::Acquire)
    }

    /// Returns the total number of successful reloads after startup.
    #[must_use]
    pub fn reload_count(&self) -> u64 {
        self.reload_count.load(Ordering::Acquire)
    }

    /// Returns the total number of failed reload attempts (where last-good config was kept).
    #[must_use]
    pub fn error_count(&self) -> u64 {
        self.error_count.load(Ordering::Acquire)
    }

    /// Returns the most recent reload error message, if any.
    #[must_use]
    pub fn last_error(&self) -> Option<String> {
        self.last_error.lock().clone()
    }

    /// Waits for the watcher task to exit after shutdown is signalled.
    pub async fn join(self) {
        let _ = self.task.await;
    }
}

/// Local TOML/YAML configuration watcher emitting validated [`ProviderEvent::FullSnapshot`]
/// updates and retaining the last good snapshot on invalid edits.
#[derive(Debug)]
pub struct FileWatchProvider {
    options: FileWatchOptions,
    last_digest: Vec<u8>,
    generation: Arc<AtomicU64>,
}

impl FileWatchProvider {
    /// Creates a new [`FileWatchProvider`].
    #[must_use]
    pub fn new(options: FileWatchOptions) -> Self {
        Self {
            options,
            last_digest: Vec::new(),
            generation: Arc::new(AtomicU64::new(0)),
        }
    }

    /// Loads, validates, and compiles the initial [`GatewaySnapshot`], recording its content hash.
    ///
    /// # Errors
    ///
    /// Returns [`FileProviderError`] if the initial config cannot be read, parsed, or validated.
    pub fn load_initial(&mut self) -> Result<GatewaySnapshot, FileProviderError> {
        let digest = compute_path_digest(&self.options.path)?;
        let generation = self.generation.fetch_add(1, Ordering::AcqRel) + 1;
        let snap = self.options.compile(generation)?;
        self.last_digest = digest;
        Ok(snap)
    }

    /// Spawns the background polling + optional `SIGHUP` watcher emitting validated snapshots to `tx`.
    #[must_use]
    #[allow(clippy::too_many_lines)]
    pub fn spawn(
        self,
        tx: mpsc::Sender<ProviderEvent>,
        mut shutdown: watch::Receiver<bool>,
    ) -> FileWatchHandle {
        let reload_notify = Arc::new(Notify::new());
        let reload_notify_bg = Arc::clone(&reload_notify);
        let generation = Arc::clone(&self.generation);
        let generation_bg = Arc::clone(&generation);
        let reload_count = Arc::new(AtomicU64::new(0));
        let reload_count_bg = Arc::clone(&reload_count);
        let error_count = Arc::new(AtomicU64::new(0));
        let error_count_bg = Arc::clone(&error_count);
        let last_error = Arc::new(Mutex::new(None));
        let last_error_bg = Arc::clone(&last_error);
        let opts = self.options;
        let mut last_digest = self.last_digest;

        let task = tokio::spawn(async move {
            let poll = opts.poll_interval.max(Duration::from_millis(50));
            let mut ticker = tokio::time::interval(poll);
            ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);

            #[cfg(unix)]
            let mut sighup = if opts.enable_sighup {
                tokio::signal::unix::signal(tokio::signal::unix::SignalKind::hangup()).ok()
            } else {
                None
            };

            loop {
                let mut forced = false;
                tokio::select! {
                    _ = ticker.tick() => {}
                    () = reload_notify_bg.notified() => {
                        forced = true;
                    }
                    () = wait_sighup(&mut sighup) => {
                        forced = true;
                    }
                    changed = shutdown.changed() => {
                        if changed.is_err() || *shutdown.borrow() {
                            break;
                        }
                    }
                }

                if *shutdown.borrow() {
                    break;
                }

                let cur_digest = match compute_path_digest(&opts.path) {
                    Ok(d) => d,
                    Err(err) => {
                        if forced {
                            record_err(&error_count_bg, &last_error_bg, &err);
                        }
                        continue;
                    }
                };
                if !forced && cur_digest == last_digest {
                    continue;
                }

                if !opts.debounce.is_zero() {
                    tokio::time::sleep(opts.debounce).await;
                }
                let final_digest = compute_path_digest(&opts.path).unwrap_or(cur_digest);
                let next_gen = generation_bg.load(Ordering::Acquire) + 1;
                let options = opts.clone();
                let load_res = tokio::task::spawn_blocking(move || options.compile(next_gen)).await;

                match load_res {
                    Ok(Ok(snap)) => {
                        last_digest = final_digest;
                        generation_bg.store(next_gen, Ordering::Release);
                        reload_count_bg.fetch_add(1, Ordering::Release);
                        *last_error_bg.lock() = None;
                        if tx
                            .send(ProviderEvent::FullSnapshot(Box::new(snap)))
                            .await
                            .is_err()
                        {
                            break;
                        }
                    }
                    Ok(Err(err)) => {
                        // Advance digest so we don't spam errors every poll tick for the same broken file.
                        last_digest = final_digest;
                        record_err(&error_count_bg, &last_error_bg, &err);
                        tracing::warn!(
                            path = %opts.path.display(),
                            error = %err,
                            "gateway file reload rejected; keeping last good snapshot"
                        );
                    }
                    Err(join_err) => {
                        tracing::warn!(error = %join_err, "gateway file reload task panicked");
                    }
                }
            }
        });

        FileWatchHandle {
            reload_notify,
            generation,
            reload_count,
            error_count,
            last_error,
            task,
        }
    }
}

fn record_err(
    error_count: &AtomicU64,
    last_error: &Mutex<Option<String>>,
    err: &FileProviderError,
) {
    error_count.fetch_add(1, Ordering::Release);
    *last_error.lock() = Some(err.to_string());
}

#[cfg(unix)]
async fn wait_sighup(sig: &mut Option<tokio::signal::unix::Signal>) {
    if let Some(s) = sig.as_mut() {
        let _ = s.recv().await;
    } else {
        std::future::pending::<()>().await;
    }
}

#[cfg(not(unix))]
async fn wait_sighup(_sig: &mut Option<()>) {
    std::future::pending::<()>().await;
}

fn compute_path_digest(path: &Path) -> Result<Vec<u8>, FileProviderError> {
    let mut ctx = DigestContext::new(&SHA256);
    if path.is_file() {
        let bytes = fs::read(path).map_err(|source| FileProviderError::Io {
            path: path.to_path_buf(),
            source,
        })?;
        ctx.update(path.to_string_lossy().as_bytes());
        ctx.update(&[0]);
        ctx.update(&bytes);
        return Ok(ctx.finish().as_ref().to_vec());
    }
    if !path.is_dir() {
        return Err(FileProviderError::Io {
            path: path.to_path_buf(),
            source: std::io::Error::new(std::io::ErrorKind::NotFound, "config path not found"),
        });
    }
    let mut files = collect_config_files(path)?;
    files.sort();
    for file in files {
        let bytes = fs::read(&file).map_err(|source| FileProviderError::Io {
            path: file.clone(),
            source,
        })?;
        ctx.update(file.to_string_lossy().as_bytes());
        ctx.update(&[0]);
        ctx.update(&bytes);
        ctx.update(&[0xFF]);
    }
    Ok(ctx.finish().as_ref().to_vec())
}
