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
    fn compile(
        &self,
        generation: u64,
        revision: &mut FileRevision,
    ) -> Result<GatewaySnapshot, FileProviderError> {
        let config = config_digest(&self.path)?;
        let parsed = GatewayFileConfig::load_path(&self.path);
        revision.files = parsed
            .iter()
            .flat_map(|cfg| &cfg.certificates)
            .flat_map(|cert| {
                [
                    cert.cert_path.as_ref().filter(|_| cert.chain_pem.is_none()),
                    cert.key_path.as_ref().filter(|_| cert.key_pem.is_none()),
                ]
            })
            .flatten()
            .cloned()
            .collect();
        revision.digest = revision.fingerprint(config);
        let mut cfg = parsed?;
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
    revision: FileRevision,
    generation: Arc<AtomicU64>,
}

impl FileWatchProvider {
    /// Creates a new [`FileWatchProvider`].
    #[must_use]
    pub fn new(options: FileWatchOptions) -> Self {
        Self {
            options,
            revision: FileRevision::default(),
            generation: Arc::new(AtomicU64::new(0)),
        }
    }

    /// Loads, validates, and compiles the initial [`GatewaySnapshot`], recording its content hash.
    ///
    /// # Errors
    ///
    /// Returns [`FileProviderError`] if the initial config cannot be read, parsed, or validated.
    pub fn load_initial(&mut self) -> Result<GatewaySnapshot, FileProviderError> {
        let generation = self.generation.load(Ordering::Acquire) + 1;
        let snap = self.options.compile(generation, &mut self.revision)?;
        self.generation.store(generation, Ordering::Release);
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
        let mut revision = self.revision;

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

                if !forced {
                    let watched = revision.clone();
                    let path = opts.path.clone();
                    let scan = tokio::task::spawn_blocking(move || {
                        config_digest(&path)
                            .map(|config| watched.fingerprint(config) == watched.digest)
                    })
                    .await;
                    match scan {
                        Ok(Ok(true)) => continue,
                        Ok(Ok(false)) => (),
                        Ok(Err(err)) => {
                            if last_error_bg.lock().as_ref() != Some(&err.to_string()) {
                                record_err(&error_count_bg, &last_error_bg, &err);
                            }
                            revision.digest.clear();
                            continue;
                        }
                        Err(err) => {
                            tracing::warn!(%err, "gateway file scan failed");
                            continue;
                        }
                    }
                }
                if !opts.debounce.is_zero() {
                    tokio::time::sleep(opts.debounce).await;
                }
                let next_gen = generation_bg.load(Ordering::Acquire) + 1;
                let options = opts.clone();
                let mut candidate = revision.clone();
                let loaded = tokio::task::spawn_blocking(move || {
                    let result = options.compile(next_gen, &mut candidate);
                    (candidate, result)
                })
                .await;
                match loaded {
                    Ok((files, Ok(snap))) => {
                        revision = files;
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
                    Ok((files, Err(err))) => {
                        revision = files;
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

#[derive(Debug, Default, Clone)]
struct FileRevision {
    files: Arc<[PathBuf]>,
    digest: Vec<u8>,
}

impl FileRevision {
    fn fingerprint(&self, mut config: DigestContext) -> Vec<u8> {
        for path in &*self.files {
            match fs::read(path) {
                Ok(bytes) => {
                    config.update(&bytes.len().to_le_bytes());
                    config.update(&bytes);
                }
                Err(error) => {
                    config.update(&usize::MAX.to_le_bytes());
                    config.update(&error.raw_os_error().unwrap_or_default().to_le_bytes());
                }
            }
        }
        config.finish().as_ref().to_vec()
    }
}

fn config_digest(path: &Path) -> Result<DigestContext, FileProviderError> {
    let mut ctx = DigestContext::new(&SHA256);
    let mut files = if path.is_dir() {
        collect_config_files(path)?
    } else {
        vec![path.to_path_buf()]
    };
    files.sort();
    for file in files {
        let bytes = fs::read(&file).map_err(|source| FileProviderError::Io {
            path: file.clone(),
            source,
        })?;
        ctx.update(file.as_os_str().as_encoded_bytes());
        ctx.update(&[0]);
        ctx.update(&bytes.len().to_le_bytes());
        ctx.update(&bytes);
    }
    Ok(ctx)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn referenced_pem_reloads_as_a_pair_and_retries_a_repaired_new_path()
    -> Result<(), Box<dyn std::error::Error>> {
        let dir = tempfile::tempdir()?;
        let main = dir.path().join("gateway.toml");
        let chain = dir.path().join("leaf.pem");
        let key = dir.path().join("key.pem");
        let configure = |key: &Path| {
            fs::write(
                &main,
                format!(
                    r#"
[[certificates]]
id = "frontend"
subjects = ["web.example.org"]
cert_path = "{}"
key_path = "{}"
"#,
                    chain.display(),
                    key.display()
                ),
            )
        };
        configure(&key)?;
        let (initial, _) = nozdormu_test_pki::server(["web.example.org"]);
        let (next, _) = nozdormu_test_pki::server(["*.example.org"]);
        let (wrong, _) = nozdormu_test_pki::server(["unrelated.example.org"]);
        fs::write(&chain, initial.chain.pem())?;
        fs::write(&key, initial.key_pem())?;
        let mut opts = FileWatchOptions::new(dir.path());
        opts.poll_interval = Duration::from_millis(50);
        opts.debounce = Duration::ZERO;
        let mut provider = FileWatchProvider::new(opts);
        let snapshot = provider.load_initial()?;
        assert_eq!(
            snapshot.certificates[0].not_after_unix,
            initial.chain.info()?.not_after
        );
        let (tx, mut rx) = mpsc::channel(8);
        let (shutdown, stop) = watch::channel(false);
        let handle = provider.spawn(tx, stop);
        let wait_error = async |count| {
            tokio::time::timeout(Duration::from_secs(3), async {
                while handle.error_count() < count {
                    tokio::time::sleep(Duration::from_millis(10)).await;
                }
            })
            .await
        };
        fs::write(&chain, next.chain.pem())?;
        wait_error(1).await?;
        assert_eq!(handle.generation(), 1);
        assert!(rx.try_recv().is_err());
        fs::write(&key, next.key_pem())?;
        let Some(ProviderEvent::FullSnapshot(snapshot)) =
            tokio::time::timeout(Duration::from_secs(3), rx.recv()).await?
        else {
            return Err("expected new certificate".into());
        };
        assert_eq!(snapshot.certificates[0].chain_pem, next.chain.pem());
        assert_eq!(snapshot.generation, 2);
        let replacement = dir.path().join("next.pem");
        configure(&replacement)?;
        wait_error(2).await?;
        fs::write(&chain, wrong.chain.pem())?;
        fs::write(&replacement, wrong.key_pem())?;
        wait_error(3).await?;
        assert_eq!(handle.generation(), 2);
        assert!(rx.try_recv().is_err());
        fs::write(&chain, initial.chain.pem())?;
        fs::write(&replacement, initial.key_pem())?;
        let Some(ProviderEvent::FullSnapshot(snapshot)) =
            tokio::time::timeout(Duration::from_secs(3), rx.recv()).await?
        else {
            return Err("expected recovered certificate".into());
        };
        assert_eq!(snapshot.certificates[0].chain_pem, initial.chain.pem());
        assert_eq!(snapshot.generation, 3);
        assert!(handle.last_error().is_none());
        shutdown.send(true)?;
        handle.join().await;
        Ok(())
    }
}
