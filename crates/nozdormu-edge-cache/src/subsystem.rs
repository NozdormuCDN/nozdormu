//! Lazy runtime lifecycle wrapper around [`CacheEngine`] with independent L1/L2 `NVMe` attach
//! and a 5-step race-free `detach_l2` teardown protocol.

use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use arc_swap::ArcSwapOption;
use parking_lot::{Mutex, RwLock};
use tokio::sync::{Mutex as AsyncMutex, watch};
use tokio::task::JoinHandle;

use crate::engine::{CacheConfig, CacheEngine};
use crate::error::CacheError;
use crate::purge::PrefetchFetcher;

/// Lazy, lock-free handle managing optional L1 in-memory and L2 `NVMe` [`CacheEngine`] tiers.
///
/// When dormant (`None`), zero shards, locks, `NVMe` file descriptors, or background prefetch tasks
/// are allocated.
pub struct CacheSubsystem {
    active: ArcSwapOption<CacheEngine>,
    base_config: RwLock<CacheConfig>,
    l2_attached: AtomicBool,
    lifecycle_lock: AsyncMutex<()>,
    prefetch_shutdown: Mutex<Option<watch::Sender<bool>>>,
    prefetch_task: AsyncMutex<Option<JoinHandle<()>>>,
}

impl std::fmt::Debug for CacheSubsystem {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CacheSubsystem")
            .field("active", &self.is_active())
            .field("l2_attached", &self.is_l2_attached())
            .finish_non_exhaustive()
    }
}

impl CacheSubsystem {
    /// Creates a dormant [`CacheSubsystem`] without opening [`CacheEngine`] or touching disk.
    #[must_use]
    pub fn dormant(base_config: CacheConfig) -> Self {
        Self {
            active: ArcSwapOption::empty(),
            base_config: RwLock::new(base_config),
            l2_attached: AtomicBool::new(false),
            lifecycle_lock: AsyncMutex::new(()),
            prefetch_shutdown: Mutex::new(None),
            prefetch_task: AsyncMutex::new(None),
        }
    }

    /// Wraps an already-opened [`CacheEngine`] as an active [`CacheSubsystem`].
    #[must_use]
    pub fn from_active(engine: Arc<CacheEngine>) -> Self {
        let has_l2 = engine.l2_store().is_some();
        Self {
            active: ArcSwapOption::from(Some(engine)),
            base_config: RwLock::new(CacheConfig::default()),
            l2_attached: AtomicBool::new(has_l2),
            lifecycle_lock: AsyncMutex::new(()),
            prefetch_shutdown: Mutex::new(None),
            prefetch_task: AsyncMutex::new(None),
        }
    }

    /// Returns a cloned handle to the active [`CacheEngine`], or `None` when dormant.
    #[must_use]
    pub fn current(&self) -> Option<Arc<CacheEngine>> {
        self.active.load_full()
    }

    /// Returns `true` when the L1 cache engine is currently active.
    #[must_use]
    pub fn is_active(&self) -> bool {
        self.active.load().is_some()
    }

    /// Returns `true` when the L2 `NVMe` region store is currently attached.
    #[must_use]
    pub fn is_l2_attached(&self) -> bool {
        self.l2_attached.load(Ordering::Acquire)
    }

    /// Updates the template [`CacheConfig`] used for future lazy activations.
    pub fn set_base_config(&self, config: CacheConfig) {
        *self.base_config.write() = config;
    }

    /// Starts the background prefetch worker if the cache engine is active and no worker is
    /// already running.
    pub fn start_prefetch_if_active(&self, fetcher: Arc<dyn PrefetchFetcher>) {
        let Some(engine) = self.current() else {
            return;
        };
        let mut shutdown_guard = self.prefetch_shutdown.lock();
        if shutdown_guard.is_some() {
            return;
        }
        let (tx, rx) = watch::channel(false);
        if let Some(handle) = engine.start_prefetch_worker(fetcher, rx) {
            *shutdown_guard = Some(tx);
            drop(shutdown_guard);
            if let Ok(mut task_guard) = self.prefetch_task.try_lock() {
                *task_guard = Some(handle);
            }
        }
    }

    /// Reconciles the cache subsystem across `Off` / `L1-Only` / `L1+L2 NVMe`.
    ///
    /// Executes the 5-step race-free teardown/detach protocol whenever disabling L1 or detaching
    /// L2 `NVMe`:
    /// 1. Invoke `on_before_drain` so callers withdraw routing bits from new requests.
    /// 2. Fence writes via [`CacheEngine::set_draining_readonly`].
    /// 3. Stop and await the background prefetch worker (on full L1 teardown).
    /// 4. Flush buffers, persist checkpoints, and close L2 FDs in `spawn_blocking`.
    /// 5. Clear the active `ArcSwapOption` handle (or reopen L1-only writes).
    ///
    /// # Errors
    ///
    /// Returns [`CacheError`] if opening, attaching, or detaching the cache tiers fails.
    pub async fn reconcile<F>(
        &self,
        want_l1: bool,
        want_l2: bool,
        l2_dir: Option<PathBuf>,
        prefetch_fetcher: Option<Arc<dyn PrefetchFetcher>>,
        on_before_drain: F,
    ) -> Result<(), CacheError>
    where
        F: FnOnce(),
    {
        let _guard = self.lifecycle_lock.lock().await;
        let current = self.active.load_full();

        if !want_l1 {
            // Case 1: Active -> Dormant (5-step teardown).
            on_before_drain();
            if let Some(engine) = current {
                engine.set_draining_readonly(true);
                self.stop_prefetch_locked().await;
                if self.l2_attached.load(Ordering::Acquire) || engine.l2_store().is_some() {
                    let engine_clone = Arc::clone(&engine);
                    let detach_res = tokio::task::spawn_blocking(move || engine_clone.detach_l2())
                        .await
                        .map_err(|err| {
                            CacheError::Config(format!("detach_l2 task panicked: {err}"))
                        })?;
                    detach_res?;
                    self.l2_attached.store(false, Ordering::Release);
                }
                self.active.store(None);
            }
            return Ok(());
        }

        if let Some(engine) = current {
            // Case 3: Active L1-Only <-> L1+L2 transition.
            let currently_l2 =
                self.l2_attached.load(Ordering::Acquire) || engine.l2_store().is_some();
            if want_l2 && !currently_l2 {
                let target_dir = l2_dir
                    .or_else(|| self.base_config.read().cache_dir.clone())
                    .ok_or_else(|| {
                        CacheError::Config(
                            "L2 NVMe cache requested without a configured cache_dir".to_owned(),
                        )
                    })?;
                let engine_clone = Arc::clone(&engine);
                tokio::task::spawn_blocking(move || engine_clone.attach_l2(target_dir))
                    .await
                    .map_err(|err| {
                        CacheError::Config(format!("attach_l2 task panicked: {err}"))
                    })??;
                self.l2_attached.store(true, Ordering::Release);
                engine.set_draining_readonly(false);
            } else if !want_l2 && currently_l2 {
                // 5-step L2-only detach keeping L1 alive.
                on_before_drain();
                engine.set_draining_readonly(true);
                let engine_clone = Arc::clone(&engine);
                let detach_res = tokio::task::spawn_blocking(move || engine_clone.detach_l2())
                    .await
                    .map_err(|err| CacheError::Config(format!("detach_l2 task panicked: {err}")))?;
                detach_res?;
                self.l2_attached.store(false, Ordering::Release);
                engine.set_draining_readonly(false);
            }
            if let Some(fetcher) = prefetch_fetcher {
                self.start_prefetch_locked(&engine, fetcher);
            }
            return Ok(());
        }

        // Case 2: Dormant -> L1-Only or L1+L2.
        let mut cfg = self.base_config.read().clone();
        cfg.enabled = true;
        cfg.cache_dir = if want_l2 {
            l2_dir.or(cfg.cache_dir)
        } else {
            None
        };
        let engine = Arc::new(
            tokio::task::spawn_blocking(move || CacheEngine::open(cfg))
                .await
                .map_err(|err| CacheError::Config(format!("cache open task panicked: {err}")))??,
        );
        let has_l2 = engine.l2_store().is_some();
        self.l2_attached.store(has_l2, Ordering::Release);
        self.active.store(Some(Arc::clone(&engine)));
        if let Some(fetcher) = prefetch_fetcher {
            self.start_prefetch_locked(&engine, fetcher);
        }
        Ok(())
    }

    /// Flushes L2 write buffers and persists checkpoints if the cache engine is active.
    ///
    /// # Errors
    ///
    /// Returns [`CacheError`] if checkpoint persistence fails.
    pub fn flush_and_checkpoint(&self) -> Result<(), CacheError> {
        if let Some(engine) = self.current() {
            engine.flush_and_checkpoint()?;
        }
        Ok(())
    }

    /// Stops any running prefetch worker and flushes L2 checkpoints on graceful shutdown.
    pub async fn shutdown(&self) {
        let _guard = self.lifecycle_lock.lock().await;
        self.stop_prefetch_locked().await;
        if let Some(engine) = self.current()
            && let Err(err) = engine.flush_and_checkpoint()
        {
            tracing::warn!(error = %err, "failed to flush L2 cache checkpoint on shutdown");
        }
    }

    fn start_prefetch_locked(&self, engine: &Arc<CacheEngine>, fetcher: Arc<dyn PrefetchFetcher>) {
        let mut shutdown_guard = self.prefetch_shutdown.lock();
        if shutdown_guard.is_some() {
            return;
        }
        let (tx, rx) = watch::channel(false);
        if let Some(handle) = engine.start_prefetch_worker(fetcher, rx) {
            *shutdown_guard = Some(tx);
            drop(shutdown_guard);
            if let Ok(mut task_guard) = self.prefetch_task.try_lock() {
                *task_guard = Some(handle);
            }
        }
    }

    async fn stop_prefetch_locked(&self) {
        let tx = self.prefetch_shutdown.lock().take();
        if let Some(tx) = tx {
            let _ = tx.send(true);
        }
        if let Some(handle) = self.prefetch_task.lock().await.take() {
            let _ = handle.await;
        }
    }
}

#[cfg(test)]
mod tests {
    use bytes::Bytes;

    use super::*;
    use crate::key::{ChunkKey, PrimaryKey, VarianceKey};

    #[test]
    fn dormant_subsystem_has_no_engine_and_zero_l2() {
        let sub = CacheSubsystem::dormant(CacheConfig::default());
        assert!(!sub.is_active());
        assert!(!sub.is_l2_attached());
        assert!(sub.current().is_none());
        assert!(sub.flush_and_checkpoint().is_ok());
    }

    #[tokio::test]
    async fn lifecycle_dormant_to_l1_to_l2_to_l1_to_dormant_with_inflight_reader() {
        let dir = tempfile::tempdir().expect("tempdir");
        let sub = CacheSubsystem::dormant(CacheConfig {
            enabled: false,
            shards: 4,
            l1_max_bytes: 4 * 1024 * 1024,
            l2_max_total_bytes: 64 * 1024 * 1024,
            l2_region_size_bytes: 1024 * 1024,
            l2_admission: crate::l1_s3fifo::L2AdmissionPolicy::Always,
            ..CacheConfig::default()
        });

        // 1. Dormant -> L1-Only
        sub.reconcile(true, false, None, None, || {})
            .await
            .expect("activate L1");
        assert!(sub.is_active());
        assert!(!sub.is_l2_attached());

        // 2. L1-Only -> L1+L2 NVMe
        let mut drained = false;
        sub.reconcile(true, true, Some(dir.path().to_path_buf()), None, || {
            drained = true;
        })
        .await
        .expect("attach L2");
        assert!(!drained);
        assert!(sub.is_active());
        assert!(sub.is_l2_attached());

        let engine = sub.current().expect("active engine");
        let pkey = PrimaryKey::compute("s1", "GET", "http", "example.com", "/asset.bin");
        let ckey = ChunkKey {
            cache_key: crate::key::CacheKey::new(pkey, VarianceKey::NONE),
            chunk_idx: 0,
        };
        engine.put_chunk(ckey, Bytes::from_static(b"hello-nvme"));

        // Hold an in-flight reader reference across L2 detach and full teardown.
        let inflight_reader = Arc::clone(&engine);
        drop(engine);

        // 3. L1+L2 -> L1-Only (5-step L2 detach)
        let mut detached_cb = false;
        sub.reconcile(true, false, None, None, || detached_cb = true)
            .await
            .expect("detach L2");
        assert!(detached_cb);
        assert!(sub.is_active());
        assert!(!sub.is_l2_attached());
        assert!(!inflight_reader.is_draining_readonly());
        assert_eq!(
            inflight_reader.get_chunk(&ckey),
            Some(Bytes::from_static(b"hello-nvme"))
        );

        // 4. L1-Only -> Dormant
        let mut off_cb = false;
        sub.reconcile(false, false, None, None, || off_cb = true)
            .await
            .expect("deactivate");
        assert!(off_cb);
        assert!(!sub.is_active());
        assert!(!sub.is_l2_attached());
        assert!(sub.current().is_none());
        assert!(inflight_reader.is_draining_readonly());

        // In-flight reader still completes without panicking.
        assert_eq!(
            inflight_reader.get_chunk(&ckey),
            Some(Bytes::from_static(b"hello-nvme"))
        );

        // 5. Reopen L1+L2 and confirm persisted checkpoint recovers cleanly.
        sub.reconcile(true, true, Some(dir.path().to_path_buf()), None, || {})
            .await
            .expect("reopen L1+L2");
        let reopened = sub.current().expect("reopened engine");
        assert!(reopened.l2_recovery_report().is_some());
        sub.shutdown().await;
    }
}
