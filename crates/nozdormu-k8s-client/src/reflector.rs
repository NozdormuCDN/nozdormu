//! Generic Kubernetes `List -> Watch (allowWatchBookmarks) -> 410 Gone Relist` reflector with
//! initial-sync barrier and jittered exponential backoff.

use std::collections::BTreeMap;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::time::Duration;

use parking_lot::RwLock;
use tokio::sync::{Notify, watch};
use tokio::task::JoinHandle;

use crate::client::KubeClient;
use crate::error::KubeError;
use crate::types::KubeResource;

const MIN_BACKOFF: Duration = Duration::from_millis(100);
const MAX_BACKOFF: Duration = Duration::from_secs(10);

/// Key identifying a Kubernetes object in a [`ReflectorStore`].
pub type ObjectKey = (Option<String>, String);

/// In-memory synchronized snapshot cache maintained by a [`Reflector`].
#[derive(Debug)]
pub struct ReflectorStore<T> {
    items: RwLock<BTreeMap<ObjectKey, T>>,
    revision: AtomicU64,
    synced: AtomicBool,
    sync_notify: Notify,
}

impl<T: KubeResource> Default for ReflectorStore<T> {
    fn default() -> Self {
        Self::new()
    }
}

impl<T: KubeResource> ReflectorStore<T> {
    /// Creates a new empty, unsynced [`ReflectorStore`].
    #[must_use]
    pub fn new() -> Self {
        Self {
            items: RwLock::new(BTreeMap::new()),
            revision: AtomicU64::new(0),
            synced: AtomicBool::new(false),
            sync_notify: Notify::new(),
        }
    }

    /// Returns `true` after the initial `List` has completed.
    #[must_use]
    pub fn is_synced(&self) -> bool {
        self.synced.load(Ordering::Acquire)
    }

    /// Awaits completion of the initial `List` barrier.
    pub async fn wait_synced(&self) {
        while !self.is_synced() {
            let notified = self.sync_notify.notified();
            if self.is_synced() {
                return;
            }
            notified.await;
        }
    }

    /// Returns a monotonic change counter incremented on every relist or event mutation.
    #[must_use]
    pub fn revision(&self) -> u64 {
        self.revision.load(Ordering::Acquire)
    }

    /// Returns a cloned snapshot of all cached resources.
    #[must_use]
    pub fn list(&self) -> Vec<T> {
        self.items.read().values().cloned().collect()
    }

    /// Looks up a single resource by `(namespace, name)`.
    #[must_use]
    pub fn get(&self, namespace: Option<&str>, name: &str) -> Option<T> {
        let key = (namespace.map(str::to_owned), name.to_owned());
        self.items.read().get(&key).cloned()
    }

    fn replace_all(&self, new_items: Vec<T>) {
        let mut map = BTreeMap::new();
        for item in new_items {
            let meta = item.meta();
            map.insert((meta.namespace.clone(), meta.name.clone()), item);
        }
        *self.items.write() = map;
        self.revision.fetch_add(1, Ordering::Release);
        self.mark_synced();
    }

    fn upsert(&self, item: T) {
        let meta = item.meta();
        let key = (meta.namespace.clone(), meta.name.clone());
        self.items.write().insert(key, item);
        self.revision.fetch_add(1, Ordering::Release);
    }

    fn remove(&self, item: &T) {
        let meta = item.meta();
        let key = (meta.namespace.clone(), meta.name.clone());
        if self.items.write().remove(&key).is_some() {
            self.revision.fetch_add(1, Ordering::Release);
        }
    }

    fn mark_synced(&self) {
        if !self.synced.swap(true, Ordering::AcqRel) {
            self.sync_notify.notify_waiters();
        }
    }
}

/// Optional notification event emitted whenever a [`Reflector`] mutates its store.
#[derive(Debug, Clone)]
pub struct ReflectorChange<T> {
    /// Logical kind/tag supplied when spawning the reflector.
    pub kind: &'static str,
    /// Updated or deleted item when triggered by a single watch event (`None` on full relist).
    pub event_item: Option<T>,
}

/// Background controller loop syncing one Kubernetes collection into a [`ReflectorStore`].
#[derive(Debug)]
pub struct Reflector;

impl Reflector {
    /// Spawns a reflector watching `path` and syncing objects into `store`.
    ///
    /// When `optional_crd` is `true`, a `404 Not Found` on initial `List` marks `store` synced
    /// without blocking readiness (useful for optional CRDs like `UDPRoute` or `BackendTLSPolicy`).
    #[must_use]
    #[allow(clippy::too_many_lines)]
    pub fn spawn<T, F>(
        client: KubeClient,
        path: String,
        kind: &'static str,
        store: Arc<ReflectorStore<T>>,
        optional_crd: bool,
        on_change: F,
        mut shutdown: watch::Receiver<bool>,
    ) -> JoinHandle<()>
    where
        T: KubeResource,
        F: Fn(ReflectorChange<T>) + Send + Sync + 'static,
    {
        tokio::spawn(async move {
            let mut backoff = MIN_BACKOFF;
            let mut attempt: u64 = 0;
            loop {
                if *shutdown.borrow() {
                    break;
                }
                let list_res = tokio::select! {
                    r = client.list::<T>(&path) => r,
                    changed = shutdown.changed() => {
                        if changed.is_err() || *shutdown.borrow() {
                            break;
                        }
                        continue;
                    }
                };

                let list = match list_res {
                    Ok(l) => {
                        backoff = MIN_BACKOFF;
                        l
                    }
                    Err(err) if optional_crd && err.is_not_found() => {
                        store.mark_synced();
                        if wait_backoff(&mut shutdown, MAX_BACKOFF, &mut attempt).await {
                            break;
                        }
                        continue;
                    }
                    Err(err) => {
                        tracing::warn!(kind, path = %path, error = %err, "reflector list failed; backing off");
                        if wait_backoff(&mut shutdown, backoff, &mut attempt).await {
                            break;
                        }
                        backoff = (backoff * 2).min(MAX_BACKOFF);
                        continue;
                    }
                };

                let mut rv = list.metadata.resource_version.unwrap_or_default();
                store.replace_all(list.items);
                on_change(ReflectorChange {
                    kind,
                    event_item: None,
                });

                // Enter Watch loop using the List resourceVersion.
                let mut stream = match tokio::select! {
                    r = client.watch_stream(&path, &rv) => r,
                    changed = shutdown.changed() => {
                        if changed.is_err() || *shutdown.borrow() {
                            break;
                        }
                        continue;
                    }
                } {
                    Ok(s) => {
                        backoff = MIN_BACKOFF;
                        s
                    }
                    Err(err) if err.is_gone_410() => {
                        tracing::debug!(kind, path = %path, "watch returned 410 Gone; relisting immediately");
                        continue;
                    }
                    Err(err) => {
                        tracing::warn!(kind, path = %path, error = %err, "reflector watch connect failed; backing off");
                        if wait_backoff(&mut shutdown, backoff, &mut attempt).await {
                            break;
                        }
                        backoff = (backoff * 2).min(MAX_BACKOFF);
                        continue;
                    }
                };

                let mut need_relist = false;
                loop {
                    let next = tokio::select! {
                        ev = stream.next_event() => ev,
                        changed = shutdown.changed() => {
                            if changed.is_err() || *shutdown.borrow() {
                                return;
                            }
                            continue;
                        }
                    };
                    match next {
                        Ok(Some(ev)) => {
                            if let Some(new_rv) = ev
                                .object
                                .get("metadata")
                                .and_then(|m| m.get("resourceVersion"))
                                .and_then(serde_json::Value::as_str)
                            {
                                new_rv.clone_into(&mut rv);
                            }
                            match ev.kind.as_str() {
                                "BOOKMARK" => {}
                                "ADDED" | "MODIFIED" => {
                                    if let Ok(item) = serde_json::from_value::<T>(ev.object) {
                                        store.upsert(item.clone());
                                        on_change(ReflectorChange {
                                            kind,
                                            event_item: Some(item),
                                        });
                                    }
                                }
                                "DELETED" => {
                                    if let Ok(item) = serde_json::from_value::<T>(ev.object) {
                                        store.remove(&item);
                                        on_change(ReflectorChange {
                                            kind,
                                            event_item: Some(item),
                                        });
                                    }
                                }
                                other => {
                                    tracing::debug!(
                                        kind,
                                        event = other,
                                        "ignoring unknown watch event"
                                    );
                                }
                            }
                        }
                        Ok(None) => {
                            // Server closed watch cleanly; reconnect from latest `rv`.
                            break;
                        }
                        Err(KubeError::Gone410) => {
                            tracing::info!(kind, path = %path, "watch stream expired (410 Gone); relisting");
                            need_relist = true;
                            break;
                        }
                        Err(err) => {
                            tracing::warn!(kind, path = %path, error = %err, "watch stream error; reconnecting");
                            break;
                        }
                    }
                }
                if need_relist {
                    continue;
                }
                if wait_backoff(&mut shutdown, MIN_BACKOFF, &mut attempt).await {
                    break;
                }
            }
        })
    }
}

async fn wait_backoff(
    shutdown: &mut watch::Receiver<bool>,
    base: Duration,
    attempt: &mut u64,
) -> bool {
    *attempt = attempt.wrapping_add(1);
    let jitter_pct = 80 + ((*attempt).wrapping_mul(37) % 41); // 80%..120%
    let delay = Duration::from_millis(
        u64::try_from(base.as_millis())
            .unwrap_or(100)
            .saturating_mul(jitter_pct)
            / 100,
    );
    tokio::select! {
        () = tokio::time::sleep(delay) => false,
        changed = shutdown.changed() => changed.is_err() || *shutdown.borrow(),
    }
}
