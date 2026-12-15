//! O(1) timestamp `InvalidationWatermarks` (`Delete` / `Expire` across `ExactUrl`, `Prefix`,
//! `CacheTag`, and `EntireSite`) and deduplicated async background `PrefetchQueue`.

use std::collections::{HashMap, HashSet, VecDeque};
use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use nozdormu_proto::{PrefetchRequest, PurgeKind, PurgeMode, PurgeRequest, SiteId};
use parking_lot::{Mutex, RwLock};
use tokio::sync::{mpsc, watch};
use tokio::task::JoinHandle;

use crate::meta::ObjectMeta;

/// Result of checking [`InvalidationWatermarks`] against a cached [`ObjectMeta`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum InvalidationState {
    /// Entry has not been invalidated by any purge watermark.
    Valid,
    /// Entry was soft-expired (`PurgeMode::Expire`); retain body for conditional `304` revival.
    Expired,
    /// Entry was hard-deleted (`PurgeMode::Delete`); must not be served (even stale).
    Deleted,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
struct WatermarkStamp {
    ms: u64,
    seq: u64,
}

impl WatermarkStamp {
    fn update_max(&mut self, candidate: Self) {
        if candidate.ms > self.ms || (candidate.ms == self.ms && candidate.seq > self.seq) {
            *self = candidate;
        }
    }

    const fn invalidates(self, created_at_ms: u64, created_seq: u64) -> bool {
        if self.ms == 0 && self.seq == 0 {
            return false;
        }
        created_at_ms < self.ms || (created_at_ms == self.ms && created_seq < self.seq)
    }
}

#[derive(Debug, Clone, Copy, Default)]
struct WatermarkPair {
    delete: WatermarkStamp,
    expire: WatermarkStamp,
}

impl WatermarkPair {
    fn record(&mut self, mode: PurgeMode, stamp: WatermarkStamp) {
        match mode {
            PurgeMode::Delete => self.delete.update_max(stamp),
            PurgeMode::Expire => self.expire.update_max(stamp),
        }
    }

    fn merge_into(&self, created_at_ms: u64, created_seq: u64, acc: &mut InvalidationState) {
        if self.delete.invalidates(created_at_ms, created_seq) {
            *acc = InvalidationState::Deleted;
        } else if *acc == InvalidationState::Valid
            && self.expire.invalidates(created_at_ms, created_seq)
        {
            *acc = InvalidationState::Expired;
        }
    }
}

#[derive(Debug, Default)]
struct PrefixTrieNode {
    children: HashMap<u8, PrefixTrieNode>,
    stamp: Option<WatermarkPair>,
}

#[derive(Debug, Default)]
struct PrefixTrie {
    root: PrefixTrieNode,
}

impl PrefixTrie {
    fn insert(&mut self, prefix: &str, mode: PurgeMode, stamp: WatermarkStamp) {
        let mut cur = &mut self.root;
        for &b in prefix.as_bytes() {
            cur = cur.children.entry(b).or_default();
        }
        let pair = cur.stamp.get_or_insert_with(WatermarkPair::default);
        pair.record(mode, stamp);
    }

    fn check(&self, url: &str, created_at_ms: u64, created_seq: u64, acc: &mut InvalidationState) {
        let mut cur = &self.root;
        if let Some(pair) = &cur.stamp {
            pair.merge_into(created_at_ms, created_seq, acc);
            if *acc == InvalidationState::Deleted {
                return;
            }
        }
        for &b in url.as_bytes() {
            let Some(next) = cur.children.get(&b) else {
                break;
            };
            cur = next;
            if let Some(pair) = &cur.stamp {
                pair.merge_into(created_at_ms, created_seq, acc);
                if *acc == InvalidationState::Deleted {
                    return;
                }
            }
        }
    }
}

#[derive(Debug, Default)]
struct SiteWatermarks {
    entire_site: WatermarkPair,
    exact_urls: HashMap<String, WatermarkPair>,
    exact_order: VecDeque<String>,
    prefixes: PrefixTrie,
    tags: HashMap<String, WatermarkPair>,
    tag_order: VecDeque<String>,
}

const MAX_EXACT_WATERMARKS_PER_SITE: usize = 65_536;
const MAX_TAG_WATERMARKS_PER_SITE: usize = 32_768;

/// $O(1)$ invalidation watermark table enabling instant URL, prefix, `Cache-Tag`, and whole-site
/// `Delete` / `Expire` purges without scanning L1 arenas or L2 `NVMe` region files.
#[derive(Debug)]
pub struct InvalidationWatermarks {
    sites: RwLock<HashMap<String, SiteWatermarks>>,
    seq: AtomicU64,
}

impl Default for InvalidationWatermarks {
    fn default() -> Self {
        Self::new()
    }
}

impl InvalidationWatermarks {
    /// Creates an empty [`InvalidationWatermarks`] table.
    #[must_use]
    pub fn new() -> Self {
        Self {
            sites: RwLock::new(HashMap::new()),
            seq: AtomicU64::new(1),
        }
    }

    /// Allocates a strictly monotonic logical sequence number for newly stored or revived
    /// [`ObjectMeta`] entries.
    #[must_use]
    pub fn next_seq(&self) -> u64 {
        self.seq.fetch_add(1, Ordering::Relaxed)
    }

    /// Records a [`PurgeRequest`] in $O(1)$ time (bounded by target string length for prefixes).
    pub fn apply_purge(&self, req: &PurgeRequest) {
        let stamp = WatermarkStamp {
            ms: req.issued_at_ms,
            seq: self.next_seq(),
        };

        let mut sites = self.sites.write();
        let entry = sites.entry(req.site_id.as_str().to_owned()).or_default();

        match &req.kind {
            PurgeKind::EntireSite => {
                entry.entire_site.record(req.mode, stamp);
            }
            PurgeKind::ExactUrl(raw) => {
                let normalized = normalize_purge_path(raw);
                if let Some(pair) = entry.exact_urls.get_mut(&normalized) {
                    pair.record(req.mode, stamp);
                } else {
                    if entry.exact_urls.len() >= MAX_EXACT_WATERMARKS_PER_SITE
                        && let Some(oldest) = entry.exact_order.pop_front()
                    {
                        entry.exact_urls.remove(&oldest);
                    }
                    let mut pair = WatermarkPair::default();
                    pair.record(req.mode, stamp);
                    entry.exact_order.push_back(normalized.clone());
                    entry.exact_urls.insert(normalized, pair);
                }
            }
            PurgeKind::Prefix(raw) => {
                let normalized = normalize_purge_path(raw);
                entry.prefixes.insert(&normalized, req.mode, stamp);
            }
            PurgeKind::CacheTag(tag) => {
                let normalized = tag.trim().to_owned();
                if normalized.is_empty() {
                    return;
                }
                if let Some(pair) = entry.tags.get_mut(&normalized) {
                    pair.record(req.mode, stamp);
                } else {
                    if entry.tags.len() >= MAX_TAG_WATERMARKS_PER_SITE
                        && let Some(oldest) = entry.tag_order.pop_front()
                    {
                        entry.tags.remove(&oldest);
                    }
                    let mut pair = WatermarkPair::default();
                    pair.record(req.mode, stamp);
                    entry.tag_order.push_back(normalized.clone());
                    entry.tags.insert(normalized, pair);
                }
            }
        }
    }

    /// Evaluates whether `meta` is still valid, soft-expired (`304` revalidatable), or hard-deleted.
    #[must_use]
    pub fn check_meta(&self, meta: &ObjectMeta) -> InvalidationState {
        let sites = self.sites.read();
        let Some(site) = sites.get(&meta.site_id) else {
            return InvalidationState::Valid;
        };

        let mut state = InvalidationState::Valid;
        site.entire_site
            .merge_into(meta.created_at_ms, meta.created_seq, &mut state);
        if state == InvalidationState::Deleted {
            return state;
        }

        if let Some(pair) = site.exact_urls.get(&meta.url_key) {
            pair.merge_into(meta.created_at_ms, meta.created_seq, &mut state);
            if state == InvalidationState::Deleted {
                return state;
            }
        }

        site.prefixes.check(
            &meta.url_key,
            meta.created_at_ms,
            meta.created_seq,
            &mut state,
        );
        if state == InvalidationState::Deleted {
            return state;
        }

        for tag in &meta.cache_tags {
            if let Some(pair) = site.tags.get(tag) {
                pair.merge_into(meta.created_at_ms, meta.created_seq, &mut state);
                if state == InvalidationState::Deleted {
                    return state;
                }
            }
        }

        state
    }
}

/// Normalizes a purge target (`https://example.com/a/b?q=1` or `/a/b?q=1`) into a canonical
/// `/path?query` string matching `ObjectMeta::url_key`.
#[must_use]
pub fn normalize_purge_path(raw: &str) -> String {
    let trimmed = raw.trim();
    let without_scheme = trimmed
        .strip_prefix("https://")
        .or_else(|| trimmed.strip_prefix("http://"));
    if let Some(rest) = without_scheme {
        match rest.find('/') {
            Some(idx) => rest[idx..].to_owned(),
            None => "/".to_owned(),
        }
    } else if trimmed.starts_with('/') {
        trimmed.to_owned()
    } else if trimmed.is_empty() {
        "/".to_owned()
    } else {
        format!("/{trimmed}")
    }
}

/// A single deduplicated background warmup item dispatched from [`PrefetchQueue`].
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct PrefetchTask {
    /// Target site identifier.
    pub site_id: SiteId,
    /// Path+query or full URL to warm into cache.
    pub url: String,
}

/// Boxed future returned by [`PrefetchFetcher::warm`].
pub type PrefetchFuture<'a> = Pin<Box<dyn Future<Output = ()> + Send + 'a>>;

/// Callback implemented by the proxy layer to execute a background cache warmup fetch.
pub trait PrefetchFetcher: Send + Sync {
    /// Warms `task` into the cache engine.
    fn warm(&self, task: PrefetchTask) -> PrefetchFuture<'_>;
}

struct PrefetchState {
    inflight: HashSet<(String, String)>,
}

/// Deduplicated, bounded asynchronous background prefetch queue.
pub struct PrefetchQueue {
    tx: mpsc::Sender<PrefetchTask>,
    rx: Mutex<Option<mpsc::Receiver<PrefetchTask>>>,
    state: Arc<Mutex<PrefetchState>>,
}

impl std::fmt::Debug for PrefetchQueue {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PrefetchQueue").finish_non_exhaustive()
    }
}

impl PrefetchQueue {
    /// Creates a new bounded [`PrefetchQueue`] with `capacity` buffered items.
    #[must_use]
    pub fn new(capacity: usize) -> Self {
        let (tx, rx) = mpsc::channel(capacity.max(16));
        Self {
            tx,
            rx: Mutex::new(Some(rx)),
            state: Arc::new(Mutex::new(PrefetchState {
                inflight: HashSet::new(),
            })),
        }
    }

    /// Enqueues all URLs from a [`PrefetchRequest`], deduplicating any URL already queued or
    /// actively warming. Returns the number of newly enqueued tasks.
    pub fn enqueue(&self, req: &PrefetchRequest) -> usize {
        let mut added = 0usize;
        for url in &req.urls {
            let normalized = url.trim().to_owned();
            if normalized.is_empty() {
                continue;
            }
            let key = (req.site_id.as_str().to_owned(), normalized.clone());
            {
                let mut st = self.state.lock();
                if !st.inflight.insert(key.clone()) {
                    continue;
                }
            }
            let task = PrefetchTask {
                site_id: req.site_id.clone(),
                url: normalized,
            };
            if self.tx.try_send(task).is_ok() {
                added += 1;
            } else {
                self.state.lock().inflight.remove(&key);
            }
        }
        added
    }

    /// Spawns background worker task(s) draining the prefetch queue via `fetcher` until
    /// `shutdown` becomes `true`.
    ///
    /// Returns `None` if workers were already started on this queue.
    pub fn start_worker(
        &self,
        fetcher: Arc<dyn PrefetchFetcher>,
        concurrency: usize,
        mut shutdown: watch::Receiver<bool>,
    ) -> Option<JoinHandle<()>> {
        let mut rx = self.rx.lock().take()?;
        let state = Arc::clone(&self.state);
        let max_concurrent = concurrency.max(1);
        let sem = Arc::new(tokio::sync::Semaphore::new(max_concurrent));

        Some(tokio::spawn(async move {
            loop {
                tokio::select! {
                    maybe_task = rx.recv() => {
                        let Some(task) = maybe_task else {
                            break;
                        };
                        let Ok(permit) = Arc::clone(&sem).acquire_owned().await else {
                            break;
                        };
                        let fetcher = Arc::clone(&fetcher);
                        let state = Arc::clone(&state);
                        tokio::spawn(async move {
                            let key = (task.site_id.as_str().to_owned(), task.url.clone());
                            fetcher.warm(task).await;
                            state.lock().inflight.remove(&key);
                            drop(permit);
                        });
                    }
                    _ = shutdown.changed() => {
                        if *shutdown.borrow() {
                            break;
                        }
                    }
                }
            }
        }))
    }
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::AtomicUsize;
    use std::time::Duration;

    use crate::key::{CacheKey, PrimaryKey, VarianceKey};
    use crate::meta::DEFAULT_CHUNK_SIZE;

    use super::*;

    fn meta_with(
        site: &str,
        url: &str,
        tags: &[&str],
        created_at_ms: u64,
        created_seq: u64,
    ) -> ObjectMeta {
        let pk = PrimaryKey::compute(site, "GET", "https", "example.com", url);
        ObjectMeta {
            cache_key: CacheKey::new(pk, VarianceKey::NONE),
            site_id: site.to_owned(),
            url_key: url.to_owned(),
            status: 200,
            headers: Vec::new(),
            etag: Some("\"v1\"".to_owned()),
            last_modified: None,
            cache_tags: tags.iter().map(|s| (*s).to_owned()).collect(),
            vary_headers: Vec::new(),
            content_length: Some(4),
            created_at_ms,
            created_seq,
            expires_at_ms: created_at_ms + 60_000,
            swr_until_ms: created_at_ms + 60_000,
            sie_until_ms: created_at_ms + 60_000,
            chunk_size: u32::try_from(DEFAULT_CHUNK_SIZE).unwrap_or(1_048_576),
            total_chunks: Some(1),
            chunk_bitmap: vec![1],
        }
    }

    #[test]
    fn watermarks_support_delete_and_expire_across_all_scopes() {
        let wm = InvalidationWatermarks::new();
        let s1 = wm.next_seq();
        let m_asset = meta_with("s1", "/static/app.js", &["js", "v1"], 1000, s1);
        let m_page = meta_with("s1", "/index.html", &["html"], 1000, s1);
        let m_other_site = meta_with("s2", "/static/app.js", &["js"], 1000, s1);

        assert_eq!(wm.check_meta(&m_asset), InvalidationState::Valid);

        // Expire by prefix
        wm.apply_purge(&PurgeRequest {
            id: 1,
            site_id: SiteId::new("s1"),
            kind: PurgeKind::Prefix("/static/".to_owned()),
            mode: PurgeMode::Expire,
            issued_at_ms: 1000,
        });
        assert_eq!(wm.check_meta(&m_asset), InvalidationState::Expired);
        assert_eq!(wm.check_meta(&m_page), InvalidationState::Valid);
        assert_eq!(wm.check_meta(&m_other_site), InvalidationState::Valid);

        // Delete by Cache-Tag overrides Expire
        wm.apply_purge(&PurgeRequest {
            id: 2,
            site_id: SiteId::new("s1"),
            kind: PurgeKind::CacheTag("js".to_owned()),
            mode: PurgeMode::Delete,
            issued_at_ms: 1000,
        });
        assert_eq!(wm.check_meta(&m_asset), InvalidationState::Deleted);

        // Newly created object after purge is Valid
        let s2 = wm.next_seq();
        let m_fresh = meta_with("s1", "/static/app.js", &["js"], 1000, s2);
        assert_eq!(wm.check_meta(&m_fresh), InvalidationState::Valid);

        // EntireSite Delete invalidates everything older on s1
        wm.apply_purge(&PurgeRequest {
            id: 3,
            site_id: SiteId::new("s1"),
            kind: PurgeKind::EntireSite,
            mode: PurgeMode::Delete,
            issued_at_ms: 1001,
        });
        assert_eq!(wm.check_meta(&m_fresh), InvalidationState::Deleted);
        assert_eq!(wm.check_meta(&m_other_site), InvalidationState::Valid);
    }

    struct CountingFetcher(Arc<AtomicUsize>);
    impl PrefetchFetcher for CountingFetcher {
        fn warm(&self, _task: PrefetchTask) -> PrefetchFuture<'_> {
            Box::pin(async move {
                self.0.fetch_add(1, Ordering::Relaxed);
            })
        }
    }

    #[tokio::test]
    async fn prefetch_queue_deduplicates_concurrent_urls() {
        let queue = PrefetchQueue::new(64);
        let count = Arc::new(AtomicUsize::new(0));
        let (tx, rx) = watch::channel(false);
        let handle = queue
            .start_worker(Arc::new(CountingFetcher(Arc::clone(&count))), 2, rx)
            .unwrap();

        let added = queue.enqueue(&PrefetchRequest {
            id: 1,
            site_id: SiteId::new("site-1"),
            urls: vec![
                "/a".to_owned(),
                "/a".to_owned(),
                "/b".to_owned(),
                " /a ".to_owned(),
            ],
        });
        assert_eq!(added, 2);

        tokio::time::sleep(Duration::from_millis(50)).await;
        let _ = tx.send(true);
        handle.await.unwrap();
        assert_eq!(count.load(Ordering::Relaxed), 2);
    }
}
