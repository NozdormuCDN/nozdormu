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

// Only purges at the latest millisecond can tie. IDs are identities, not clocks:
// replay order may differ, and a later request need not have a larger ID.
#[derive(Debug, Default)]
struct WatermarkStamp {
    ms: u64,
    seq: u64,
    ids: HashSet<u64>,
}

impl WatermarkStamp {
    fn record(&mut self, req: &PurgeRequest, seq: u64) {
        if req.issued_at_ms < self.ms {
            return;
        }
        if req.issued_at_ms > self.ms {
            self.ms = req.issued_at_ms;
            self.ids.clear();
        }
        if self.ids.insert(req.id) {
            self.seq = seq;
        }
    }

    fn invalidates(&self, meta: &ObjectMeta) -> bool {
        if meta.created_at_ms != self.ms {
            return meta.created_at_ms < self.ms;
        }
        if meta.created_seq != 0 {
            return meta.created_seq < self.seq;
        }
        // A disk record has no comparable process sequence. Only an explicit
        // witness for every matching request can prove a post-purge write.
        self.ids.iter().any(|id| !meta.prior_purges.contains(id))
    }
}

#[derive(Debug, Default)]
struct WatermarkPair {
    delete: WatermarkStamp,
    expire: WatermarkStamp,
}

impl WatermarkPair {
    fn record(&mut self, req: &PurgeRequest, seq: u64) {
        match req.mode {
            PurgeMode::Delete => self.delete.record(req, seq),
            PurgeMode::Expire => self.expire.record(req, seq),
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
    fn insert(&mut self, prefix: &str, req: &PurgeRequest, seq: u64) {
        let mut cur = &mut self.root;
        for &b in prefix.as_bytes() {
            cur = cur.children.entry(b).or_default();
        }
        let pair = cur.stamp.get_or_insert_with(WatermarkPair::default);
        pair.record(req, seq);
    }

    fn visit(&self, url: &str, visit: &mut impl FnMut(&WatermarkPair)) {
        let mut cur = &self.root;
        if let Some(pair) = &cur.stamp {
            visit(pair);
        }
        for &b in url.as_bytes() {
            let Some(next) = cur.children.get(&b) else {
                break;
            };
            cur = next;
            if let Some(pair) = &cur.stamp {
                visit(pair);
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

    /// Returns the current monotonic purge/fill sequence watermark without advancing it (`T1`).
    #[must_use]
    pub fn current_seq(&self) -> u64 {
        self.seq.load(Ordering::Acquire)
    }

    /// Returns `true` if any purge watermark covering `(site_id, url_key)` (including any site-wide
    /// `CacheTag` purge on `site_id`) was recorded strictly after `t1_seq` (`CE-03`).
    #[must_use]
    pub fn has_purge_after_seq(&self, site_id: &str, url_key: &str, t1_seq: u64) -> bool {
        let sites = self.sites.read();
        let Some(site) = sites.get(site_id) else {
            return false;
        };
        Self::site_has_purge_after_seq(site, url_key, t1_seq)
    }

    fn site_has_purge_after_seq(site: &SiteWatermarks, url_key: &str, t1_seq: u64) -> bool {
        let mut invalidated = false;
        let check_pair = |pair: &WatermarkPair| -> bool {
            pair.delete.seq >= t1_seq || pair.expire.seq >= t1_seq
        };
        if check_pair(&site.entire_site) {
            return true;
        }
        if let Some(pair) = site.exact_urls.get(url_key)
            && check_pair(pair)
        {
            return true;
        }
        site.prefixes.visit(url_key, &mut |pair| {
            if check_pair(pair) {
                invalidated = true;
            }
        });
        if invalidated {
            return true;
        }
        site.tags.values().any(check_pair)
    }

    /// Executes `f` under the watermark read lock while verifying `meta` has not been invalidated
    /// by any purge matching `meta` (`T4` atomic fill acceptance/rejection gate, `CE-01`).
    pub fn verify_and_commit_under_lock<R>(
        &self,
        meta: &ObjectMeta,
        f: impl FnOnce() -> R,
    ) -> Option<R> {
        self.verify_t1_and_commit_under_lock(meta, None, f)
    }

    /// Executes `f` under the watermark read lock while verifying BOTH that `meta` is not
    /// currently invalidated AND that no matching purge occurred at or after `t1_seq` (`CE-01`, `CE-09`).
    pub fn verify_t1_and_commit_under_lock<R>(
        &self,
        meta: &ObjectMeta,
        t1_seq: Option<u64>,
        f: impl FnOnce() -> R,
    ) -> Option<R> {
        let sites = self.sites.read();
        if let Some(site) = sites.get(&meta.site_id) {
            if let Some(seq) = t1_seq
                && Self::site_has_purge_after_seq(site, &meta.url_key, seq)
            {
                return None;
            }
            let mut invalidated = false;
            let mut check = |pair: &WatermarkPair| {
                if pair.delete.invalidates(meta) || pair.expire.invalidates(meta) {
                    invalidated = true;
                }
            };
            check(&site.entire_site);
            if let Some(pair) = site.exact_urls.get(&meta.url_key) {
                check(pair);
            }
            site.prefixes.visit(&meta.url_key, &mut check);
            for tag in &meta.cache_tags {
                if let Some(pair) = site.tags.get(tag) {
                    check(pair);
                }
            }
            if invalidated {
                return None;
            }
        }
        Some(f())
    }

    /// Records a [`PurgeRequest`] in $O(1)$ time (bounded by target string length for prefixes).
    pub fn apply_purge(&self, req: &PurgeRequest) {
        let mut sites = self.sites.write();
        let seq = self.next_seq();
        let entry = sites.entry(req.site_id.as_str().to_owned()).or_default();

        match &req.kind {
            PurgeKind::EntireSite => {
                entry.entire_site.record(req, seq);
            }
            PurgeKind::ExactUrl(raw) => {
                let normalized = normalize_purge_path(raw);
                if let Some(pair) = entry.exact_urls.get_mut(&normalized) {
                    pair.record(req, seq);
                } else {
                    if entry.exact_urls.len() >= MAX_EXACT_WATERMARKS_PER_SITE
                        && let Some(oldest) = entry.exact_order.pop_front()
                    {
                        entry.exact_urls.remove(&oldest);
                    }
                    let mut pair = WatermarkPair::default();
                    pair.record(req, seq);
                    entry.exact_order.push_back(normalized.clone());
                    entry.exact_urls.insert(normalized, pair);
                }
            }
            PurgeKind::Prefix(raw) => {
                let normalized = normalize_purge_path(raw);
                entry.prefixes.insert(&normalized, req, seq);
            }
            PurgeKind::CacheTag(tag) => {
                let normalized = tag.trim().to_owned();
                if normalized.is_empty() {
                    return;
                }
                if let Some(pair) = entry.tags.get_mut(&normalized) {
                    pair.record(req, seq);
                } else {
                    if entry.tags.len() >= MAX_TAG_WATERMARKS_PER_SITE
                        && let Some(oldest) = entry.tag_order.pop_front()
                    {
                        entry.tags.remove(&oldest);
                    }
                    let mut pair = WatermarkPair::default();
                    pair.record(req, seq);
                    entry.tag_order.push_back(normalized.clone());
                    entry.tags.insert(normalized, pair);
                }
            }
        }
    }

    fn visit_matching(&self, meta: &ObjectMeta, mut visit: impl FnMut(&WatermarkPair)) {
        let sites = self.sites.read();
        let Some(site) = sites.get(&meta.site_id) else {
            return;
        };
        visit(&site.entire_site);
        if let Some(pair) = site.exact_urls.get(&meta.url_key) {
            visit(pair);
        }
        site.prefixes.visit(&meta.url_key, &mut visit);
        for tag in &meta.cache_tags {
            if let Some(pair) = site.tags.get(tag) {
                visit(pair);
            }
        }
    }

    /// Capture only matching, already applied ties. Updating a recovered chunk
    /// bitmap is not a new fill and must never confer a new witness.
    pub(crate) fn prior_purges(&self, meta: &ObjectMeta) -> Vec<u64> {
        if meta.created_seq == 0 {
            return meta.prior_purges.clone();
        }
        let mut ids = Vec::new();
        self.visit_matching(meta, |pair| {
            for stamp in [&pair.delete, &pair.expire] {
                if stamp.ms == meta.created_at_ms && stamp.seq < meta.created_seq {
                    ids.extend(&stamp.ids);
                }
            }
        });
        ids.sort_unstable();
        ids.dedup();
        ids
    }

    /// Evaluates whether `meta` is still valid, soft-expired (`304` revalidatable), or hard-deleted.
    #[must_use]
    pub fn check_meta(&self, meta: &ObjectMeta) -> InvalidationState {
        let mut state = InvalidationState::Valid;
        self.visit_matching(meta, |pair| {
            if pair.delete.invalidates(meta) {
                state = InvalidationState::Deleted;
            } else if state == InvalidationState::Valid && pair.expire.invalidates(meta) {
                state = InvalidationState::Expired;
            }
        });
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
            prior_purges: Vec::new(),
            expires_at_ms: created_at_ms + 60_000,
            swr_until_ms: created_at_ms + 60_000,
            sie_until_ms: created_at_ms + 60_000,
            chunk_size: u32::try_from(DEFAULT_CHUNK_SIZE).unwrap_or(1_048_576),
            total_chunks: Some(1),
            chunk_bitmap: vec![1],
            cache_epoch: 0,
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
