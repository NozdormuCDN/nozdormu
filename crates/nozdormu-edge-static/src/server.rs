//! Safe native static file server with pre-compressed sidecar negotiation and range safety.

use std::cell::RefCell;
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

use arc_swap::ArcSwap;
use bytes::Bytes;
use http::header::{
    ACCEPT_ENCODING, ACCEPT_RANGES, ALLOW, CONTENT_ENCODING, CONTENT_LENGTH, CONTENT_RANGE,
    CONTENT_TYPE, HeaderMap, HeaderValue, RANGE, VARY,
};
use http::{Method, Response, StatusCode};
use nozdormu_edge_rules::{AcceptedEncodings, parse_accept_encoding, parse_accept_encoding_str};
use parking_lot::{Mutex, RwLock};
use rustc_hash::FxHashMap;
use serde::{Deserialize, Serialize};

use crate::cache::{CacheKey, RevalidatingCache, StaticEncoding};
use crate::error::StaticError;
use crate::path::{PathOutcome, resolve_safe_path, resolve_sidecar};

/// Default total cache budget across all shards (`64 MiB`).
pub const DEFAULT_MAX_CACHE_BYTES: usize = 64 * 1024 * 1024;
/// Default maximum single file size eligible for caching (`4 MiB`).
pub const DEFAULT_MAX_ENTRY_BYTES: usize = 4 * 1024 * 1024;

/// Configuration for a [`StaticFileServer`] instance.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StaticServerConfig {
    /// Filesystem directory root from which assets are served.
    pub root_dir: PathBuf,
    /// Optional URL path prefix stripped on a segment boundary before resolving under `root_dir`.
    #[serde(default)]
    pub strip_prefix: Option<String>,
    /// Serve sibling `.br` / `.gz` pre-compressed assets according to `Accept-Encoding`.
    #[serde(default = "default_true")]
    pub precompressed: bool,
    /// Hard total memory budget across all cache shards in bytes.
    #[serde(default = "default_max_cache_bytes")]
    pub max_cache_bytes: usize,
    /// Maximum single asset size eligible for in-memory caching in bytes.
    #[serde(default = "default_max_entry_bytes")]
    pub max_entry_bytes: usize,
    /// Optional metadata revalidation interval in milliseconds (`0` revalidates on every request).
    #[serde(default)]
    pub revalidate_interval_ms: u64,
}

const fn default_true() -> bool {
    true
}

const fn default_max_cache_bytes() -> usize {
    DEFAULT_MAX_CACHE_BYTES
}

const fn default_max_entry_bytes() -> usize {
    DEFAULT_MAX_ENTRY_BYTES
}

impl StaticServerConfig {
    /// Constructs a configuration serving files from `root_dir` with safe defaults.
    #[must_use]
    pub fn new(root_dir: impl Into<PathBuf>) -> Self {
        Self {
            root_dir: root_dir.into(),
            strip_prefix: None,
            precompressed: true,
            max_cache_bytes: DEFAULT_MAX_CACHE_BYTES,
            max_entry_bytes: DEFAULT_MAX_ENTRY_BYTES,
            revalidate_interval_ms: 0,
        }
    }
}

/// Complete response metadata and payload produced by [`StaticFileServer::serve_raw`].
#[derive(Debug, Clone)]
pub struct StaticResponse {
    /// HTTP status code (`200`, `206`, `400`, `403`, `404`, `405`, `416`).
    pub status: StatusCode,
    /// Response `Content-Type` header value.
    pub content_type: &'static str,
    /// Optional `Content-Encoding` (`"br"` or `"gzip"`).
    pub content_encoding: Option<&'static str>,
    /// Whether `Vary: Accept-Encoding` should be emitted.
    pub vary_accept_encoding: bool,
    /// Optional `Content-Range` header value (for `206` or `416`).
    pub content_range: Option<String>,
    /// Optional `Allow` header value (for `405`).
    pub allow: Option<&'static str>,
    /// Total entity byte length reported in `Content-Length` (even when `body` is empty on `HEAD`).
    pub content_length: usize,
    /// Pre-formatted HTTP/1.1 `200 OK` header prefix (excluding `date:` and `connection:`/`\r\n`).
    pub h1_head_prefix: Option<Bytes>,
    /// Response body bytes (empty on `HEAD`).
    pub body: Bytes,
}

impl StaticResponse {
    /// Converts this response into a standard `http::Response<Bytes>`.
    #[must_use]
    pub fn into_http_response(self) -> Response<Bytes> {
        let mut resp = Response::new(self.body);
        *resp.status_mut() = self.status;
        let headers = resp.headers_mut();
        headers.insert(CONTENT_TYPE, HeaderValue::from_static(self.content_type));
        headers.insert(CONTENT_LENGTH, HeaderValue::from(self.content_length));
        if matches!(self.status, StatusCode::OK | StatusCode::PARTIAL_CONTENT) {
            headers.insert(ACCEPT_RANGES, HeaderValue::from_static("bytes"));
        }
        if let Some(enc) = self.content_encoding {
            headers.insert(CONTENT_ENCODING, HeaderValue::from_static(enc));
        }
        if self.vary_accept_encoding {
            headers.insert(VARY, HeaderValue::from_static("Accept-Encoding"));
        }
        if let Some(range) = self.content_range
            && let Ok(val) = HeaderValue::from_str(&range)
        {
            headers.insert(CONTENT_RANGE, val);
        }
        if let Some(allow) = self.allow {
            headers.insert(ALLOW, HeaderValue::from_static(allow));
        }
        resp
    }

    fn text(status: StatusCode, body: &'static [u8], allow: Option<&'static str>) -> Self {
        Self {
            status,
            content_type: "text/plain; charset=utf-8",
            content_encoding: None,
            vary_accept_encoding: false,
            content_range: None,
            allow,
            content_length: body.len(),
            h1_head_prefix: None,
            body: Bytes::from_static(body),
        }
    }
}

fn build_h1_static_ok_prefix(
    content_type: &str,
    content_len: usize,
    content_encoding: Option<&str>,
    vary_ae: bool,
) -> Bytes {
    use std::fmt::Write as _;
    let mut s = String::with_capacity(144);
    s.push_str("HTTP/1.1 200 OK\r\ncontent-type: ");
    s.push_str(content_type);
    s.push_str("\r\ncontent-length: ");
    let _ = write!(&mut s, "{content_len}");
    s.push_str("\r\naccept-ranges: bytes\r\n");
    if let Some(enc) = content_encoding {
        s.push_str("content-encoding: ");
        s.push_str(enc);
        s.push_str("\r\n");
    }
    if vary_ae {
        s.push_str("vary: Accept-Encoding\r\n");
    }
    Bytes::from(s.into_bytes())
}

const MAX_FAST_INDEX_PATHS: usize = 4096;
static STATIC_SERVER_ID_SEQ: AtomicU64 = AtomicU64::new(1);

#[derive(Clone)]
struct FastStaticEntry {
    bytes: Bytes,
    h1_head_prefix: Bytes,
    content_type: &'static str,
    content_encoding: Option<&'static str>,
    cached_at: Instant,
}

type FastStaticMap = FxHashMap<String, [Option<FastStaticEntry>; 5]>;

#[inline]
fn fast_parse_accept_encoding(raw: &str) -> AcceptedEncodings {
    match raw.trim() {
        "br" => AcceptedEncodings {
            br: true,
            gzip: false,
            br_q: 1000,
            gzip_q: 0,
        },
        "gzip" => AcceptedEncodings {
            br: false,
            gzip: true,
            br_q: 0,
            gzip_q: 1000,
        },
        "br, gzip" | "gzip, br" | "gzip, deflate, br" | "br, gzip, deflate" => AcceptedEncodings {
            br: true,
            gzip: true,
            br_q: 1000,
            gzip_q: 1000,
        },
        "br;q=1, gzip;q=0.8" | "br;q=1.0, gzip;q=0.8" | "br, gzip;q=0.8" => AcceptedEncodings {
            br: true,
            gzip: true,
            br_q: 1000,
            gzip_q: 800,
        },
        "" | "identity" => AcceptedEncodings::default(),
        other => parse_accept_encoding_str(other),
    }
}

#[inline]
const fn accepted_bits(accepted: AcceptedEncodings) -> usize {
    match (accepted.br, accepted.gzip) {
        (false, false) => 0,
        (false, true) => 1,
        (true, false) => 2,
        (true, true) => {
            if accepted.gzip_q > accepted.br_q {
                4
            } else {
                3
            }
        }
    }
}

#[inline]
fn is_fast_cache_clean_path(raw_path: &str) -> bool {
    let b = raw_path.as_bytes();
    if b.is_empty() || b[0] != b'/' {
        return false;
    }
    let mut prev_dot = false;
    for &c in b {
        if c == 0 || c == b'\\' || c == b'%' {
            return false;
        }
        if c == b'.' {
            if prev_dot {
                return false;
            }
            prev_dot = true;
        } else {
            prev_dot = false;
        }
    }
    true
}

/// Safe native static file server backed by an on-demand bounded revalidating cache.
pub struct StaticFileServer {
    server_id: u64,
    config: StaticServerConfig,
    canonical_root: RwLock<Option<PathBuf>>,
    cache: Arc<RevalidatingCache>,
    fast_index: ArcSwap<FastStaticMap>,
    fast_index_epoch: AtomicU64,
    fast_index_bytes: Mutex<usize>,
}

impl std::fmt::Debug for StaticFileServer {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("StaticFileServer")
            .field("config", &self.config)
            .field("cache", &self.cache)
            .finish_non_exhaustive()
    }
}

const MAX_TL_PRIVATE_COPY_BYTES: usize = 4 * 1024 * 1024;
const MAX_TL_PRIVATE_ENTRY_BYTES: usize = 256 * 1024;

struct TlPrivateStaticCache {
    server_id: u64,
    epoch: u64,
    map: FastStaticMap,
}

thread_local! {
    static TL_STATIC_FAST: RefCell<Option<TlPrivateStaticCache>> = const { RefCell::new(None) };
}

impl StaticFileServer {
    /// Creates a new [`StaticFileServer`].
    ///
    /// Canonicalization of `config.root_dir` runs lazily if the directory is not yet mounted at
    /// startup, so container mounts or test directories remain supported cleanly.
    #[must_use]
    pub fn new(config: StaticServerConfig) -> Self {
        let canonical = std::fs::canonicalize(&config.root_dir)
            .ok()
            .filter(|p| p.is_dir());
        let cache = Arc::new(RevalidatingCache::new(
            config.max_cache_bytes,
            config.max_entry_bytes,
        ));
        Self {
            server_id: STATIC_SERVER_ID_SEQ.fetch_add(1, Ordering::Relaxed),
            config,
            canonical_root: RwLock::new(canonical),
            cache,
            fast_index: ArcSwap::from_pointee(FxHashMap::default()),
            fast_index_epoch: AtomicU64::new(0),
            fast_index_bytes: Mutex::new(0),
        }
    }

    /// Creates a new [`StaticFileServer`] after validating that `config.root_dir` exists and is a
    /// directory.
    ///
    /// # Errors
    ///
    /// Returns [`StaticError`] if `root_dir` cannot be canonicalized or is not a directory.
    pub fn new_checked(config: StaticServerConfig) -> Result<Self, StaticError> {
        let canonical =
            std::fs::canonicalize(&config.root_dir).map_err(|source| StaticError::RootIo {
                path: config.root_dir.clone(),
                source,
            })?;
        if !canonical.is_dir() {
            return Err(StaticError::RootNotDirectory(config.root_dir));
        }
        let cache = Arc::new(RevalidatingCache::new(
            config.max_cache_bytes,
            config.max_entry_bytes,
        ));
        Ok(Self {
            server_id: STATIC_SERVER_ID_SEQ.fetch_add(1, Ordering::Relaxed),
            config,
            canonical_root: RwLock::new(Some(canonical)),
            cache,
            fast_index: ArcSwap::from_pointee(FxHashMap::default()),
            fast_index_epoch: AtomicU64::new(0),
            fast_index_bytes: Mutex::new(0),
        })
    }

    /// Returns the configuration backing this static file server.
    #[must_use]
    pub const fn config(&self) -> &StaticServerConfig {
        &self.config
    }

    /// Returns the current fast-cache epoch (incremented whenever cached entries change).
    #[inline]
    #[must_use]
    pub fn fast_epoch(&self) -> u64 {
        self.fast_index_epoch.load(Ordering::Acquire)
    }

    /// Returns the configured metadata revalidation TTL (`Duration::ZERO` when disabled).
    #[inline]
    #[must_use]
    pub const fn revalidate_ttl(&self) -> Duration {
        Duration::from_millis(self.config.revalidate_interval_ms)
    }

    #[cfg(test)]
    pub(crate) fn cached_bytes(&self) -> usize {
        self.cache.cached_bytes()
    }

    fn root(&self) -> Option<PathBuf> {
        if let Some(root) = self.canonical_root.read().as_ref() {
            return Some(root.clone());
        }
        let resolved = std::fs::canonicalize(&self.config.root_dir)
            .ok()
            .filter(|p| p.is_dir())?;
        *self.canonical_root.write() = Some(resolved.clone());
        Some(resolved)
    }

    /// Serves a static request from an `http::Request` method, URI path, and header map.
    #[must_use]
    pub fn serve(&self, method: &Method, raw_path: &str, headers: &HeaderMap) -> Response<Bytes> {
        let accepted = if self.config.precompressed && headers.contains_key(ACCEPT_ENCODING) {
            parse_accept_encoding(headers)
        } else {
            AcceptedEncodings::default()
        };
        let range = headers.get(RANGE).and_then(|v| v.to_str().ok());
        self.serve_with_encodings(method.as_str().as_bytes(), raw_path, accepted, range)
            .into_http_response()
    }

    /// Zero-`HeaderMap` serving entry point used by direct HTTP/1.1, HTTP/2, and HTTP/3 ingress.
    #[must_use]
    pub fn serve_raw(
        &self,
        method: &[u8],
        raw_path: &str,
        accept_encoding: Option<&str>,
        range_header: Option<&str>,
    ) -> StaticResponse {
        let accepted = if self.config.precompressed {
            accept_encoding.map_or_else(AcceptedEncodings::default, fast_parse_accept_encoding)
        } else {
            AcceptedEncodings::default()
        };
        self.serve_with_encodings(method, raw_path, accepted, range_header)
    }

    /// Zero-refcount fast path for `GET` `200 OK` cache hits (no `Range` header), borrowing
    /// the thread-local cached `h1_head_prefix` slice and `&Bytes` body without cloning either
    /// `Bytes` (callers may clone `body` strictly on rare partial-write `WouldBlock` paths).
    pub fn try_with_fast_ok<R>(
        &self,
        raw_path: &str,
        accept_encoding: Option<&str>,
        f: impl FnOnce(&[u8], &Bytes) -> R,
    ) -> Option<R> {
        let ttl = self.revalidate_ttl();
        if ttl.is_zero() || !is_fast_cache_clean_path(raw_path) {
            return None;
        }
        let accepted = if self.config.precompressed {
            accept_encoding.map_or_else(AcceptedEncodings::default, fast_parse_accept_encoding)
        } else {
            AcceptedEncodings::default()
        };
        let enc_bits = accepted_bits(accepted);
        let epoch = self.fast_index_epoch.load(Ordering::Acquire);
        let now = Instant::now();
        self.with_tl_fast_entry(raw_path, enc_bits, epoch, now, ttl, |entry| {
            f(entry.h1_head_prefix.as_ref(), &entry.bytes)
        })
    }

    fn with_tl_fast_entry<R>(
        &self,
        raw_path: &str,
        enc_bits: usize,
        epoch: u64,
        now: Instant,
        ttl: Duration,
        f: impl FnOnce(&FastStaticEntry) -> R,
    ) -> Option<R> {
        TL_STATIC_FAST.with(|cell| {
            let borrow = cell.borrow();
            let cache = borrow.as_ref()?;
            if cache.server_id != self.server_id || cache.epoch != epoch {
                return None;
            }
            let entry = cache.map.get(raw_path)?[enc_bits].as_ref()?;
            if now.saturating_duration_since(entry.cached_at) >= ttl {
                return None;
            }
            Some(f(entry))
        })
    }

    fn try_serve_fast(
        &self,
        raw_path: &str,
        enc_bits: usize,
        is_head: bool,
        ttl: Duration,
    ) -> Option<StaticResponse> {
        let epoch = self.fast_index_epoch.load(Ordering::Acquire);
        let now = Instant::now();
        let vary = self.config.precompressed;
        let hit = self.with_tl_fast_entry(raw_path, enc_bits, epoch, now, ttl, |entry| {
            StaticResponse {
                status: StatusCode::OK,
                content_type: entry.content_type,
                content_encoding: entry.content_encoding,
                vary_accept_encoding: vary,
                content_range: None,
                allow: None,
                content_length: entry.bytes.len(),
                h1_head_prefix: Some(entry.h1_head_prefix.clone()),
                body: if is_head {
                    Bytes::new()
                } else {
                    entry.bytes.clone()
                },
            }
        });
        if hit.is_some() {
            return hit;
        }
        let fresh = self.fast_index.load_full();
        let fresh_epoch = self.fast_index_epoch.load(Ordering::Acquire);
        let mut private_copied = 0usize;
        let mut private_map: FastStaticMap =
            FxHashMap::with_capacity_and_hasher(fresh.len(), rustc_hash::FxBuildHasher);
        for (path, slots) in fresh.iter() {
            let cloned_slots = std::array::from_fn(|i| {
                slots[i].as_ref().map(|e| {
                    let bytes = if e.bytes.len() <= MAX_TL_PRIVATE_ENTRY_BYTES
                        && private_copied.saturating_add(e.bytes.len()) <= MAX_TL_PRIVATE_COPY_BYTES
                    {
                        private_copied = private_copied.saturating_add(e.bytes.len());
                        Bytes::copy_from_slice(&e.bytes)
                    } else {
                        e.bytes.clone()
                    };
                    FastStaticEntry {
                        bytes,
                        h1_head_prefix: Bytes::copy_from_slice(&e.h1_head_prefix),
                        content_type: e.content_type,
                        content_encoding: e.content_encoding,
                        cached_at: e.cached_at,
                    }
                })
            });
            private_map.insert(path.clone(), cloned_slots);
        }
        let res = private_map
            .get(raw_path)
            .and_then(|slots| slots[enc_bits].as_ref())
            .filter(|entry| now.saturating_duration_since(entry.cached_at) < ttl)
            .map(|entry| StaticResponse {
                status: StatusCode::OK,
                content_type: entry.content_type,
                content_encoding: entry.content_encoding,
                vary_accept_encoding: vary,
                content_range: None,
                allow: None,
                content_length: entry.bytes.len(),
                h1_head_prefix: Some(entry.h1_head_prefix.clone()),
                body: if is_head {
                    Bytes::new()
                } else {
                    entry.bytes.clone()
                },
            });
        TL_STATIC_FAST.with(|cell| {
            *cell.borrow_mut() = Some(TlPrivateStaticCache {
                server_id: self.server_id,
                epoch: fresh_epoch,
                map: private_map,
            });
        });
        res
    }

    fn record_fast_entry(
        &self,
        raw_path: &str,
        enc_bits: usize,
        bytes: &Bytes,
        content_type: &'static str,
        content_encoding: Option<&'static str>,
    ) {
        if bytes.len() > self.config.max_entry_bytes
            || self.config.max_cache_bytes == 0
            || !is_fast_cache_clean_path(raw_path)
        {
            return;
        }
        let mut total_bytes = self.fast_index_bytes.lock();
        let current = self.fast_index.load_full();
        let entry_len = bytes.len();
        let mut next = if (!current.contains_key(raw_path) && current.len() >= MAX_FAST_INDEX_PATHS)
            || total_bytes.saturating_add(entry_len) > self.config.max_cache_bytes
        {
            *total_bytes = 0;
            FxHashMap::default()
        } else {
            (*current).clone()
        };
        let slots = next
            .entry(raw_path.to_owned())
            .or_insert_with(|| [None, None, None, None, None]);
        if let Some(prev) = slots[enc_bits].as_ref() {
            *total_bytes = total_bytes.saturating_sub(prev.bytes.len());
        }
        *total_bytes = total_bytes.saturating_add(entry_len);
        let h1_head_prefix = build_h1_static_ok_prefix(
            content_type,
            entry_len,
            content_encoding,
            self.config.precompressed,
        );
        slots[enc_bits] = Some(FastStaticEntry {
            bytes: bytes.clone(),
            h1_head_prefix,
            content_type,
            content_encoding,
            cached_at: Instant::now(),
        });
        self.fast_index.store(Arc::new(next));
        self.fast_index_epoch.fetch_add(1, Ordering::Release);
    }

    #[allow(clippy::too_many_lines)]
    fn serve_with_encodings(
        &self,
        method: &[u8],
        raw_path: &str,
        accepted: AcceptedEncodings,
        range_header: Option<&str>,
    ) -> StaticResponse {
        let is_head = match method {
            b"GET" => false,
            b"HEAD" => true,
            _ => {
                return StaticResponse::text(
                    StatusCode::METHOD_NOT_ALLOWED,
                    b"method not allowed",
                    Some("GET, HEAD"),
                );
            }
        };

        // Reject excessive multi-range probes (`range-bomb`) immediately before touching disk.
        let effective_range = if let Some(raw_range) = range_header {
            let comma_count = raw_range.bytes().filter(|&b| b == b',').take(17).count();
            if comma_count > 16 {
                return StaticResponse::text(
                    StatusCode::RANGE_NOT_SATISFIABLE,
                    b"range not satisfiable",
                    None,
                );
            }
            if comma_count > 0 {
                // Multi-range requests fall back to full 200 OK per RFC 9110 §14.2.
                None
            } else {
                Some(raw_range)
            }
        } else {
            None
        };

        let fast_ttl = Duration::from_millis(self.config.revalidate_interval_ms);
        let enc_bits = if self.config.precompressed {
            accepted_bits(accepted)
        } else {
            0
        };
        let fast_eligible =
            !fast_ttl.is_zero() && effective_range.is_none() && self.config.max_cache_bytes > 0;
        if fast_eligible
            && let Some(resp) = self.try_serve_fast(raw_path, enc_bits, is_head, fast_ttl)
        {
            return resp;
        }

        let Some(canonical_root) = self.root() else {
            return StaticResponse::text(StatusCode::NOT_FOUND, b"not found", None);
        };

        let (target_path, rel_key, content_type) = match resolve_safe_path(
            &canonical_root,
            self.config.strip_prefix.as_deref(),
            raw_path,
        ) {
            PathOutcome::File {
                path,
                rel_key,
                content_type,
            } => (path, rel_key, content_type),
            PathOutcome::BadRequest => {
                return StaticResponse::text(StatusCode::BAD_REQUEST, b"bad request", None);
            }
            PathOutcome::Forbidden => {
                return StaticResponse::text(StatusCode::FORBIDDEN, b"forbidden", None);
            }
            PathOutcome::NotFound => {
                return StaticResponse::text(StatusCode::NOT_FOUND, b"not found", None);
            }
        };

        // Disable precompressed substitution when a single Range request targets byte offsets.
        let use_precompressed = self.config.precompressed && effective_range.is_none();
        let (encoding, disk_path) = if use_precompressed {
            select_representation(&canonical_root, &target_path, accepted)
        } else {
            (StaticEncoding::Identity, target_path)
        };

        let key = CacheKey { rel_key, encoding };
        let Ok(bytes) = self.cache.get_or_load(&key, &disk_path) else {
            return StaticResponse::text(StatusCode::NOT_FOUND, b"not found", None);
        };

        let total = bytes.len();
        if !is_head
            && let Some(raw_range) = effective_range
            && let Some(range_outcome) = parse_single_byte_range(raw_range, total)
        {
            return match range_outcome {
                RangeOutcome::Slice { start, end } => {
                    let sliced = bytes.slice(start..=end);
                    let len = sliced.len();
                    StaticResponse {
                        status: StatusCode::PARTIAL_CONTENT,
                        content_type,
                        content_encoding: None,
                        vary_accept_encoding: self.config.precompressed,
                        content_range: Some(format!("bytes {start}-{end}/{total}")),
                        allow: None,
                        content_length: len,
                        h1_head_prefix: None,
                        body: sliced,
                    }
                }
                RangeOutcome::Unsatisfiable => StaticResponse {
                    status: StatusCode::RANGE_NOT_SATISFIABLE,
                    content_type: "text/plain; charset=utf-8",
                    content_encoding: None,
                    vary_accept_encoding: false,
                    content_range: Some(format!("bytes */{total}")),
                    allow: None,
                    content_length: 0,
                    h1_head_prefix: None,
                    body: Bytes::new(),
                },
            };
        }

        let content_encoding = encoding.content_encoding_header();
        let h1_head_prefix = if fast_eligible {
            self.record_fast_entry(raw_path, enc_bits, &bytes, content_type, content_encoding);
            Some(build_h1_static_ok_prefix(
                content_type,
                total,
                content_encoding,
                self.config.precompressed,
            ))
        } else {
            None
        };

        StaticResponse {
            status: StatusCode::OK,
            content_type,
            content_encoding,
            vary_accept_encoding: self.config.precompressed,
            content_range: None,
            allow: None,
            content_length: total,
            h1_head_prefix,
            body: if is_head { Bytes::new() } else { bytes },
        }
    }
}

fn select_representation(
    canonical_root: &std::path::Path,
    target_path: &std::path::Path,
    accepted: AcceptedEncodings,
) -> (StaticEncoding, PathBuf) {
    let order: [StaticEncoding; 2] = if accepted.gzip_q > accepted.br_q {
        [StaticEncoding::Gzip, StaticEncoding::Brotli]
    } else {
        [StaticEncoding::Brotli, StaticEncoding::Gzip]
    };

    for enc in order {
        match enc {
            StaticEncoding::Brotli if accepted.br => {
                if let Some(p) = resolve_sidecar(canonical_root, target_path, ".br") {
                    return (StaticEncoding::Brotli, p);
                }
            }
            StaticEncoding::Gzip if accepted.gzip => {
                if let Some(p) = resolve_sidecar(canonical_root, target_path, ".gz") {
                    return (StaticEncoding::Gzip, p);
                }
            }
            _ => {}
        }
    }
    (StaticEncoding::Identity, target_path.to_path_buf())
}

enum RangeOutcome {
    Slice { start: usize, end: usize },
    Unsatisfiable,
}

/// Parses a single HTTP byte range (`bytes=start-end`, `bytes=start-`, `bytes=-suffix`).
///
/// Multi-range requests (comma-separated, e.g. `range-bomb` amplification probes) return `None`
/// so the server safely responds with `200 OK` full entity per RFC 9110 §14.2.
fn parse_single_byte_range(header: &str, total: usize) -> Option<RangeOutcome> {
    let spec = header.trim().strip_prefix("bytes=")?;
    if spec.contains(',') {
        return None;
    }
    if total == 0 {
        return Some(RangeOutcome::Unsatisfiable);
    }
    let (start_s, end_s) = spec.split_once('-')?;
    let start_s = start_s.trim();
    let end_s = end_s.trim();

    if start_s.is_empty() {
        let suffix: usize = end_s.parse().ok()?;
        if suffix == 0 {
            return Some(RangeOutcome::Unsatisfiable);
        }
        let start = total.saturating_sub(suffix);
        return Some(RangeOutcome::Slice {
            start,
            end: total - 1,
        });
    }

    let start: usize = start_s.parse().ok()?;
    if start >= total {
        return Some(RangeOutcome::Unsatisfiable);
    }
    let end = if end_s.is_empty() {
        total - 1
    } else {
        let parsed: usize = end_s.parse().ok()?;
        if parsed < start {
            return Some(RangeOutcome::Unsatisfiable);
        }
        parsed.min(total - 1)
    };
    Some(RangeOutcome::Slice { start, end })
}
