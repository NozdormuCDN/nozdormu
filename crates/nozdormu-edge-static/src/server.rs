//! Safe native static file server with pre-compressed sidecar negotiation and range safety.

use std::path::PathBuf;
use std::sync::Arc;

use bytes::Bytes;
use http::header::{
    ACCEPT_ENCODING, ACCEPT_RANGES, ALLOW, CONTENT_ENCODING, CONTENT_LENGTH, CONTENT_RANGE,
    CONTENT_TYPE, HeaderMap, HeaderValue, RANGE, VARY,
};
use http::{Method, Response, StatusCode};
use nozdormu_edge_rules::{AcceptedEncodings, parse_accept_encoding, parse_accept_encoding_str};
use parking_lot::RwLock;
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
            body: Bytes::from_static(body),
        }
    }
}

/// Safe native static file server backed by an on-demand bounded revalidating cache.
pub struct StaticFileServer {
    config: StaticServerConfig,
    canonical_root: RwLock<Option<PathBuf>>,
    cache: Arc<RevalidatingCache>,
}

impl std::fmt::Debug for StaticFileServer {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("StaticFileServer")
            .field("config", &self.config)
            .field("cache", &self.cache)
            .finish_non_exhaustive()
    }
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
            config,
            canonical_root: RwLock::new(canonical),
            cache,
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
            config,
            canonical_root: RwLock::new(Some(canonical)),
            cache,
        })
    }

    /// Returns the configuration backing this static file server.
    #[must_use]
    pub const fn config(&self) -> &StaticServerConfig {
        &self.config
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

    /// Zero-`HeaderMap` serving entry point used by direct HTTP/1.1 ingress.
    #[must_use]
    pub fn serve_raw(
        &self,
        method: &[u8],
        raw_path: &str,
        accept_encoding: Option<&str>,
        range_header: Option<&str>,
    ) -> StaticResponse {
        let accepted = if self.config.precompressed {
            accept_encoding.map_or_else(AcceptedEncodings::default, parse_accept_encoding_str)
        } else {
            AcceptedEncodings::default()
        };
        self.serve_with_encodings(method, raw_path, accepted, range_header)
    }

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
        let use_precompressed = self.config.precompressed && range_header.is_none();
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
            && let Some(raw_range) = range_header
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
                    body: Bytes::new(),
                },
            };
        }

        StaticResponse {
            status: StatusCode::OK,
            content_type,
            content_encoding: encoding.content_encoding_header(),
            vary_accept_encoding: self.config.precompressed,
            content_range: None,
            allow: None,
            content_length: total,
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
