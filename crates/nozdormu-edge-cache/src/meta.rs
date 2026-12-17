//! Object metadata, `1 MiB` chunk payload types, HTTP `Cache-Control` / `Vary` / `Cache-Tag`
//! parsing, and byte `Range` mapping.

use std::fmt;
use std::time::{SystemTime, UNIX_EPOCH};

use bytes::Bytes;
use http::header::{CACHE_CONTROL, ETAG, LAST_MODIFIED, SET_COOKIE, VARY};
use http::{HeaderMap, StatusCode};
use nozdormu_proto::CachePolicyConfig;
use serde::{Deserialize, Serialize};

use crate::key::CacheKey;

/// Default chunk size (`1 MiB`).
pub const DEFAULT_CHUNK_SIZE: usize = 1024 * 1024;

/// Custom response header carrying comma-separated invalidation tags.
pub const CACHE_TAG_HEADER: &str = "cache-tag";

/// Diagnostic cache status header emitted on proxied responses.
pub const X_CACHE_HEADER: &str = "x-cache";

/// Diagnostic `X-Cache` header values.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CacheStatus {
    /// Served directly from fresh L1/L2 cache.
    Hit,
    /// Cache miss fetched from origin.
    Miss,
    /// Stale/expired entry synchronously revalidated with origin (including `304` revival).
    Expired,
    /// Stale entry served under `SWR` (background refresh) or `SIE` (origin error fallback).
    Stale,
    /// Cache bypassed due to policy, cookies, predictor, method, or origin directives.
    Bypass,
}

impl CacheStatus {
    /// Returns the uppercase diagnostic header token.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Hit => "HIT",
            Self::Miss => "MISS",
            Self::Expired => "EXPIRED",
            Self::Stale => "STALE",
            Self::Bypass => "BYPASS",
        }
    }
}

impl fmt::Display for CacheStatus {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Immutable chunk payload backed by reference-counted [`Bytes`] (`<= chunk_size`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ChunkData(pub Bytes);

impl ChunkData {
    /// Wraps immutable [`Bytes`] into a [`ChunkData`].
    #[must_use]
    pub const fn new(bytes: Bytes) -> Self {
        Self(bytes)
    }

    /// Returns the byte length of this chunk.
    #[must_use]
    pub fn len(&self) -> usize {
        self.0.len()
    }

    /// Returns `true` when the chunk contains zero bytes.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }
}

/// Cached HTTP object metadata stored alongside `1 MiB` body chunks.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ObjectMeta {
    /// Composite `(PrimaryKey, VarianceKey)` cache identifier.
    pub cache_key: CacheKey,
    /// Owning site identifier.
    pub site_id: String,
    /// Normalized URL key (`/path?query` or full URL) for O(1) purge matching.
    pub url_key: String,
    /// HTTP status code (`200`, `203`, `404`, etc.).
    pub status: u16,
    /// Cached response headers `(name, value)` excluding hop-by-hop headers.
    pub headers: Vec<(String, String)>,
    /// Optional `ETag` validator used for conditional `If-None-Match` revalidation.
    pub etag: Option<String>,
    /// Optional `Last-Modified` validator used for `If-Modified-Since` revalidation.
    pub last_modified: Option<String>,
    /// Normalized invalidation tags parsed from `Cache-Tag`.
    pub cache_tags: Vec<String>,
    /// Normalized `Vary` header names applied to this object.
    pub vary_headers: Vec<String>,
    /// Known full payload length in bytes (before `206` slicing).
    pub content_length: Option<u64>,
    /// Creation / last-revalidation Unix timestamp in milliseconds.
    pub created_at_ms: u64,
    /// Monotonic logical sequence number for sub-millisecond purge ordering.
    pub created_seq: u64,
    /// Matching same-ms purge IDs proven to precede a recovered fill (sequence zero).
    #[serde(skip)]
    pub prior_purges: Vec<u64>,
    /// Freshness expiration Unix timestamp in milliseconds.
    pub expires_at_ms: u64,
    /// `stale-while-revalidate` deadline Unix timestamp in milliseconds.
    pub swr_until_ms: u64,
    /// `stale-if-error` deadline Unix timestamp in milliseconds.
    pub sie_until_ms: u64,
    /// Chunk size in bytes (defaults to `1 MiB`).
    pub chunk_size: u32,
    /// Total number of chunks once known.
    pub total_chunks: Option<u32>,
    /// Bitset tracking which chunks have been populated into cache storage.
    pub chunk_bitmap: Vec<u64>,
    /// Control-plane `cache_epoch` active when this object was fetched/validated (`D2`).
    #[serde(default)]
    pub cache_epoch: u64,
}

impl ObjectMeta {
    /// Marks `chunk_idx` as present in `chunk_bitmap`.
    pub fn mark_chunk(&mut self, chunk_idx: u32) {
        let word = (chunk_idx as usize) / 64;
        let bit = chunk_idx % 64;
        if self.chunk_bitmap.len() <= word {
            self.chunk_bitmap.resize(word + 1, 0);
        }
        self.chunk_bitmap[word] |= 1u64 << bit;
    }

    /// Returns `true` if `chunk_idx` is recorded in `chunk_bitmap`.
    #[must_use]
    pub fn has_chunk(&self, chunk_idx: u32) -> bool {
        let word = (chunk_idx as usize) / 64;
        let bit = chunk_idx % 64;
        self.chunk_bitmap
            .get(word)
            .is_some_and(|w| (w & (1u64 << bit)) != 0)
    }

    /// Returns `true` when `total_chunks` is known and all chunks `0..total_chunks` are marked.
    #[must_use]
    pub fn has_all_chunks(&self) -> bool {
        let Some(total) = self.total_chunks else {
            return false;
        };
        (0..total).all(|idx| self.has_chunk(idx))
    }

    /// Updates metadata and TTL windows in-place from an upstream `304 Not Modified` response
    /// while preserving existing body chunks and `chunk_bitmap`.
    pub fn revive_from_304(
        &mut self,
        resp_headers: &HeaderMap,
        policy: &CachePolicyConfig,
        override_ttl_secs: Option<u64>,
        now_ms: u64,
        seq: u64,
    ) {
        let cc = parse_cache_control(resp_headers);
        let ttl_ms = compute_ttl_ms(&cc, policy, override_ttl_secs);
        let swr_ms = cc
            .stale_while_revalidate_secs
            .unwrap_or(policy.swr_secs)
            .saturating_mul(1000);
        let sie_ms = cc
            .stale_if_error_secs
            .unwrap_or(policy.sie_secs)
            .saturating_mul(1000);

        if let Some(etag) = header_str(resp_headers, ETAG.as_str()) {
            self.etag = Some(etag);
        }
        if let Some(lm) = header_str(resp_headers, LAST_MODIFIED.as_str()) {
            self.last_modified = Some(lm);
        }
        let tags = parse_cache_tags(resp_headers);
        if !tags.is_empty() {
            self.cache_tags = tags;
        }
        // Merge updated response headers from 304 without losing entity headers.
        for (name, val) in resp_headers {
            let lower = name.as_str().to_ascii_lowercase();
            if matches!(
                lower.as_str(),
                "connection"
                    | "keep-alive"
                    | "proxy-authenticate"
                    | "proxy-authorization"
                    | "te"
                    | "trailers"
                    | "transfer-encoding"
                    | "upgrade"
                    | "content-length"
            ) {
                continue;
            }
            if let Ok(v) = val.to_str() {
                self.headers
                    .retain(|(k, _)| !k.eq_ignore_ascii_case(&lower));
                self.headers.push((lower, v.to_owned()));
            }
        }

        self.created_at_ms = now_ms;
        self.created_seq = seq;
        self.prior_purges.clear();
        self.expires_at_ms = now_ms.saturating_add(ttl_ms);
        self.swr_until_ms = self.expires_at_ms.saturating_add(swr_ms);
        self.sie_until_ms = self.expires_at_ms.saturating_add(sie_ms);
    }

    /// Computes freshness relative to `now_ms` (without external invalidation watermarks).
    #[must_use]
    pub const fn ttl_state(&self, now_ms: u64) -> TtlState {
        if now_ms < self.expires_at_ms {
            TtlState::Fresh
        } else if now_ms < self.swr_until_ms {
            TtlState::StaleWhileRevalidate
        } else if now_ms < self.sie_until_ms {
            TtlState::StaleIfErrorOnly
        } else {
            TtlState::Expired
        }
    }
}

/// Time-based freshness state of a cached [`ObjectMeta`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TtlState {
    /// Within fresh TTL window (`now_ms < expires_at_ms`).
    Fresh,
    /// Past fresh TTL, within `stale-while-revalidate` window.
    StaleWhileRevalidate,
    /// Past fresh/SWR window, within `stale-if-error` window.
    StaleIfErrorOnly,
    /// Completely expired.
    Expired,
}

/// Parsed HTTP `Cache-Control` directives relevant to edge caching.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
#[allow(clippy::struct_excessive_bools)]
pub struct CacheControl {
    /// `no-store` directive present.
    pub no_store: bool,
    /// `no-cache` directive present.
    pub no_cache: bool,
    /// `private` directive present.
    pub private: bool,
    /// `public` directive present.
    pub public: bool,
    /// `must-revalidate` directive present.
    pub must_revalidate: bool,
    /// `max-age=<secs>` value.
    pub max_age_secs: Option<u64>,
    /// `s-maxage=<secs>` value (takes precedence over `max-age` on shared caches).
    pub s_maxage_secs: Option<u64>,
    /// `stale-while-revalidate=<secs>` value.
    pub stale_while_revalidate_secs: Option<u64>,
    /// `stale-if-error=<secs>` value.
    pub stale_if_error_secs: Option<u64>,
}

/// Parses `Cache-Control` directives from `headers`.
#[must_use]
pub fn parse_cache_control(headers: &HeaderMap) -> CacheControl {
    let mut cc = CacheControl::default();
    for value in headers.get_all(CACHE_CONTROL) {
        let Ok(raw) = value.to_str() else {
            continue;
        };
        for part in raw.split(',') {
            let token = part.trim();
            if token.is_empty() {
                continue;
            }
            if let Some((k, v)) = token.split_once('=') {
                let key = k.trim().to_ascii_lowercase();
                let val = v.trim().trim_matches('"');
                if let Ok(secs) = val.parse::<u64>() {
                    match key.as_str() {
                        "max-age" => cc.max_age_secs = Some(secs),
                        "s-maxage" => cc.s_maxage_secs = Some(secs),
                        "stale-while-revalidate" => cc.stale_while_revalidate_secs = Some(secs),
                        "stale-if-error" => cc.stale_if_error_secs = Some(secs),
                        _ => {}
                    }
                }
            } else {
                match token.to_ascii_lowercase().as_str() {
                    "no-store" => cc.no_store = true,
                    "no-cache" => cc.no_cache = true,
                    "private" => cc.private = true,
                    "public" => cc.public = true,
                    "must-revalidate" => cc.must_revalidate = true,
                    _ => {}
                }
            }
        }
    }
    cc
}

/// Determines whether an origin response is eligible for shared edge caching.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Cacheability {
    /// Response may be stored in shared cache.
    Cacheable,
    /// Response must not be cached and should mark the `UncacheablePredictor`.
    UncacheableDynamic,
    /// Response must not be cached, without marking the predictor (e.g. too large or status).
    UncacheableTransient,
}

/// Evaluates response cacheability given status, headers, and policy.
#[must_use]
pub fn classify_response_cacheability(
    status: StatusCode,
    headers: &HeaderMap,
    policy: &CachePolicyConfig,
    cc: &CacheControl,
) -> Cacheability {
    if !policy.enabled {
        return Cacheability::UncacheableTransient;
    }
    if cc.no_store || cc.private || headers.contains_key(SET_COOKIE) {
        return Cacheability::UncacheableDynamic;
    }
    if !is_cacheable_status(status) {
        return Cacheability::UncacheableTransient;
    }
    if policy.respect_vary
        && headers
            .get_all(VARY)
            .iter()
            .filter_map(|v| v.to_str().ok())
            .any(|raw| raw.split(',').any(|tok| tok.trim() == "*"))
    {
        return Cacheability::UncacheableDynamic;
    }
    if let Some(len) = headers
        .get(http::header::CONTENT_LENGTH)
        .and_then(|v| v.to_str().ok())
        .and_then(|s| s.trim().parse::<u64>().ok())
        && len > policy.max_object_bytes
    {
        return Cacheability::UncacheableTransient;
    }
    Cacheability::Cacheable
}

/// Returns `true` for HTTP response status codes that are cacheable by default under RFC 9110.
#[must_use]
pub const fn is_cacheable_status(status: StatusCode) -> bool {
    matches!(
        status.as_u16(),
        200 | 203 | 204 | 206 | 300 | 301 | 404 | 405 | 410 | 414 | 501
    )
}

/// Computes fresh TTL in milliseconds from `CacheControl`, `CachePolicyConfig`, and optional rule
/// override.
#[must_use]
pub fn compute_ttl_ms(
    cc: &CacheControl,
    policy: &CachePolicyConfig,
    override_ttl_secs: Option<u64>,
) -> u64 {
    if let Some(override_secs) = override_ttl_secs {
        return override_secs.saturating_mul(1000);
    }
    if cc.no_cache {
        return 0;
    }
    let secs = cc
        .s_maxage_secs
        .or(cc.max_age_secs)
        .unwrap_or(policy.default_ttl_secs);
    secs.saturating_mul(1000)
}

/// Extracts normalized comma-separated tags from `Cache-Tag` headers.
#[must_use]
pub fn parse_cache_tags(headers: &HeaderMap) -> Vec<String> {
    let mut tags = Vec::new();
    for val in headers.get_all(CACHE_TAG_HEADER) {
        if let Ok(s) = val.to_str() {
            for part in s.split(',') {
                let tag = part.trim();
                if !tag.is_empty() {
                    tags.push(tag.to_owned());
                }
            }
        }
    }
    tags.sort();
    tags.dedup();
    tags
}

/// Extracts normalized, deduplicated `Vary` header names combining origin `Vary` and site policy
/// `vary_headers`. Returns `None` if `Vary: *` is present when `respect_vary` is enabled.
#[must_use]
pub fn extract_vary_headers(
    headers: &HeaderMap,
    policy: &CachePolicyConfig,
) -> Option<Vec<String>> {
    let mut out: Vec<String> = policy
        .vary_headers
        .iter()
        .map(|h| h.trim().to_ascii_lowercase())
        .filter(|h| !h.is_empty())
        .collect();

    if policy.respect_vary {
        for val in headers.get_all(VARY) {
            if let Ok(raw) = val.to_str() {
                for tok in raw.split(',') {
                    let name = tok.trim().to_ascii_lowercase();
                    if name == "*" {
                        return None;
                    }
                    if !name.is_empty() {
                        out.push(name);
                    }
                }
            }
        }
    }

    out.sort();
    out.dedup();
    Some(out)
}

/// Returns `true` if any cookie name in `bypass_cookies` appears in the request's `Cookie` header.
#[must_use]
pub fn request_matches_bypass_cookie(headers: &HeaderMap, bypass_cookies: &[String]) -> bool {
    if bypass_cookies.is_empty() {
        return false;
    }
    for cookie_hdr in headers.get_all(http::header::COOKIE) {
        let Ok(raw) = cookie_hdr.to_str() else {
            continue;
        };
        for pair in raw.split(';') {
            if let Some((name, _)) = pair.trim().split_once('=') {
                let trimmed = name.trim();
                if bypass_cookies.iter().any(|c| c == trimmed) {
                    return true;
                }
            }
        }
    }
    false
}

/// Inclusive byte range `[start, end]` resolved against entity length.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ByteRange {
    /// First byte offset (inclusive).
    pub start: u64,
    /// Last byte offset (inclusive).
    pub end: u64,
}

impl ByteRange {
    /// Total number of bytes covered by this inclusive range.
    #[must_use]
    pub const fn len(&self) -> u64 {
        self.end.saturating_sub(self.start).saturating_add(1)
    }

    /// Returns `true` if length is zero (unreachable for valid inclusive ranges).
    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.end < self.start
    }

    /// Returns the inclusive chunk index span `(start_chunk, end_chunk)` for `chunk_size`.
    #[must_use]
    pub fn chunk_span(&self, chunk_size: u64) -> (u32, u32) {
        let cs = chunk_size.max(1);
        let start_chunk = u32::try_from(self.start / cs).unwrap_or(u32::MAX);
        let end_chunk = u32::try_from(self.end / cs).unwrap_or(u32::MAX);
        (start_chunk, end_chunk)
    }
}

/// Result of parsing a client `Range` header.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RangeParseResult {
    /// No `Range` header or non-bytes unit (treat as full response).
    None,
    /// Single satisfiable inclusive byte range.
    Satisfiable(ByteRange),
    /// Malformed or out-of-bounds range (should return `416 Range Not Satisfiable`).
    Unsatisfiable,
}

/// Parses an HTTP `Range: bytes=...` header against a known `total_len`.
#[must_use]
pub fn parse_byte_range(raw_header: &str, total_len: u64) -> RangeParseResult {
    let Some(spec) = raw_header.trim().strip_prefix("bytes=") else {
        return RangeParseResult::None;
    };
    if spec.contains(',') {
        // Multi-range requests fall back to full 200 or first range; treat as full unless single.
        return RangeParseResult::None;
    }
    if total_len == 0 {
        return RangeParseResult::Unsatisfiable;
    }
    let Some((start_str, end_str)) = spec.trim().split_once('-') else {
        return RangeParseResult::Unsatisfiable;
    };
    let start_str = start_str.trim();
    let end_str = end_str.trim();

    if start_str.is_empty() {
        // Suffix range: `-N`
        let Ok(suffix) = end_str.parse::<u64>() else {
            return RangeParseResult::Unsatisfiable;
        };
        if suffix == 0 {
            return RangeParseResult::Unsatisfiable;
        }
        let start = total_len.saturating_sub(suffix);
        return RangeParseResult::Satisfiable(ByteRange {
            start,
            end: total_len - 1,
        });
    }

    let Ok(start) = start_str.parse::<u64>() else {
        return RangeParseResult::Unsatisfiable;
    };
    if start >= total_len {
        return RangeParseResult::Unsatisfiable;
    }

    let end = if end_str.is_empty() {
        total_len - 1
    } else {
        let Ok(parsed_end) = end_str.parse::<u64>() else {
            return RangeParseResult::Unsatisfiable;
        };
        if parsed_end < start {
            return RangeParseResult::Unsatisfiable;
        }
        parsed_end.min(total_len - 1)
    };

    RangeParseResult::Satisfiable(ByteRange { start, end })
}

/// Parses a `Range: bytes=start-end` header before `total_len` is known (open-ended ranges return
/// `None` for `end`).
#[must_use]
pub fn parse_open_byte_range(raw_header: &str) -> Option<(u64, Option<u64>)> {
    let spec = raw_header.trim().strip_prefix("bytes=")?;
    if spec.contains(',') {
        return None;
    }
    let (start_str, end_str) = spec.trim().split_once('-')?;
    let start_str = start_str.trim();
    let end_str = end_str.trim();
    if start_str.is_empty() {
        return None;
    }
    let start = start_str.parse::<u64>().ok()?;
    let end = if end_str.is_empty() {
        None
    } else {
        let e = end_str.parse::<u64>().ok()?;
        if e < start {
            return None;
        }
        Some(e)
    };
    Some((start, end))
}

/// Parses `Content-Range: bytes start-end/total` and returns `(start, end, Option<total>)`.
#[must_use]
pub fn parse_content_range(raw_header: &str) -> Option<(u64, u64, Option<u64>)> {
    let rest = raw_header.trim().strip_prefix("bytes ")?;
    let (range_part, total_part) = rest.split_once('/')?;
    let (start_s, end_s) = range_part.split_once('-')?;
    let start = start_s.trim().parse::<u64>().ok()?;
    let end = end_s.trim().parse::<u64>().ok()?;
    let total = if total_part.trim() == "*" {
        None
    } else {
        Some(total_part.trim().parse::<u64>().ok()?)
    };
    Some((start, end, total))
}

/// Builds an [`ObjectMeta`] from an upstream response's headers and policy.
#[must_use]
#[allow(clippy::too_many_arguments)]
pub fn build_object_meta(
    cache_key: CacheKey,
    site_id: &str,
    url_key: &str,
    status: StatusCode,
    resp_headers: &HeaderMap,
    policy: &CachePolicyConfig,
    override_ttl_secs: Option<u64>,
    vary_headers: Vec<String>,
    content_length: Option<u64>,
    chunk_size: u32,
    now_ms: u64,
    seq: u64,
) -> ObjectMeta {
    let cc = parse_cache_control(resp_headers);
    let ttl_ms = compute_ttl_ms(&cc, policy, override_ttl_secs);
    let swr_ms = cc
        .stale_while_revalidate_secs
        .unwrap_or(policy.swr_secs)
        .saturating_mul(1000);
    let sie_ms = cc
        .stale_if_error_secs
        .unwrap_or(policy.sie_secs)
        .saturating_mul(1000);

    let mut headers = Vec::new();
    for (name, val) in resp_headers {
        let lower = name.as_str().to_ascii_lowercase();
        if matches!(
            lower.as_str(),
            "connection"
                | "keep-alive"
                | "proxy-authenticate"
                | "proxy-authorization"
                | "te"
                | "trailers"
                | "transfer-encoding"
                | "upgrade"
                | "content-length"
                | "content-range"
        ) {
            continue;
        }
        if let Ok(v) = val.to_str() {
            headers.push((lower, v.to_owned()));
        }
    }

    let total_chunks = content_length.map(|len| {
        if len == 0 {
            0
        } else {
            let cs = u64::from(chunk_size.max(1));
            u32::try_from(len.div_ceil(cs)).unwrap_or(u32::MAX)
        }
    });

    ObjectMeta {
        cache_key,
        site_id: site_id.to_owned(),
        url_key: url_key.to_owned(),
        status: status.as_u16(),
        headers,
        etag: header_str(resp_headers, ETAG.as_str()),
        last_modified: header_str(resp_headers, LAST_MODIFIED.as_str()),
        cache_tags: parse_cache_tags(resp_headers),
        vary_headers,
        content_length,
        created_at_ms: now_ms,
        created_seq: seq,
        prior_purges: Vec::new(),
        expires_at_ms: now_ms.saturating_add(ttl_ms),
        swr_until_ms: now_ms.saturating_add(ttl_ms).saturating_add(swr_ms),
        sie_until_ms: now_ms.saturating_add(ttl_ms).saturating_add(sie_ms),
        chunk_size,
        total_chunks,
        chunk_bitmap: Vec::new(),
        cache_epoch: 0,
    }
}

fn header_str(headers: &HeaderMap, name: &str) -> Option<String> {
    headers
        .get(name)
        .and_then(|v| v.to_str().ok())
        .map(|s| s.trim().to_owned())
}

/// Returns current wall-clock Unix timestamp in milliseconds.
#[must_use]
pub fn unix_now_ms() -> u64 {
    let dur = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default();
    u64::try_from(dur.as_millis()).unwrap_or(u64::MAX)
}

#[cfg(test)]
mod tests {
    use http::{HeaderMap, HeaderValue};

    use super::*;

    #[test]
    fn cache_control_and_tags_parse_cleanly() {
        let mut h = HeaderMap::new();
        h.insert(
            CACHE_CONTROL,
            HeaderValue::from_static(
                "public, max-age=30, s-maxage=120, stale-while-revalidate=60, stale-if-error=300",
            ),
        );
        h.insert(
            CACHE_TAG_HEADER,
            HeaderValue::from_static("news, hero, news"),
        );

        let cc = parse_cache_control(&h);
        assert!(cc.public);
        assert_eq!(cc.max_age_secs, Some(30));
        assert_eq!(cc.s_maxage_secs, Some(120));
        assert_eq!(cc.stale_while_revalidate_secs, Some(60));
        assert_eq!(cc.stale_if_error_secs, Some(300));
        assert_eq!(parse_cache_tags(&h), vec!["hero", "news"]);
    }

    #[test]
    fn byte_range_parsing_and_chunk_mapping() {
        assert_eq!(
            parse_byte_range("bytes=0-1048575", 3 * 1024 * 1024),
            RangeParseResult::Satisfiable(ByteRange {
                start: 0,
                end: 1_048_575
            })
        );
        assert_eq!(
            parse_byte_range("bytes=1048576-2097152", 3 * 1024 * 1024),
            RangeParseResult::Satisfiable(ByteRange {
                start: 1_048_576,
                end: 2_097_152
            })
        );
        let br = ByteRange {
            start: 1_048_576,
            end: 2_097_152,
        };
        assert_eq!(br.chunk_span(1024 * 1024), (1, 2));
        assert_eq!(
            parse_byte_range("bytes=-10", 100),
            RangeParseResult::Satisfiable(ByteRange { start: 90, end: 99 })
        );
        assert_eq!(
            parse_byte_range("bytes=100-110", 100),
            RangeParseResult::Unsatisfiable
        );
    }
}
