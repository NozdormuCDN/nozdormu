//! Path decoding, traversal protection, canonical root confinement, and MIME lookup.

use std::path::{Path, PathBuf};

/// Outcome of validating and resolving a request URL path against a canonical root directory.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum PathOutcome {
    /// Valid regular file path confined inside the canonical root directory.
    File {
        /// Canonical absolute filesystem path of the target file.
        path: PathBuf,
        /// Normalized relative path key (forward-slash separated).
        rel_key: String,
        /// MIME `Content-Type` derived from the original request file extension.
        content_type: &'static str,
    },
    /// Malformed or unsafe path rejected with `400 Bad Request`.
    BadRequest,
    /// Traversal attempt or symlink escaping the canonical root rejected with `403 Forbidden`.
    Forbidden,
    /// Target file does not exist or is not a regular file (`404 Not Found`).
    NotFound,
}

/// Resolves a raw HTTP URI path against `canonical_root` with optional segment-boundary
/// `strip_prefix`.
///
/// Rejects NUL bytes, backslashes, ASCII control characters, invalid/overlong UTF-8 percent
/// encodings, `..` traversal segments, and symlinks pointing outside `canonical_root`.
pub(crate) fn resolve_safe_path(
    canonical_root: &Path,
    strip_prefix: Option<&str>,
    raw_uri_path: &str,
) -> PathOutcome {
    let path_only = raw_uri_path
        .split_once('?')
        .map_or(raw_uri_path, |(p, _)| p);
    if !path_only.starts_with('/') {
        return PathOutcome::BadRequest;
    }

    let decoded_bytes = match percent_decode_strict(path_only.as_bytes()) {
        Ok(b) => b,
        Err(bad) => {
            return if bad {
                PathOutcome::BadRequest
            } else {
                PathOutcome::Forbidden
            };
        }
    };

    let Ok(decoded) = std::str::from_utf8(&decoded_bytes) else {
        return PathOutcome::BadRequest;
    };

    // Double-decode check: catch double-encoded traversal vectors such as `%252e%252e%252f`.
    if decoded.contains('%')
        && let Ok(once_more) = percent_decode_strict(decoded.as_bytes())
        && let Ok(twice) = std::str::from_utf8(&once_more)
        && twice.split('/').any(|seg| seg == "..")
    {
        return PathOutcome::Forbidden;
    }

    if decoded
        .bytes()
        .any(|b| b == 0 || b == b'\\' || b < 0x20 || b == 0x7f)
    {
        return PathOutcome::BadRequest;
    }

    let stripped = match strip_prefix {
        Some(prefix) if !prefix.is_empty() && prefix != "/" => {
            let norm = prefix.trim_end_matches('/');
            if decoded == norm {
                return PathOutcome::NotFound;
            }
            let Some(rest) = decoded.strip_prefix(norm) else {
                return PathOutcome::NotFound;
            };
            if !rest.starts_with('/') {
                return PathOutcome::NotFound;
            }
            rest
        }
        _ => decoded,
    };

    let mut rel_segments: Vec<&str> = Vec::new();
    for seg in stripped.split('/') {
        if seg.is_empty() || seg == "." {
            continue;
        }
        if seg == ".." || seg.contains('\\') || seg.contains(':') {
            return PathOutcome::Forbidden;
        }
        rel_segments.push(seg);
    }

    if rel_segments.is_empty() {
        return PathOutcome::NotFound;
    }

    let mut candidate = canonical_root.to_path_buf();
    let mut rel_key = String::new();
    for (idx, seg) in rel_segments.iter().enumerate() {
        candidate.push(seg);
        if idx > 0 {
            rel_key.push('/');
        }
        rel_key.push_str(seg);
    }

    let Ok(canonical_target) = std::fs::canonicalize(&candidate) else {
        return PathOutcome::NotFound;
    };
    if !canonical_target.starts_with(canonical_root) {
        return PathOutcome::Forbidden;
    }
    let Ok(meta) = std::fs::metadata(&canonical_target) else {
        return PathOutcome::NotFound;
    };
    if !meta.is_file() {
        return PathOutcome::NotFound;
    }

    let content_type = mime_for_path(&rel_key);
    PathOutcome::File {
        path: canonical_target,
        rel_key,
        content_type,
    }
}

/// Checks whether a pre-compressed sibling (`<target>.br` or `<target>.gz`) exists strictly
/// inside `canonical_root` as a regular file.
pub(crate) fn resolve_sidecar(canonical_root: &Path, target: &Path, ext: &str) -> Option<PathBuf> {
    let mut os = target.as_os_str().to_os_string();
    os.push(ext);
    let sidecar = PathBuf::from(os);
    let canonical_sidecar = std::fs::canonicalize(&sidecar).ok()?;
    if !canonical_sidecar.starts_with(canonical_root) {
        return None;
    }
    let meta = std::fs::metadata(&canonical_sidecar).ok()?;
    meta.is_file().then_some(canonical_sidecar)
}

/// Strictly decodes `%XX` sequences in a URL path. Returns `Err(true)` for malformed percent
/// syntax and `Err(false)` for forbidden encoded bytes (`%00`, `%5c`/`%5C`).
fn percent_decode_strict(input: &[u8]) -> Result<Vec<u8>, bool> {
    let mut out = Vec::with_capacity(input.len());
    let mut i = 0;
    while i < input.len() {
        let b = input[i];
        if b == b'%' {
            if i + 2 >= input.len() {
                return Err(true);
            }
            let hi = hex_val(input[i + 1]).ok_or(true)?;
            let lo = hex_val(input[i + 2]).ok_or(true)?;
            let decoded = (hi << 4) | lo;
            if decoded == 0 || decoded == b'\\' {
                return Err(false);
            }
            out.push(decoded);
            i += 3;
        } else {
            if b == 0 || b == b'\\' {
                return Err(false);
            }
            out.push(b);
            i += 1;
        }
    }
    Ok(out)
}

const fn hex_val(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

/// Determines the HTTP `Content-Type` header value from a file extension.
#[must_use]
pub fn mime_for_path(path: &str) -> &'static str {
    let ext = path
        .rsplit_once('/')
        .map_or(path, |(_, name)| name)
        .rsplit_once('.')
        .map_or("", |(_, e)| e);
    if ext.eq_ignore_ascii_case("css") {
        "text/css"
    } else if ext.eq_ignore_ascii_case("js") || ext.eq_ignore_ascii_case("mjs") {
        "application/javascript"
    } else if ext.eq_ignore_ascii_case("html") || ext.eq_ignore_ascii_case("htm") {
        "text/html"
    } else if ext.eq_ignore_ascii_case("json") {
        "application/json"
    } else if ext.eq_ignore_ascii_case("svg") {
        "image/svg+xml"
    } else if ext.eq_ignore_ascii_case("webp") {
        "image/webp"
    } else if ext.eq_ignore_ascii_case("woff2") {
        "font/woff2"
    } else if ext.eq_ignore_ascii_case("woff") {
        "font/woff"
    } else if ext.eq_ignore_ascii_case("png") {
        "image/png"
    } else if ext.eq_ignore_ascii_case("jpg") || ext.eq_ignore_ascii_case("jpeg") {
        "image/jpeg"
    } else if ext.eq_ignore_ascii_case("gif") {
        "image/gif"
    } else if ext.eq_ignore_ascii_case("ico") {
        "image/x-icon"
    } else if ext.eq_ignore_ascii_case("txt") {
        "text/plain"
    } else if ext.eq_ignore_ascii_case("wasm") {
        "application/wasm"
    } else if ext.eq_ignore_ascii_case("xml") {
        "application/xml"
    } else if ext.eq_ignore_ascii_case("map") {
        "application/json"
    } else {
        "application/octet-stream"
    }
}
