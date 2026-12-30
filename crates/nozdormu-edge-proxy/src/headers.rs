//! HTTP header hygiene, hop-by-hop cleanup, host extraction, and WebSocket detection.

use std::io::{Cursor, Write as _};
use std::net::IpAddr;

use http::header::{
    CONNECTION, HOST, HeaderName, HeaderValue, PROXY_AUTHENTICATE, PROXY_AUTHORIZATION, TE,
    TRAILER, TRANSFER_ENCODING, UPGRADE, VIA,
};
use http::{HeaderMap, Method, Request, Uri, Version};

const KEEP_ALIVE: HeaderName = HeaderName::from_static("keep-alive");
const TRAILERS: HeaderName = HeaderName::from_static("trailers");
const X_FORWARDED_FOR: HeaderName = HeaderName::from_static("x-forwarded-for");
const X_FORWARDED_PROTO: HeaderName = HeaderName::from_static("x-forwarded-proto");
const X_FORWARDED_HOST: HeaderName = HeaderName::from_static("x-forwarded-host");
const MESH_HEADER_PREFIX: &str = "x-nozdormu-mesh-";

/// Strips any inbound `x-nozdormu-mesh-*` headers on public ingress so external clients cannot
/// smuggle internal mesh routing metadata. Zero-alloc when no matching header is present.
pub(crate) fn strip_public_mesh_headers(headers: &mut HeaderMap) {
    if !headers
        .keys()
        .any(|k| k.as_str().starts_with(MESH_HEADER_PREFIX))
    {
        return;
    }
    let to_remove: Vec<HeaderName> = headers
        .keys()
        .filter(|k| k.as_str().starts_with(MESH_HEADER_PREFIX))
        .cloned()
        .collect();
    for name in to_remove {
        headers.remove(name);
    }
}

const BIT_CONNECTION: u16 = 1 << 0;
const BIT_UPGRADE: u16 = 1 << 1;
const BIT_KEEP_ALIVE: u16 = 1 << 2;
const BIT_PROXY_AUTHENTICATE: u16 = 1 << 3;
const BIT_PROXY_AUTHORIZATION: u16 = 1 << 4;
const BIT_TE: u16 = 1 << 5;
const BIT_TRAILER: u16 = 1 << 6;
const BIT_TRAILERS: u16 = 1 << 7;
const BIT_TRANSFER_ENCODING: u16 = 1 << 8;

/// Zero-allocation normalized host buffer for common hostnames (`<= 256` bytes).
#[allow(clippy::large_enum_variant)]
pub(crate) enum HostBorrow<'a> {
    Borrowed(&'a str),
    Inline { buf: [u8; 256], len: usize },
    Owned(String),
}

impl HostBorrow<'_> {
    pub(crate) fn as_str(&self) -> &str {
        match self {
            Self::Borrowed(s) => s,
            Self::Inline { buf, len } => std::str::from_utf8(&buf[..*len]).unwrap_or(""),
            Self::Owned(s) => s.as_str(),
        }
    }
}

/// Formats an IP address into a reusable [`HeaderValue`] once per accepted TCP connection.
#[must_use]
pub(crate) fn format_ip_header_value(ip: IpAddr) -> Option<HeaderValue> {
    let mut ip_buf = [0u8; 48];
    let mut cursor = Cursor::new(&mut ip_buf[..]);
    let _ = write!(cursor, "{ip}");
    let ip_len = usize::try_from(cursor.position()).unwrap_or(0);
    HeaderValue::from_bytes(&ip_buf[..ip_len]).ok()
}

/// Extracts the normalized host from `uri` authority or `Host` header without heap allocation.
#[must_use]
pub(crate) fn extract_request_host_parts<'a>(
    uri: &'a Uri,
    headers: &'a HeaderMap,
) -> Option<HostBorrow<'a>> {
    if let Some(authority) = uri.authority() {
        return normalize_host_borrow(authority.host());
    }
    let host_hdr = headers.get(HOST)?.to_str().ok()?;
    strip_port_and_normalize_borrow(host_hdr)
}

/// Extracts the normalized host (lowercased, without port or trailing dot) from the request URI
/// authority or `Host` header without heap allocation on common hostnames.
#[must_use]
pub(crate) fn extract_request_host_fast<B>(req: &Request<B>) -> Option<HostBorrow<'_>> {
    extract_request_host_parts(req.uri(), req.headers())
}

/// Extracts the normalized host (lowercased, without port or trailing dot) from the request URI
/// authority or `Host` header.
#[must_use]
pub(crate) fn extract_request_host<B>(req: &Request<B>) -> Option<String> {
    extract_request_host_fast(req).map(|h| h.as_str().to_owned())
}

fn strip_port_and_normalize_borrow(raw: &str) -> Option<HostBorrow<'_>> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }
    if let Some(rest) = trimmed.strip_prefix('[') {
        let end = rest.find(']')?;
        return normalize_host_borrow(&rest[..end]);
    }
    if let Some((host, port)) = trimmed.rsplit_once(':')
        && port.bytes().all(|b| b.is_ascii_digit())
    {
        return normalize_host_borrow(host);
    }
    normalize_host_borrow(trimmed)
}

fn normalize_host_borrow(host: &str) -> Option<HostBorrow<'_>> {
    let trimmed = host.trim();
    let no_dot = trimmed.strip_suffix('.').unwrap_or(trimmed);
    if no_dot.is_empty() {
        return None;
    }
    if !no_dot.bytes().any(|b| b.is_ascii_uppercase()) {
        return Some(HostBorrow::Borrowed(no_dot));
    }
    if no_dot.len() <= 256 {
        let mut buf = [0u8; 256];
        for (dst, src) in buf.iter_mut().zip(no_dot.bytes()) {
            *dst = src.to_ascii_lowercase();
        }
        return Some(HostBorrow::Inline {
            buf,
            len: no_dot.len(),
        });
    }
    Some(HostBorrow::Owned(no_dot.to_ascii_lowercase()))
}

/// Returns `true` when the request is a valid HTTP/1.1 WebSocket `Upgrade` handshake.
#[must_use]
pub(crate) fn is_websocket_upgrade<B>(req: &Request<B>) -> bool {
    if req.method() != Method::GET || !req.headers().contains_key(UPGRADE) {
        return false;
    }
    let has_ws_upgrade = req
        .headers()
        .get(UPGRADE)
        .and_then(|v| v.to_str().ok())
        .is_some_and(|v| v.trim().eq_ignore_ascii_case("websocket"));
    if !has_ws_upgrade {
        return false;
    }
    req.headers()
        .get_all(CONNECTION)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .flat_map(|s| s.split(','))
        .any(|tok| tok.trim().eq_ignore_ascii_case("upgrade"))
}

/// Removes RFC 9110 hop-by-hop headers (plus any headers named in `Connection`) using a single
/// SipHash-free key scan bitmask.
///
/// When `preserve_upgrade` is `true`, `Connection` and `Upgrade` are retained for WebSocket
/// upgrade forwarding.
pub(crate) fn clean_hop_by_hop_headers(headers: &mut HeaderMap, preserve_upgrade: bool) {
    if headers.is_empty() {
        return;
    }
    let mut mask: u16 = 0;
    for name in headers.keys() {
        let bytes = name.as_str().as_bytes();
        match bytes.len() {
            2 if bytes == b"te" => mask |= BIT_TE,
            7 => {
                if bytes == b"upgrade" {
                    mask |= BIT_UPGRADE;
                } else if bytes == b"trailer" {
                    mask |= BIT_TRAILER;
                }
            }
            8 if bytes == b"trailers" => mask |= BIT_TRAILERS,
            10 => {
                if bytes == b"connection" {
                    mask |= BIT_CONNECTION;
                } else if bytes == b"keep-alive" {
                    mask |= BIT_KEEP_ALIVE;
                }
            }
            17 if bytes == b"transfer-encoding" => mask |= BIT_TRANSFER_ENCODING,
            18 if bytes == b"proxy-authenticate" => mask |= BIT_PROXY_AUTHENTICATE,
            19 if bytes == b"proxy-authorization" => mask |= BIT_PROXY_AUTHORIZATION,
            _ => {}
        }
    }
    if mask == 0 {
        return;
    }

    let mut dynamic_hop_headers: Vec<HeaderName> = Vec::new();
    if (mask & BIT_CONNECTION) != 0 {
        for val in headers.get_all(CONNECTION) {
            if let Ok(s) = val.to_str() {
                for token in s.split(',') {
                    let t = token.trim();
                    if t.is_empty()
                        || t.eq_ignore_ascii_case("keep-alive")
                        || t.eq_ignore_ascii_case("close")
                        || t.eq_ignore_ascii_case("upgrade")
                        || t.eq_ignore_ascii_case("connection")
                    {
                        continue;
                    }
                    if let Ok(hdr) = HeaderName::from_bytes(t.as_bytes()) {
                        dynamic_hop_headers.push(hdr);
                    }
                }
            }
        }
    }

    if !preserve_upgrade {
        if (mask & BIT_CONNECTION) != 0 {
            headers.remove(CONNECTION);
        }
        if (mask & BIT_UPGRADE) != 0 {
            headers.remove(UPGRADE);
        }
    }
    if (mask & BIT_KEEP_ALIVE) != 0 {
        headers.remove(KEEP_ALIVE);
    }
    if (mask & BIT_PROXY_AUTHENTICATE) != 0 {
        headers.remove(PROXY_AUTHENTICATE);
    }
    if (mask & BIT_PROXY_AUTHORIZATION) != 0 {
        headers.remove(PROXY_AUTHORIZATION);
    }
    if (mask & BIT_TE) != 0 {
        headers.remove(TE);
    }
    if (mask & BIT_TRAILER) != 0 {
        headers.remove(TRAILER);
    }
    if (mask & BIT_TRAILERS) != 0 {
        headers.remove(TRAILERS);
    }
    if (mask & BIT_TRANSFER_ENCODING) != 0 {
        headers.remove(TRANSFER_ENCODING);
    }

    for name in dynamic_hop_headers {
        headers.remove(name);
    }
}

/// Appends `Via`, `X-Forwarded-For`, `X-Forwarded-Proto`, and `X-Forwarded-Host` on outbound
/// upstream requests, reusing `precomputed_xff` when present to avoid per-request IP formatting.
pub(crate) fn apply_forwarding_headers_with_xff(
    headers: &mut HeaderMap,
    client_ip: IpAddr,
    precomputed_xff: Option<&HeaderValue>,
    is_tls: bool,
    original_host: Option<&str>,
    version: Version,
) {
    let via_token = match version {
        Version::HTTP_2 => "2.0 nozdormu-edge",
        Version::HTTP_3 => "3.0 nozdormu-edge",
        _ => "1.1 nozdormu-edge",
    };
    let merged_via = match headers.get(VIA).and_then(|v| v.to_str().ok()) {
        Some(existing) if !existing.is_empty() => Some(format!("{existing}, {via_token}")),
        _ => None,
    };
    if let Some(via) = merged_via {
        if let Ok(val) = HeaderValue::from_str(&via) {
            headers.insert(VIA, val);
        }
    } else {
        headers.insert(VIA, HeaderValue::from_static(via_token));
    }

    let existing_xff = headers
        .get(&X_FORWARDED_FOR)
        .and_then(|v| v.to_str().ok())
        .filter(|s| !s.is_empty());
    if let Some(existing) = existing_xff {
        let mut ip_buf = [0u8; 48];
        let ip_str = if let Some(val) = precomputed_xff
            && let Ok(s) = val.to_str()
        {
            s
        } else {
            let mut cursor = Cursor::new(&mut ip_buf[..]);
            let _ = write!(cursor, "{client_ip}");
            let ip_len = usize::try_from(cursor.position()).unwrap_or(0);
            std::str::from_utf8(&ip_buf[..ip_len]).unwrap_or("")
        };
        let merged = format!("{existing}, {ip_str}");
        if let Ok(val) = HeaderValue::from_str(&merged) {
            headers.insert(X_FORWARDED_FOR, val);
        }
    } else if let Some(val) = precomputed_xff {
        headers.insert(X_FORWARDED_FOR, val.clone());
    } else if let Some(val) = format_ip_header_value(client_ip) {
        headers.insert(X_FORWARDED_FOR, val);
    }

    let proto = if is_tls { "https" } else { "http" };
    headers.insert(X_FORWARDED_PROTO, HeaderValue::from_static(proto));

    if !headers.contains_key(&X_FORWARDED_HOST)
        && let Some(host) = original_host
        && let Ok(val) = HeaderValue::from_str(host)
    {
        headers.insert(X_FORWARDED_HOST, val);
    }
}

/// Appends `Via`, `X-Forwarded-For`, `X-Forwarded-Proto`, and `X-Forwarded-Host` on outbound
/// upstream requests without allocating on the common single-hop path.
pub(crate) fn apply_forwarding_headers(
    headers: &mut HeaderMap,
    client_ip: IpAddr,
    is_tls: bool,
    original_host: Option<&str>,
    version: Version,
) {
    apply_forwarding_headers_with_xff(headers, client_ip, None, is_tls, original_host, version);
}

/// Normalizes an outbound request URI to origin-form (`/path?query`) only when it currently
/// carries a scheme or authority, avoiding clone/re-parse on standard HTTP/1.1 origin-form URIs.
pub(crate) fn normalize_outbound_uri_in_place<B>(req: &mut Request<B>) {
    if req.uri().scheme().is_none() && req.uri().authority().is_none() {
        return;
    }
    let host_val = if req.headers().contains_key(HOST) {
        None
    } else {
        req.uri()
            .authority()
            .and_then(|a| HeaderValue::from_str(a.as_str()).ok())
    };
    if let Some(val) = host_val {
        req.headers_mut().insert(HOST, val);
    }
    let new_uri = req
        .uri()
        .path_and_query()
        .map_or("/", http::uri::PathAndQuery::as_str)
        .parse::<Uri>()
        .unwrap_or_else(|_| Uri::from_static("/"));
    *req.uri_mut() = new_uri;
}

/// Normalizes an outbound request URI to origin-form (`/path?query`) while preserving `Host`.
pub(crate) fn normalize_outbound_uri(uri: &Uri, headers: &mut HeaderMap) -> Uri {
    if uri.scheme().is_none() && uri.authority().is_none() {
        return uri.clone();
    }
    if !headers.contains_key(HOST)
        && let Some(authority) = uri.authority()
        && let Ok(val) = HeaderValue::from_str(authority.as_str())
    {
        headers.insert(HOST, val);
    }
    let path_and_query = uri
        .path_and_query()
        .map_or("/", http::uri::PathAndQuery::as_str);
    path_and_query
        .parse::<Uri>()
        .unwrap_or_else(|_| Uri::from_static("/"))
}

static SMALL_CONTENT_LENGTH_STRS: [&str; 100] = [
    "0", "1", "2", "3", "4", "5", "6", "7", "8", "9", "10", "11", "12", "13", "14", "15", "16",
    "17", "18", "19", "20", "21", "22", "23", "24", "25", "26", "27", "28", "29", "30", "31", "32",
    "33", "34", "35", "36", "37", "38", "39", "40", "41", "42", "43", "44", "45", "46", "47", "48",
    "49", "50", "51", "52", "53", "54", "55", "56", "57", "58", "59", "60", "61", "62", "63", "64",
    "65", "66", "67", "68", "69", "70", "71", "72", "73", "74", "75", "76", "77", "78", "79", "80",
    "81", "82", "83", "84", "85", "86", "87", "88", "89", "90", "91", "92", "93", "94", "95", "96",
    "97", "98", "99",
];

/// Returns a [`HeaderValue`] for `Content-Length`, avoiding heap allocation for `0..100`.
#[inline]
#[must_use]
pub fn fast_content_length_header_value(len: usize) -> HeaderValue {
    if let Some(&s) = SMALL_CONTENT_LENGTH_STRS.get(len) {
        HeaderValue::from_static(s)
    } else {
        HeaderValue::from(len)
    }
}
