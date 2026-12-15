//! HTTP header hygiene, hop-by-hop cleanup, host extraction, and WebSocket detection.

use std::net::IpAddr;

use http::header::{CONNECTION, HOST, HeaderName, HeaderValue, UPGRADE, VIA};
use http::{HeaderMap, Method, Request, Uri, Version};

const HOP_BY_HOP_HEADERS: &[&str] = &[
    "connection",
    "keep-alive",
    "proxy-authenticate",
    "proxy-authorization",
    "te",
    "trailers",
    "transfer-encoding",
    "upgrade",
];

const X_FORWARDED_FOR: HeaderName = HeaderName::from_static("x-forwarded-for");
const X_FORWARDED_PROTO: HeaderName = HeaderName::from_static("x-forwarded-proto");
const X_FORWARDED_HOST: HeaderName = HeaderName::from_static("x-forwarded-host");

/// Extracts the normalized host (lowercased, without port or trailing dot) from the request URI
/// authority or `Host` header.
#[must_use]
pub(crate) fn extract_request_host<B>(req: &Request<B>) -> Option<String> {
    if let Some(authority) = req.uri().authority() {
        return normalize_host_str(authority.host());
    }
    let host_hdr = req.headers().get(HOST)?.to_str().ok()?;
    strip_port_and_normalize(host_hdr)
}

fn strip_port_and_normalize(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }
    if let Some(rest) = trimmed.strip_prefix('[') {
        let end = rest.find(']')?;
        return normalize_host_str(&rest[..end]);
    }
    if let Some((host, port)) = trimmed.rsplit_once(':')
        && port.chars().all(|c| c.is_ascii_digit())
    {
        return normalize_host_str(host);
    }
    normalize_host_str(trimmed)
}

fn normalize_host_str(host: &str) -> Option<String> {
    let trimmed = host.trim();
    let no_dot = trimmed.strip_suffix('.').unwrap_or(trimmed);
    if no_dot.is_empty() {
        None
    } else {
        Some(no_dot.to_ascii_lowercase())
    }
}

/// Returns `true` when the request is a valid HTTP/1.1 WebSocket `Upgrade` handshake.
#[must_use]
pub(crate) fn is_websocket_upgrade<B>(req: &Request<B>) -> bool {
    if req.method() != Method::GET {
        return false;
    }
    let has_upgrade_conn = req
        .headers()
        .get_all(CONNECTION)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .flat_map(|s| s.split(','))
        .any(|tok| tok.trim().eq_ignore_ascii_case("upgrade"));

    let has_ws_upgrade = req
        .headers()
        .get(UPGRADE)
        .and_then(|v| v.to_str().ok())
        .is_some_and(|v| v.trim().eq_ignore_ascii_case("websocket"));

    has_upgrade_conn && has_ws_upgrade
}

/// Removes RFC 9110 hop-by-hop headers (plus any headers named in `Connection`).
///
/// When `preserve_upgrade` is `true`, `Connection` and `Upgrade` are retained for WebSocket
/// upgrade forwarding.
pub(crate) fn clean_hop_by_hop_headers(headers: &mut HeaderMap, preserve_upgrade: bool) {
    let mut dynamic_hop_headers = Vec::new();
    for val in headers.get_all(CONNECTION) {
        if let Ok(s) = val.to_str() {
            for token in s.split(',') {
                let name = token.trim().to_ascii_lowercase();
                if !(name.is_empty() || preserve_upgrade && name == "upgrade") {
                    dynamic_hop_headers.push(name);
                }
            }
        }
    }

    for &name in HOP_BY_HOP_HEADERS {
        if preserve_upgrade && (name == "connection" || name == "upgrade") {
            continue;
        }
        if let Ok(hdr) = HeaderName::from_bytes(name.as_bytes()) {
            headers.remove(&hdr);
        }
    }

    for name in dynamic_hop_headers {
        if let Ok(hdr) = HeaderName::from_bytes(name.as_bytes()) {
            headers.remove(&hdr);
        }
    }
}

/// Appends `Via`, `X-Forwarded-For`, `X-Forwarded-Proto`, and `X-Forwarded-Host` on outbound
/// upstream requests.
pub(crate) fn apply_forwarding_headers(
    headers: &mut HeaderMap,
    client_ip: IpAddr,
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
        Some(existing) if !existing.is_empty() => format!("{existing}, {via_token}"),
        _ => via_token.to_owned(),
    };
    if let Ok(val) = HeaderValue::from_str(&merged_via) {
        headers.insert(VIA, val);
    }

    let client_ip_str = client_ip.to_string();
    let merged_xff = match headers.get(&X_FORWARDED_FOR).and_then(|v| v.to_str().ok()) {
        Some(existing) if !existing.is_empty() => format!("{existing}, {client_ip_str}"),
        _ => client_ip_str,
    };
    if let Ok(val) = HeaderValue::from_str(&merged_xff) {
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

/// Normalizes an outbound request URI to origin-form (`/path?query`) so upstream HTTP/1.1 servers
/// do not receive an HTTP/2 absolute-form URI unless required, while preserving `Host`.
pub(crate) fn normalize_outbound_uri(uri: &Uri, headers: &mut HeaderMap) -> Uri {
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
