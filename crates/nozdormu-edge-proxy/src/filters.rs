//! Gateway API L7 filter execution (`RequestHeaderModifier`, `ResponseHeaderModifier`,
//! `UrlRewrite`, `RequestRedirect`, `Cors`, `RequestMirror`) and weighted backend selection.

use std::cell::Cell;
use std::sync::Arc;

use http::header::{
    ACCESS_CONTROL_ALLOW_CREDENTIALS, ACCESS_CONTROL_ALLOW_HEADERS, ACCESS_CONTROL_ALLOW_METHODS,
    ACCESS_CONTROL_ALLOW_ORIGIN, ACCESS_CONTROL_EXPOSE_HEADERS, ACCESS_CONTROL_MAX_AGE, HOST,
    HeaderName, HeaderValue, LOCATION, ORIGIN, VARY,
};
use http::{Method, Request, Response, StatusCode, Uri};
use nozdormu_edge_upstream::{BoxBody, SendOptions, UpstreamPoolManager, empty_body};
use nozdormu_gateway_ir::{CorsPolicy, HeaderOp, PathRewrite, RouteFilter, WeightedBackendRef};
use nozdormu_proto::UpstreamPoolId;
use tokio::sync::Semaphore;

const MAX_CONCURRENT_MIRRORS: usize = 64;
static MIRROR_SEM: std::sync::OnceLock<Arc<Semaphore>> = std::sync::OnceLock::new();

fn mirror_semaphore() -> &'static Arc<Semaphore> {
    MIRROR_SEM.get_or_init(|| Arc::new(Semaphore::new(MAX_CONCURRENT_MIRRORS)))
}

fn next_rand_u64() -> u64 {
    thread_local! {
        static TL_SEED: Cell<u64> = const { Cell::new(0x517c_c1b7_2722_0a95) };
    }
    TL_SEED.with(|c| {
        let mut x = c.get();
        x ^= x >> 12;
        x ^= x << 25;
        x ^= x >> 27;
        let next = if x == 0 { 0x9e37_79b9_7f4a_7c15 } else { x };
        c.set(next);
        next.wrapping_mul(0x2545_f491_4f6c_dd1d)
    })
}

/// Outcome after applying request-side [`RouteFilter`]s.
#[derive(Debug)]
pub enum FilterOutcome {
    /// Continue forwarding to upstream with optional async shadow mirror targets.
    Continue {
        /// `(pool_id, fraction_per_mille)` shadow targets selected for mirroring.
        mirrors: Vec<(UpstreamPoolId, u32)>,
        /// Original request `Origin` header (used for CORS response headers).
        req_origin: Option<String>,
    },
    /// Short-circuit immediately with a synthetic response (redirect or CORS preflight).
    Respond(Response<BoxBody>),
}

/// Applies ordered request-side [`RouteFilter`]s in place.
pub fn apply_request_filters(
    req: &mut Request<BoxBody>,
    filters: &[RouteFilter],
    matched_prefix_len: usize,
    is_tls: bool,
) -> FilterOutcome {
    let mut mirrors = Vec::new();
    let req_origin = req
        .headers()
        .get(ORIGIN)
        .and_then(|v| v.to_str().ok())
        .map(str::to_owned);

    for filter in filters {
        match filter {
            RouteFilter::RequestHeaderModifier(op) => apply_header_op(req.headers_mut(), op),
            RouteFilter::UrlRewrite { hostname, path } => {
                if let Some(new_host) = hostname
                    && let Ok(val) = HeaderValue::from_str(new_host)
                {
                    req.headers_mut().insert(HOST, val);
                }
                if let Some(path_rw) = path {
                    let current_path = req.uri().path();
                    let new_path = rewrite_path(current_path, path_rw, matched_prefix_len);
                    let pq = match req.uri().query() {
                        Some(q) => format!("{new_path}?{q}"),
                        None => new_path,
                    };
                    if let Ok(new_pq) = pq.parse::<http::uri::PathAndQuery>() {
                        let mut parts = req.uri().clone().into_parts();
                        parts.path_and_query = Some(new_pq);
                        if let Ok(new_uri) = Uri::from_parts(parts) {
                            *req.uri_mut() = new_uri;
                        }
                    }
                }
            }
            RouteFilter::RequestRedirect {
                scheme,
                hostname,
                path,
                port,
                status_code,
            } => {
                let target_scheme =
                    scheme
                        .as_deref()
                        .unwrap_or(if is_tls { "https" } else { "http" });
                let fallback_host = req
                    .headers()
                    .get(HOST)
                    .and_then(|v| v.to_str().ok())
                    .unwrap_or("localhost");
                let host_no_port = strip_port(fallback_host);
                let target_host = hostname.as_deref().unwrap_or(host_no_port);
                let port_suffix = match (port, target_scheme) {
                    (Some(80), "http") | (Some(443), "https") | (None, _) => String::new(),
                    (Some(p), _) => format!(":{p}"),
                };
                let new_path = match path {
                    Some(rw) => rewrite_path(req.uri().path(), rw, matched_prefix_len),
                    None => req.uri().path().to_owned(),
                };
                let loc = match req.uri().query() {
                    Some(q) => {
                        format!("{target_scheme}://{target_host}{port_suffix}{new_path}?{q}")
                    }
                    None => format!("{target_scheme}://{target_host}{port_suffix}{new_path}"),
                };
                let status = StatusCode::from_u16(*status_code).unwrap_or(StatusCode::FOUND);
                let mut resp = Response::new(empty_body());
                *resp.status_mut() = status;
                if let Ok(val) = HeaderValue::from_str(&loc) {
                    resp.headers_mut().insert(LOCATION, val);
                }
                return FilterOutcome::Respond(resp);
            }
            RouteFilter::Cors(cors) => {
                if req.method() == Method::OPTIONS
                    && req_origin
                        .as_deref()
                        .is_some_and(|o| origin_allowed(cors, o))
                {
                    let mut resp = Response::new(empty_body());
                    *resp.status_mut() = StatusCode::NO_CONTENT;
                    write_cors_headers(&mut resp, cors, req_origin.as_deref(), true);
                    return FilterOutcome::Respond(resp);
                }
            }
            RouteFilter::RequestMirror {
                backend_pool,
                fraction_per_mille,
            } => {
                let frac = (*fraction_per_mille).min(1000);
                if frac > 0 && (frac == 1000 || (next_rand_u64() % 1000) < u64::from(frac)) {
                    mirrors.push((backend_pool.clone(), frac));
                }
            }
            RouteFilter::ResponseHeaderModifier(_) => {}
        }
    }

    FilterOutcome::Continue {
        mirrors,
        req_origin,
    }
}

/// Applies ordered response-side [`RouteFilter`]s in place.
pub fn apply_response_filters(
    resp: &mut Response<BoxBody>,
    filters: &[RouteFilter],
    req_origin: Option<&str>,
) {
    for filter in filters {
        match filter {
            RouteFilter::ResponseHeaderModifier(op) => apply_header_op(resp.headers_mut(), op),
            RouteFilter::Cors(cors) => {
                if let Some(origin) = req_origin
                    && origin_allowed(cors, origin)
                {
                    write_cors_headers(resp, cors, Some(origin), false);
                }
            }
            _ => {}
        }
    }
}

/// Selects one backend from `backends` according to positive weights.
///
/// Returns `None` if `backends` is empty or all weights are `0`.
#[must_use]
pub fn select_weighted_backend(backends: &[WeightedBackendRef]) -> Option<&WeightedBackendRef> {
    if backends.len() == 1 {
        return (backends[0].weight > 0).then_some(&backends[0]);
    }
    let total: u64 = backends.iter().map(|b| u64::from(b.weight)).sum();
    if total == 0 {
        return None;
    }
    let mut ticket = next_rand_u64() % total;
    for b in backends {
        let w = u64::from(b.weight);
        if w == 0 {
            continue;
        }
        if ticket < w {
            return Some(b);
        }
        ticket -= w;
    }
    backends.iter().find(|b| b.weight > 0)
}

/// Dispatches an async fire-and-forget shadow mirror copy when concurrency budget permits.
pub(crate) fn spawn_request_mirror(
    upstreams: Arc<UpstreamPoolManager>,
    pool_id: UpstreamPoolId,
    method: Method,
    uri: Uri,
    headers: http::HeaderMap,
) {
    let Ok(permit) = Arc::clone(mirror_semaphore()).try_acquire_owned() else {
        return;
    };
    tokio::spawn(async move {
        let _permit = permit;
        let mut builder = Request::builder().method(method).uri(uri);
        for (name, val) in &headers {
            builder = builder.header(name, val);
        }
        let Ok(req) = builder.body(empty_body()) else {
            return;
        };
        let _ = upstreams
            .send_request_fast(&pool_id, "", req, SendOptions::default())
            .await;
    });
}

/// Returns `true` for HTTP methods considered safe to retry automatically.
#[must_use]
pub fn is_method_idempotent(method: &Method) -> bool {
    matches!(
        *method,
        Method::GET | Method::HEAD | Method::PUT | Method::DELETE | Method::OPTIONS | Method::TRACE
    )
}

fn apply_header_op(headers: &mut http::HeaderMap, op: &HeaderOp) {
    for name in &op.remove {
        if let Ok(hn) = HeaderName::from_bytes(name.as_bytes()) {
            headers.remove(&hn);
        }
    }
    for (name, value) in &op.set {
        if let (Ok(hn), Ok(hv)) = (
            HeaderName::from_bytes(name.as_bytes()),
            HeaderValue::from_str(value),
        ) {
            headers.insert(hn, hv);
        }
    }
    for (name, value) in &op.add {
        if let (Ok(hn), Ok(hv)) = (
            HeaderName::from_bytes(name.as_bytes()),
            HeaderValue::from_str(value),
        ) {
            headers.append(hn, hv);
        }
    }
}

fn rewrite_path(current_path: &str, rw: &PathRewrite, matched_prefix_len: usize) -> String {
    match rw {
        PathRewrite::ReplaceFullPath(full) => {
            if full.starts_with('/') {
                full.clone()
            } else {
                format!("/{full}")
            }
        }
        PathRewrite::ReplacePrefixMatch(repl) => {
            let suffix = current_path.get(matched_prefix_len..).unwrap_or("");
            let base = repl.trim_end_matches('/');
            if suffix.is_empty() {
                if base.is_empty() {
                    "/".to_owned()
                } else {
                    base.to_owned()
                }
            } else if suffix.starts_with('/') {
                format!("{base}{suffix}")
            } else {
                format!("{base}/{suffix}")
            }
        }
    }
}

fn strip_port(host: &str) -> &str {
    if let Some(rest) = host.strip_prefix('[') {
        if let Some((ip, _)) = rest.split_once(']') {
            return &host[..=ip.len() + 1];
        }
        return host;
    }
    host.rsplit_once(':').map_or(host, |(h, _)| h)
}

fn origin_allowed(cors: &CorsPolicy, origin: &str) -> bool {
    cors.allow_origins
        .iter()
        .any(|o| o == "*" || o.eq_ignore_ascii_case(origin))
}

fn write_cors_headers(
    resp: &mut Response<BoxBody>,
    cors: &CorsPolicy,
    origin: Option<&str>,
    is_preflight: bool,
) {
    let headers = resp.headers_mut();
    let allow_all = cors.allow_origins.iter().any(|o| o == "*");
    let origin_val = if allow_all && !cors.allow_credentials {
        "*".to_owned()
    } else if let Some(o) = origin {
        o.to_owned()
    } else {
        return;
    };
    if let Ok(hv) = HeaderValue::from_str(&origin_val) {
        headers.insert(ACCESS_CONTROL_ALLOW_ORIGIN, hv);
    }
    headers.append(VARY, HeaderValue::from_static("Origin"));
    if cors.allow_credentials {
        headers.insert(
            ACCESS_CONTROL_ALLOW_CREDENTIALS,
            HeaderValue::from_static("true"),
        );
    }
    if is_preflight {
        if !cors.allow_methods.is_empty()
            && let Ok(hv) = HeaderValue::from_str(&cors.allow_methods.join(", "))
        {
            headers.insert(ACCESS_CONTROL_ALLOW_METHODS, hv);
        }
        if !cors.allow_headers.is_empty()
            && let Ok(hv) = HeaderValue::from_str(&cors.allow_headers.join(", "))
        {
            headers.insert(ACCESS_CONTROL_ALLOW_HEADERS, hv);
        }
        if let Some(max_age) = cors.max_age_secs
            && let Ok(hv) = HeaderValue::from_str(&max_age.to_string())
        {
            headers.insert(ACCESS_CONTROL_MAX_AGE, hv);
        }
    } else if !cors.expose_headers.is_empty()
        && let Ok(hv) = HeaderValue::from_str(&cors.expose_headers.join(", "))
    {
        headers.insert(ACCESS_CONTROL_EXPOSE_HEADERS, hv);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn url_rewrite_redirect_and_header_modifiers() {
        let mut req = Request::builder()
            .method(Method::GET)
            .uri("/api/v1/users?active=1")
            .header("host", "example.com")
            .header("x-old", "drop")
            .body(empty_body())
            .expect("req");

        let filters = vec![
            RouteFilter::RequestHeaderModifier(HeaderOp {
                set: vec![("x-added".to_owned(), "yes".to_owned())],
                add: Vec::new(),
                remove: vec!["x-old".to_owned()],
            }),
            RouteFilter::UrlRewrite {
                hostname: Some("backend.internal".to_owned()),
                path: Some(PathRewrite::ReplacePrefixMatch("/internal".to_owned())),
            },
        ];

        let out = apply_request_filters(&mut req, &filters, "/api/v1".len(), false);
        assert!(matches!(out, FilterOutcome::Continue { .. }));
        assert_eq!(
            req.uri()
                .path_and_query()
                .map(http::uri::PathAndQuery::as_str),
            Some("/internal/users?active=1")
        );
        assert_eq!(
            req.headers().get("host").and_then(|v| v.to_str().ok()),
            Some("backend.internal")
        );
        assert_eq!(
            req.headers().get("x-added").and_then(|v| v.to_str().ok()),
            Some("yes")
        );
        assert!(!req.headers().contains_key("x-old"));

        // Redirect test
        let mut req2 = Request::builder()
            .method(Method::GET)
            .uri("/old/page?a=1")
            .header("host", "example.com:8080")
            .body(empty_body())
            .expect("req2");
        let redir_filters = vec![RouteFilter::RequestRedirect {
            scheme: Some("https".to_owned()),
            hostname: None,
            path: Some(PathRewrite::ReplacePrefixMatch("/new".to_owned())),
            port: Some(443),
            status_code: 301,
        }];
        let FilterOutcome::Respond(resp) =
            apply_request_filters(&mut req2, &redir_filters, 4, false)
        else {
            panic!("expected redirect");
        };
        assert_eq!(resp.status(), StatusCode::MOVED_PERMANENTLY);
        assert_eq!(
            resp.headers().get(LOCATION).and_then(|v| v.to_str().ok()),
            Some("https://example.com/new/page?a=1")
        );
    }

    #[test]
    fn weighted_backend_selection_and_zero_weight_guard() {
        let zero = vec![WeightedBackendRef {
            pool_id: UpstreamPoolId::new("a"),
            weight: 0,
            filters: Vec::new(),
        }];
        assert!(select_weighted_backend(&zero).is_none());

        let split = vec![
            WeightedBackendRef {
                pool_id: UpstreamPoolId::new("a"),
                weight: 50,
                filters: Vec::new(),
            },
            WeightedBackendRef {
                pool_id: UpstreamPoolId::new("b"),
                weight: 50,
                filters: Vec::new(),
            },
        ];
        let mut seen_a = 0;
        let mut seen_b = 0;
        for _ in 0..200 {
            let pick = select_weighted_backend(&split).expect("pick");
            if pick.pool_id.as_str() == "a" {
                seen_a += 1;
            } else {
                seen_b += 1;
            }
        }
        assert!(seen_a > 0 && seen_b > 0);
    }
}
