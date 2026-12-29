//! Safe compile-time in-process [`EdgeModule`] extension registry for `nozdormu-edge`.
//!
//! Modules execute inside the exact same listener, HTTP parser, routing table, and response
//! writer as upstream proxy and static routes.

use std::sync::Arc;

use bytes::BytesMut;
use http::header::{CONTENT_LENGTH, CONTENT_TYPE, HeaderName, HeaderValue};
use http::{Response, StatusCode};
use nozdormu_edge_upstream::{BoxBody, full_body};
use rustc_hash::FxHashMap;
use smallvec::SmallVec;

use crate::pipeline::IngressProtocol;

/// Default maximum request body size accepted by a module (`16 MiB`).
pub const DEFAULT_MODULE_MAX_BODY_BYTES: usize = 16 * 1024 * 1024;

/// Capabilities declared by an [`EdgeModule`] to avoid unnecessary allocations on hot paths.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ModuleCapabilities {
    /// When `true`, request headers are collected into [`ModuleRequest::headers`].
    pub needs_headers: bool,
    /// When `true`, the request body (if any) is read and passed to [`ModuleRequest::body`].
    pub accepts_body: bool,
    /// Hard upper bound on request body bytes read for this module (`413` above limit).
    pub max_body_bytes: usize,
}

impl Default for ModuleCapabilities {
    fn default() -> Self {
        Self {
            needs_headers: false,
            accepts_body: false,
            max_body_bytes: DEFAULT_MODULE_MAX_BODY_BYTES,
        }
    }
}

/// Borrowed view of a parsed HTTP request passed to [`EdgeModule::handle`].
#[derive(Debug, Clone, Copy)]
pub struct ModuleRequest<'a> {
    /// HTTP method bytes (e.g. `b"GET"`, `b"POST"`).
    pub method: &'a [u8],
    /// Normalized request path bytes without query string (e.g. `b"/baseline11"`).
    pub path: &'a [u8],
    /// Raw query string bytes without leading `'?'` (empty if absent).
    pub query: &'a [u8],
    /// Request header `(name, value)` pairs (empty when `needs_headers == false`).
    pub headers: &'a [(&'a [u8], &'a [u8])],
    /// Request body bytes (empty when `accepts_body == false` or body is empty).
    pub body: &'a [u8],
    /// Negotiated ingress HTTP protocol (`Http1`, `Http2`, `Http3`).
    pub protocol: IngressProtocol,
    /// Whether the request arrived over TLS/QUIC.
    pub is_tls: bool,
}

/// Reusable response buffer populated by [`EdgeModule::handle`].
#[derive(Debug)]
pub struct ModuleResponse {
    /// HTTP response status code.
    pub status: StatusCode,
    /// Optional `Content-Type` header value.
    pub content_type: Option<HeaderValue>,
    /// Additional response headers.
    pub headers: SmallVec<[(HeaderName, HeaderValue); 4]>,
    /// Response body buffer reused across keep-alive requests.
    pub body: BytesMut,
}

impl Default for ModuleResponse {
    fn default() -> Self {
        Self::new()
    }
}

impl ModuleResponse {
    /// Creates an empty `200 OK` reusable response buffer.
    #[must_use]
    pub fn new() -> Self {
        Self {
            status: StatusCode::OK,
            content_type: None,
            headers: SmallVec::new(),
            body: BytesMut::with_capacity(256),
        }
    }

    /// Resets status, headers, and body length while preserving allocated capacity.
    pub fn clear(&mut self) {
        self.status = StatusCode::OK;
        self.content_type = None;
        self.headers.clear();
        self.body.clear();
    }

    /// Sets the HTTP status code (`200` if `code` is invalid).
    pub fn set_status(&mut self, code: u16) {
        self.status = StatusCode::from_u16(code).unwrap_or(StatusCode::INTERNAL_SERVER_ERROR);
    }

    /// Sets `Content-Type` from a static MIME string.
    pub fn set_content_type(&mut self, value: &'static str) {
        self.content_type = Some(HeaderValue::from_static(value));
    }

    /// Appends a response header when `name` and `value` are valid HTTP header tokens.
    pub fn insert_header(&mut self, name: &'static str, value: &str) {
        if let Ok(n) = HeaderName::from_bytes(name.as_bytes())
            && let Ok(v) = HeaderValue::from_str(value)
        {
            self.headers.push((n, v));
        }
    }

    /// Appends a static response header without fallible parsing overhead.
    pub fn insert_static_header(&mut self, name: HeaderName, value: HeaderValue) {
        self.headers.push((name, value));
    }

    /// Replaces the response body bytes.
    pub fn set_body(&mut self, bytes: &[u8]) {
        self.body.clear();
        self.body.extend_from_slice(bytes);
    }

    /// Returns a mutable reference to the reusable body buffer.
    pub fn body_mut(&mut self) -> &mut BytesMut {
        &mut self.body
    }

    /// Converts this response into a boxed `http::Response<BoxBody>`, omitting body bytes for
    /// `HEAD` requests while keeping `Content-Length` equal to the entity length.
    #[must_use]
    pub fn into_http_response(self, is_head: bool) -> Response<BoxBody> {
        let len = self.body.len();
        let payload = if is_head {
            bytes::Bytes::new()
        } else {
            self.body.freeze()
        };
        let mut resp = Response::new(full_body(payload));
        *resp.status_mut() = self.status;
        let headers = resp.headers_mut();
        if let Some(ct) = self.content_type {
            headers.insert(CONTENT_TYPE, ct);
        }
        headers.insert(CONTENT_LENGTH, HeaderValue::from(len));
        for (name, value) in self.headers {
            headers.append(name, value);
        }
        resp
    }

    /// Converts this response into a boxed `http::Response<BoxBody>` by splitting off the written
    /// payload bytes while preserving any remaining slab capacity inside `self.body` for reuse.
    #[must_use]
    pub fn take_http_response(&mut self, is_head: bool) -> Response<BoxBody> {
        let len = self.body.len();
        let payload = if is_head {
            self.body.clear();
            bytes::Bytes::new()
        } else {
            self.body.split().freeze()
        };
        let mut resp = Response::new(full_body(payload));
        *resp.status_mut() = self.status;
        let headers = resp.headers_mut();
        if let Some(ct) = self.content_type.take() {
            headers.insert(CONTENT_TYPE, ct);
        }
        headers.insert(CONTENT_LENGTH, HeaderValue::from(len));
        for (name, value) in self.headers.drain(..) {
            headers.append(name, value);
        }
        self.status = StatusCode::OK;
        resp
    }
}

/// Trait implemented by in-process modules registered in [`ModuleRegistry`].
pub trait EdgeModule: Send + Sync + 'static {
    /// Declares header and body handling requirements for this module.
    fn capabilities(&self) -> ModuleCapabilities {
        ModuleCapabilities::default()
    }

    /// Handles a single parsed HTTP request and writes the reply into `resp`.
    fn handle(&self, req: &ModuleRequest<'_>, resp: &mut ModuleResponse);
}

/// Immutable registry mapping route module names to [`EdgeModule`] implementations.
#[derive(Default)]
pub struct ModuleRegistry {
    modules: FxHashMap<String, Arc<dyn EdgeModule>>,
}

impl std::fmt::Debug for ModuleRegistry {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let names: Vec<&str> = self.modules.keys().map(String::as_str).collect();
        f.debug_struct("ModuleRegistry")
            .field("modules", &names)
            .finish()
    }
}

impl ModuleRegistry {
    /// Creates an empty module registry.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Registers a module under `name`, replacing any existing registration with the same name.
    pub fn register<M: EdgeModule>(&mut self, name: impl Into<String>, module: M) -> &mut Self {
        self.modules.insert(name.into(), Arc::new(module));
        self
    }

    /// Registers an already-`Arc`-wrapped module under `name`.
    pub fn register_arc(
        &mut self,
        name: impl Into<String>,
        module: Arc<dyn EdgeModule>,
    ) -> &mut Self {
        self.modules.insert(name.into(), module);
        self
    }

    /// Looks up a registered module by name.
    #[must_use]
    pub fn get(&self, name: &str) -> Option<&Arc<dyn EdgeModule>> {
        self.modules.get(name)
    }

    /// Returns `true` when no modules are registered.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.modules.is_empty()
    }
}
