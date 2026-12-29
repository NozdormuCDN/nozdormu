//! Direct zero-`HeaderMap` inline HTTP/1.1 reverse-proxy ingress engine for pure passthrough
//! sites and strictly inbound-only WAF profiles (no response-phase rules, no cache, no
//! access-log path, no governance rules, no compression, plain TCP).
//!
//! Features:
//! - Non-shrinking adaptive read buffer (`16 KiB` -> `72 KiB` / `128 KiB`, retaining `1 MiB`
//!   during active large-body WAF bursts) eliminating Hyper's `8 KiB` sawtooth degradation.
//! - Body coalescing for requests `<= 128 KiB` (and in-memory WAF-inspected bodies up to
//!   `in_memory_limit_bytes`) so headers + body ship in one single `writev` syscall.
//! - Single-pass `httparse` header slicing into `DirectH1Lease::write_buf_mut()` and direct
//!   byte-slice feeding into WAF Phase 1/2 (zero `HeaderMap` allocations, zero `Vec<Bytes>`
//!   buffering, zero extra `req_body_buf` copy on `<= 128 KiB` POSTs).
//! - Zero-copy raw byte splice for clean upstream HTTP/1.1 responses carrying `Date:` and no
//!   hop-by-hop headers.
//! - Strict RFC 9110/9112 error replies (`400` / `413` / `502` / `503` / `504`) preserving
//!   `Unresolved = 0`.
//! - Lossless fallback to Hyper (`PrefixedIo`) whenever a connection uses `Upgrade`, ACME
//!   HTTP-01, `Expect`, Origin Shield, TLS upstream, chunked WAF bodies, `> in_memory_limit_bytes`
//!   WAF spooling, or hot-reloaded governance/response-phase WAF/cache.

use std::cell::RefCell;
use std::convert::Infallible;
use std::io::{self, Cursor, IoSlice, Write as _};
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll, Waker};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use crate::waf::{InboundWafFastHandle, WafInterruption, WafInterruptionAction};
use bytes::{Buf as _, BytesMut};
use http::Method;
use http::StatusCode;
use hyper::body::Incoming;
use hyper::service::service_fn;
use hyper_util::rt::{TokioExecutor, TokioIo};
use hyper_util::server::conn::auto;
use nozdormu_edge_static::StaticFileServer;
use nozdormu_edge_upstream::{BoxBody, UpstreamError, UpstreamPool};
use nozdormu_proto::{SiteId, UpstreamPoolId, WafMode};
use tokio::io::{AsyncRead, AsyncReadExt as _, AsyncWrite, AsyncWriteExt as _, ReadBuf};
use tokio::net::TcpStream;
use tokio::sync::watch;

use crate::headers::format_ip_header_value;
use crate::hooks::RequestOutcomeKind;
use crate::module::{EdgeModule, ModuleCapabilities, ModuleRequest, ModuleResponse};
use crate::pipeline::{ConnContext, IngressProtocol, ProxyPipeline, should_sample_latency};
use crate::server::{ReclaimableTlsIo, finish_reclaimed_tls_shutdown};

const COALESCE_RESPONSE_MAX_BYTES: usize = 8 * 1024;

/// Concrete two-variant transport avoiding generic async state-machine monomorphization bloat
/// across plain TCP and TLS HTTP/1.1 connections.
pub(crate) enum DirectH1Stream {
    Plain(TcpStream),
    Tls(Box<nozdormu_edge_tls::TlsStream<TcpStream>>),
}

impl DirectH1Stream {
    #[inline]
    fn try_read_into(&mut self, buf: &mut BytesMut) -> io::Result<usize> {
        match self {
            Self::Plain(s) => s.try_read_buf(buf),
            Self::Tls(s) => {
                let mut tmp = [0u8; 4096];
                let mut rb = ReadBuf::new(&mut tmp);
                let mut cx = Context::from_waker(Waker::noop());
                match Pin::new(s.as_mut()).poll_read(&mut cx, &mut rb) {
                    Poll::Ready(Ok(())) => {
                        let filled = rb.filled();
                        if !filled.is_empty() {
                            buf.extend_from_slice(filled);
                        }
                        Ok(filled.len())
                    }
                    Poll::Ready(Err(err)) => Err(err),
                    Poll::Pending => Err(io::Error::from(io::ErrorKind::WouldBlock)),
                }
            }
        }
    }

    #[inline]
    fn try_write_slice(&mut self, data: &[u8]) -> io::Result<usize> {
        match self {
            Self::Plain(s) => s.try_write(data),
            Self::Tls(s) => {
                let mut cx = Context::from_waker(Waker::noop());
                match Pin::new(s.as_mut()).poll_write(&mut cx, data) {
                    Poll::Ready(res) => res,
                    Poll::Pending => Err(io::Error::from(io::ErrorKind::WouldBlock)),
                }
            }
        }
    }
}

impl AsyncRead for DirectH1Stream {
    #[inline]
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        match self.get_mut() {
            Self::Plain(s) => Pin::new(s).poll_read(cx, buf),
            Self::Tls(s) => Pin::new(s.as_mut()).poll_read(cx, buf),
        }
    }
}

impl AsyncWrite for DirectH1Stream {
    #[inline]
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        match self.get_mut() {
            Self::Plain(s) => Pin::new(s).poll_write(cx, buf),
            Self::Tls(s) => Pin::new(s.as_mut()).poll_write(cx, buf),
        }
    }

    #[inline]
    fn poll_write_vectored(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bufs: &[IoSlice<'_>],
    ) -> Poll<io::Result<usize>> {
        match self.get_mut() {
            Self::Plain(s) => Pin::new(s).poll_write_vectored(cx, bufs),
            Self::Tls(s) => Pin::new(s.as_mut()).poll_write_vectored(cx, bufs),
        }
    }

    #[inline]
    fn is_write_vectored(&self) -> bool {
        match self {
            Self::Plain(s) => s.is_write_vectored(),
            Self::Tls(s) => s.is_write_vectored(),
        }
    }

    #[inline]
    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match self.get_mut() {
            Self::Plain(s) => Pin::new(s).poll_flush(cx),
            Self::Tls(s) => Pin::new(s.as_mut()).poll_flush(cx),
        }
    }

    #[inline]
    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match self.get_mut() {
            Self::Plain(s) => Pin::new(s).poll_shutdown(cx),
            Self::Tls(s) => Pin::new(s.as_mut()).poll_shutdown(cx),
        }
    }
}

const INITIAL_READ_BUF_CAP: usize = 16 * 1024;
const MEDIUM_READ_BUF_CAP: usize = 72 * 1024;
const STREAM_READ_BUF_CAP: usize = 128 * 1024;
const MAX_RETAINED_BUF_CAP: usize = 256 * 1024;
const MAX_COALESCE_BODY_BYTES: usize = 128 * 1024;
const MAX_HEADER_BYTES: usize = 64 * 1024;
const MAX_TRAILER_BYTES: usize = 16 * 1024;
const MAX_TRAILER_LINES: usize = 64;
const MAX_CHUNK_EXT_BYTES: usize = 4 * 1024;
const MAX_STACK_HEADERS: usize = 128;
const MAX_SPAN_CACHE: usize = 64;
const MAX_HEAP_HEADERS: usize = 256;
const CLIENT_WRITE_BUF_CAP: usize = 4 * 1024;
const FALLBACK_IDLE_IO_TIMEOUT: Duration = Duration::from_secs(120);
const IDLE_KEEPALIVE_TIMEOUT: Duration = Duration::from_secs(15);
const PRESSURE_KEEPALIVE_TIMEOUT: Duration = Duration::from_millis(200);
const HEADER_READ_DEADLINE: Duration = Duration::from_secs(10);
const BODY_READ_DEADLINE: Duration = Duration::from_secs(15);
const BODY_STALL_TIMEOUT: Duration = Duration::from_secs(5);
const CLIENT_WRITE_TIMEOUT: Duration = Duration::from_secs(10);

const WELL_KNOWN_PREFIX: &[u8] = b"/.well-known/acme-challenge/";
const SHIELD_HOP_HEADER_LOWER: &[u8] = b"x-nozdormu-shield-hop";
const MESH_HEADER_PREFIX_LOWER: &[u8] = b"x-nozdormu-mesh-";

const BAD_REQUEST_RESP: &[u8] =
    b"HTTP/1.1 400 Bad Request\r\nContent-Type: text/plain; charset=utf-8\r\nContent-Length: 11\r\nConnection: close\r\n\r\nbad request";
const HEADERS_TOO_LARGE_RESP: &[u8] =
    b"HTTP/1.1 431 Request Header Fields Too Large\r\nContent-Type: text/plain; charset=utf-8\r\nContent-Length: 31\r\nConnection: close\r\n\r\nrequest header fields too large";
const VERSION_NOT_SUPPORTED_RESP: &[u8] =
    b"HTTP/1.1 505 HTTP Version Not Supported\r\nContent-Type: text/plain; charset=utf-8\r\nContent-Length: 26\r\nConnection: close\r\n\r\nhttp version not supported";
const NOT_IMPLEMENTED_RESP: &[u8] =
    b"HTTP/1.1 501 Not Implemented\r\nContent-Type: text/plain; charset=utf-8\r\nContent-Length: 15\r\nConnection: close\r\n\r\nnot implemented";
const EXPECTATION_FAILED_RESP: &[u8] =
    b"HTTP/1.1 417 Expectation Failed\r\nContent-Type: text/plain; charset=utf-8\r\nContent-Length: 18\r\nConnection: close\r\n\r\nexpectation failed";
const PAYLOAD_TOO_LARGE_RESP: &[u8] =
    b"HTTP/1.1 413 Payload Too Large\r\nContent-Type: text/plain; charset=utf-8\r\nContent-Length: 22\r\nConnection: close\r\n\r\nrequest body too large";
const REQUEST_TIMEOUT_RESP: &[u8] =
    b"HTTP/1.1 408 Request Timeout\r\nContent-Type: text/plain; charset=utf-8\r\nContent-Length: 15\r\nConnection: close\r\n\r\nrequest timeout";
const CONTINUE_100_RESP: &[u8] = b"HTTP/1.1 100 Continue\r\n\r\n";
const UNKNOWN_SITE_RESP: &[u8] =
    b"HTTP/1.1 404 Not Found\r\nContent-Type: text/plain; charset=utf-8\r\nContent-Length: 12\r\n\r\nunknown site";
const UNKNOWN_SITE_CLOSE_RESP: &[u8] =
    b"HTTP/1.1 404 Not Found\r\nContent-Type: text/plain; charset=utf-8\r\nContent-Length: 12\r\nConnection: close\r\n\r\nunknown site";
const NOT_READY_CLOSE_RESP: &[u8] = b"HTTP/1.1 503 Service Unavailable\r\nContent-Type: text/plain; charset=utf-8\r\nRetry-After: 5\r\nContent-Length: 59\r\nConnection: close\r\n\r\nedge data plane isolated pending compacted snapshot recovery";

enum DirectRouteTarget {
    Upstream(Arc<UpstreamPool>),
    Static(Arc<StaticFileServer>),
    Module {
        module: Arc<dyn EdgeModule>,
        caps: ModuleCapabilities,
    },
}

enum CachedPathMatcher {
    Any,
    Exact(String),
    LeafPrefix(String),
}

impl CachedPathMatcher {
    #[inline]
    fn matches(&self, path: &str) -> bool {
        match self {
            Self::Any => true,
            Self::Exact(p) => p == path,
            Self::LeafPrefix(prefix) => {
                path.starts_with(prefix.as_str())
                    && (path.len() == prefix.len() || path.as_bytes()[prefix.len()] == b'/')
            }
        }
    }
}

/// Connection-local cached route eliminating per-request `SiteId`/`UpstreamPoolId` String clones,
/// `SiteTable` lookups, `Arc<UpstreamPool>` atomic refcount bumps, and WAF profile lookups on
/// steady-state keep-alive.
struct CachedRoute {
    sites_epoch: u64,
    pools_epoch: u64,
    waf_epoch: u64,
    is_wildcard_only: bool,
    host: String,
    path_matcher: CachedPathMatcher,
    site_id: SiteId,
    h3_alt_svc: bool,
    target: DirectRouteTarget,
    inbound_waf: Option<Arc<dyn InboundWafFastHandle>>,
}

#[derive(Clone, Copy, Default)]
struct Span {
    start: usize,
    end: usize,
}

#[derive(Clone, Copy, Default)]
struct HeaderSpan {
    name: Span,
    val: Span,
}

#[inline]
fn span_of(base: usize, slice: &[u8]) -> Span {
    let start = slice.as_ptr().addr().saturating_sub(base);
    Span {
        start,
        end: start.saturating_add(slice.len()),
    }
}

/// Serves a plain-TCP HTTP/1.1 connection using the direct zero-`HeaderMap` reverse-proxy path,
/// falling back losslessly to Hyper via [`PrefixedIo`] when non-passthrough features are needed.
pub(crate) async fn serve_direct_h1_connection<G>(
    client_stream: TcpStream,
    client_addr: SocketAddr,
    local_addr: SocketAddr,
    pipeline: Arc<ProxyPipeline>,
    drain_rx: watch::Receiver<bool>,
    conn_guard: G,
) {
    let _guard = conn_guard;
    serve_direct_h1_stream(
        DirectH1Stream::Plain(client_stream),
        client_addr,
        local_addr,
        false,
        None,
        pipeline,
        drain_rx,
    )
    .await;
}

/// Serves an already-accepted TLS HTTP/1.1 TCP connection using the direct zero-`HeaderMap` path,
/// guaranteeing TLS `close_notify` on exit and lossless Hyper fallback when required.
#[allow(clippy::too_many_arguments)]
pub(crate) async fn serve_direct_h1_tls_connection<G>(
    client_stream: nozdormu_edge_tls::TlsStream<TcpStream>,
    client_addr: SocketAddr,
    local_addr: SocketAddr,
    tls_sni: Option<String>,
    pipeline: Arc<ProxyPipeline>,
    drain_rx: watch::Receiver<bool>,
    conn_guard: G,
) {
    let _guard = conn_guard;
    serve_direct_h1_stream(
        DirectH1Stream::Tls(Box::new(client_stream)),
        client_addr,
        local_addr,
        true,
        tls_sni,
        pipeline,
        drain_rx,
    )
    .await;
}

#[allow(clippy::too_many_arguments)]
async fn serve_direct_h1_stream(
    mut client_stream: DirectH1Stream,
    client_addr: SocketAddr,
    local_addr: SocketAddr,
    is_tls: bool,
    tls_sni: Option<String>,
    pipeline: Arc<ProxyPipeline>,
    mut drain_rx: watch::Receiver<bool>,
) {
    if let Some(prefix) = run_direct_h1_loop(
        &mut client_stream,
        client_addr,
        local_addr,
        is_tls,
        tls_sni.as_deref(),
        &pipeline,
        &mut drain_rx,
    )
    .await
    {
        handoff_to_hyper(
            client_stream,
            prefix,
            client_addr,
            local_addr,
            is_tls,
            tls_sni,
            pipeline,
            drain_rx,
        )
        .await;
    } else if is_tls {
        let _ = tokio::time::timeout(Duration::from_secs(2), client_stream.shutdown()).await;
    }
}

#[allow(clippy::too_many_lines)]
async fn run_direct_h1_loop(
    client_stream: &mut DirectH1Stream,
    client_addr: SocketAddr,
    local_addr: SocketAddr,
    is_tls: bool,
    tls_sni: Option<&str>,
    pipeline: &ProxyPipeline,
    drain_rx: &mut watch::Receiver<bool>,
) -> Option<BytesMut> {
    let mut read_buf = BytesMut::with_capacity(INITIAL_READ_BUF_CAP);
    let mut write_buf = BytesMut::with_capacity(CLIENT_WRITE_BUF_CAP);
    let mut target_read_cap = INITIAL_READ_BUF_CAP;

    let mut ip_buf = [0u8; 48];
    let ip_len = {
        let mut cursor = Cursor::new(&mut ip_buf[..]);
        let _ = write!(cursor, "{}", client_addr.ip());
        usize::try_from(cursor.position()).unwrap_or(0)
    };
    let client_ip_bytes = &ip_buf[..ip_len];
    let client_ip_str = std::str::from_utf8(client_ip_bytes).unwrap_or("");

    let mut local_ip_buf = [0u8; 48];
    let local_ip_len = {
        let mut cursor = Cursor::new(&mut local_ip_buf[..]);
        let _ = write!(cursor, "{}", local_addr.ip());
        usize::try_from(cursor.position()).unwrap_or(0)
    };
    let local_ip_str = std::str::from_utf8(&local_ip_buf[..local_ip_len]).unwrap_or("");

    let mut cached_route: Option<CachedRoute> = None;
    let mut retain_large_buf = false;
    let mut mod_resp = ModuleResponse::new();
    let mut local_body_buf = Vec::<u8>::new();

    loop {
        if *drain_rx.borrow() {
            return None;
        }
        // Only shrink buffers if they exceeded MAX_RETAINED_BUF_CAP while completely empty
        // and the connection is not actively streaming `> 128 KiB` WAF-inspected bodies.
        if read_buf.is_empty() && read_buf.capacity() > MAX_RETAINED_BUF_CAP && !retain_large_buf {
            read_buf = BytesMut::with_capacity(target_read_cap.min(STREAM_READ_BUF_CAP));
        }

        // Wait for at least one complete HTTP/1.x request head in `read_buf`.
        let head_res = read_next_request_head(
            client_stream,
            &mut read_buf,
            target_read_cap,
            drain_rx,
            pipeline,
        )
        .await;
        let hdr_len = match head_res {
            ReadReqHeadOutcome::Ready(len) => len,
            ReadReqHeadOutcome::Eof | ReadReqHeadOutcome::Drained => return None,
            ReadReqHeadOutcome::BadRequest => {
                let _ = write_with_timeout(client_stream, BAD_REQUEST_RESP).await;
                return None;
            }
            ReadReqHeadOutcome::HeadersTooLarge => {
                let _ = write_with_timeout(client_stream, HEADERS_TOO_LARGE_RESP).await;
                return None;
            }
            ReadReqHeadOutcome::Timeout => {
                let _ = write_with_timeout(client_stream, REQUEST_TIMEOUT_RESP).await;
                return None;
            }
        };

        // Fast inspection & decision without allocating `HeaderMap`.
        let parsed = match parse_and_classify_request(&read_buf[..hdr_len]) {
            Ok(p) => p,
            Err(ClassifyError::BadRequest) => {
                let _ = write_with_timeout(client_stream, BAD_REQUEST_RESP).await;
                return None;
            }
            Err(ClassifyError::HeadersTooLarge) => {
                let _ = write_with_timeout(client_stream, HEADERS_TOO_LARGE_RESP).await;
                return None;
            }
            Err(ClassifyError::VersionNotSupported) => {
                let _ = write_with_timeout(client_stream, VERSION_NOT_SUPPORTED_RESP).await;
                return None;
            }
            Err(ClassifyError::NotImplemented) => {
                let _ = write_with_timeout(client_stream, NOT_IMPLEMENTED_RESP).await;
                return None;
            }
            Err(ClassifyError::ExpectationFailed) => {
                let _ = write_with_timeout(client_stream, EXPECTATION_FAILED_RESP).await;
                return None;
            }
            Err(ClassifyError::FallbackToHyper) => return Some(read_buf),
        };

        // Fall back losslessly if runtime state changed, mesh routing is active, or rare feature is hit.
        if !pipeline.is_direct_h1_eligible()
            || (is_tls && pipeline.has_automatic_https())
            || pipeline.upstreams().has_mesh_relay()
            || parsed.needs_hyper_fallback
        {
            return Some(read_buf);
        }

        if !pipeline.is_data_plane_ready() {
            let _ = client_stream.write_all(NOT_READY_CLOSE_RESP).await;
            return None;
        }

        // Promote non-shrinking read buffer target on medium/large request bodies.
        if let Some(cl) = parsed.content_length {
            if cl > 128 * 1024 {
                target_read_cap = target_read_cap.max(STREAM_READ_BUF_CAP);
            } else if cl > 8 * 1024 {
                target_read_cap = target_read_cap.max(MEDIUM_READ_BUF_CAP);
            }
        } else if parsed.is_chunked {
            target_read_cap = target_read_cap.max(MEDIUM_READ_BUF_CAP);
        }

        let needs_telemetry = pipeline.telemetry().is_some();
        let start = if needs_telemetry && should_sample_latency() {
            Some(Instant::now())
        } else {
            None
        };

        // Normalize host on stack (`<= 256 B`) for site lookup & `x-forwarded-host`.
        let mut host_stack = [0u8; 256];
        let mut host_overflow: Option<String> = None;
        let host_bytes: &[u8] = if let Some(hs) = parsed.host_span {
            let raw_host = &read_buf[hs.start..hs.end];
            match normalize_host_bytes(raw_host, &mut host_stack) {
                HostNorm::Inline(len) => &host_stack[..len],
                HostNorm::Owned(s) => host_overflow.insert(s).as_bytes(),
                HostNorm::Empty => b"",
            }
        } else if is_tls && let Some(sni) = tls_sni {
            match normalize_host_bytes(sni.as_bytes(), &mut host_stack) {
                HostNorm::Inline(len) => &host_stack[..len],
                HostNorm::Owned(s) => host_overflow.insert(s).as_bytes(),
                HostNorm::Empty => b"",
            }
        } else {
            b""
        };
        let host_str = std::str::from_utf8(host_bytes).unwrap_or("");

        // Snapshot metadata strictly as Copy spans/scalars (zero borrows into `read_buf`).
        let method_span = parsed.method_span;
        let origin_path_span = parsed.origin_path_span;
        let method_slice_tmp = &read_buf[method_span.start..method_span.end];
        let mut method_stack = [0u8; 24];
        let method_len = method_slice_tmp.len().min(method_stack.len());
        method_stack[..method_len].copy_from_slice(&method_slice_tmp[..method_len]);
        let method_bytes = &method_stack[..method_len];
        let req_is_head = method_bytes == b"HEAD";
        let client_keep_alive = parsed.client_keep_alive;
        let client_ver_11 = parsed.version == 1;
        let req_cl = parsed.content_length;
        let req_chunked = parsed.is_chunked;
        let uri_auth_span = parsed.uri_auth_span;
        let header_spans = parsed.header_spans;
        let span_count = parsed.span_count;
        let spans_overflow = parsed.spans_overflow;
        let has_dynamic_connection_hops = parsed.has_dynamic_connection_hops;
        let has_expect_continue = parsed.has_expect_continue;

        // Fast zero-alloc route cache lookup (0 String clones, 0 Arc clones on steady state).
        let upstreams_mgr = pipeline.upstreams();
        let cur_sites_epoch = pipeline.sites_epoch();
        let cur_pools_epoch = upstreams_mgr.epoch();
        let cur_waf_epoch = pipeline.waf_epoch();
        let req_path_slice = {
            let raw = std::str::from_utf8(&read_buf[origin_path_span.start..origin_path_span.end])
                .unwrap_or("/");
            raw.split_once('?').map_or(raw, |(p, _)| p)
        };
        let cache_hit = cached_route.as_ref().is_some_and(|r| {
            r.sites_epoch == cur_sites_epoch
                && r.pools_epoch == cur_pools_epoch
                && r.waf_epoch == cur_waf_epoch
                && (r.is_wildcard_only || r.host == host_str)
                && r.path_matcher.matches(req_path_slice)
        });

        if !cache_hit {
            enum RouteRefresh {
                Ok(CachedRoute),
                Unknown,
                FallbackToHyper,
                PoolMissing(SiteId, UpstreamPoolId),
                ModuleMissing(SiteId, String),
            }
            let refresh = pipeline.with_router_snapshot(|router| {
                if is_tls
                    && tls_sni.is_some()
                    && router.is_misdirected_https(Some(local_addr.port()), tls_sni, host_str)
                {
                    return RouteRefresh::FallbackToHyper;
                }
                if !router.is_single_catchall_host_only() {
                    let Some(m) =
                        router.resolve_fast(Some(local_addr.port()), host_str, req_path_slice)
                    else {
                        return RouteRefresh::FallbackToHyper;
                    };
                    if !m
                        .route
                        .flags
                        .contains(nozdormu_gateway_ir::RouteFeatureFlags::DIRECT_H1_ELIGIBLE)
                    {
                        return RouteRefresh::FallbackToHyper;
                    }
                    let site = &m.route.site_projection;
                    if !pipeline.is_site_direct_h1_eligible(site) {
                        return RouteRefresh::FallbackToHyper;
                    }
                    let path_matcher =
                        if m.is_leaf_prefix && m.matched_prefix_len <= req_path_slice.len() {
                            CachedPathMatcher::LeafPrefix(
                                req_path_slice[..m.matched_prefix_len].to_owned(),
                            )
                        } else {
                            CachedPathMatcher::Exact(req_path_slice.to_owned())
                        };
                    if m.route.spec.static_dir.is_some() {
                        let Some(server) = pipeline.static_server_for_route(&m.route.spec.id)
                        else {
                            return RouteRefresh::ModuleMissing(
                                site.id.clone(),
                                "static-dir".to_owned(),
                            );
                        };
                        return RouteRefresh::Ok(CachedRoute {
                            sites_epoch: cur_sites_epoch,
                            pools_epoch: cur_pools_epoch,
                            waf_epoch: cur_waf_epoch,
                            is_wildcard_only: false,
                            host: host_str.to_owned(),
                            path_matcher,
                            site_id: site.id.clone(),
                            h3_alt_svc: site.h3_alt_svc,
                            target: DirectRouteTarget::Static(server),
                            inbound_waf: None,
                        });
                    }
                    if let Some(ref mod_name) = m.route.spec.module {
                        let Some(module) = pipeline.modules().get(mod_name).cloned() else {
                            return RouteRefresh::ModuleMissing(site.id.clone(), mod_name.clone());
                        };
                        let caps = module.capabilities();
                        return RouteRefresh::Ok(CachedRoute {
                            sites_epoch: cur_sites_epoch,
                            pools_epoch: cur_pools_epoch,
                            waf_epoch: cur_waf_epoch,
                            is_wildcard_only: false,
                            host: host_str.to_owned(),
                            path_matcher,
                            site_id: site.id.clone(),
                            h3_alt_svc: site.h3_alt_svc,
                            target: DirectRouteTarget::Module { module, caps },
                            inbound_waf: None,
                        });
                    }
                    if is_tls && site.h3_alt_svc && pipeline.h3_alt_svc_port().is_some() {
                        return RouteRefresh::FallbackToHyper;
                    }
                    let inbound_waf = if pipeline.global_features().waf.allows_activation()
                        && m.route
                            .flags
                            .contains(nozdormu_gateway_ir::RouteFeatureFlags::WAF_ACTIVE)
                        && site.waf.mode != WafMode::Off
                        && site.waf.profile_id.is_some()
                    {
                        let Some(waf_pool) = pipeline.waf_store() else {
                            return RouteRefresh::FallbackToHyper;
                        };
                        let Some(handle) = waf_pool.resolve_inbound_fast_handle(
                            &site.id,
                            &site.waf,
                            Arc::clone(pipeline.waf_audit_sink()),
                        ) else {
                            return RouteRefresh::FallbackToHyper;
                        };
                        Some(handle)
                    } else {
                        None
                    };
                    let pool_id = site.upstream_pool.clone();
                    let Some(pool) = upstreams_mgr.get(&pool_id) else {
                        return RouteRefresh::PoolMissing(site.id.clone(), pool_id);
                    };
                    if !pool.is_plain_tcp_only() {
                        return RouteRefresh::FallbackToHyper;
                    }
                    return RouteRefresh::Ok(CachedRoute {
                        sites_epoch: cur_sites_epoch,
                        pools_epoch: cur_pools_epoch,
                        waf_epoch: cur_waf_epoch,
                        is_wildcard_only: false,
                        host: host_str.to_owned(),
                        path_matcher,
                        site_id: site.id.clone(),
                        h3_alt_svc: site.h3_alt_svc,
                        target: DirectRouteTarget::Upstream(pool),
                        inbound_waf,
                    });
                }

                pipeline.with_sites_snapshot(|table| {
                    let is_wc = table.is_wildcard_only();
                    let site_opt = if is_wc {
                        table.resolve_pre_normalized("")
                    } else {
                        table.resolve_pre_normalized(host_str)
                    };
                    let Some(site) = site_opt else {
                        return RouteRefresh::Unknown;
                    };
                    if !pipeline.is_site_direct_h1_eligible(site) {
                        return RouteRefresh::FallbackToHyper;
                    }
                    if is_tls && site.h3_alt_svc && pipeline.h3_alt_svc_port().is_some() {
                        return RouteRefresh::FallbackToHyper;
                    }
                    let inbound_waf = if pipeline.global_features().waf.allows_activation()
                        && site.waf.mode != WafMode::Off
                        && site.waf.profile_id.is_some()
                    {
                        let Some(waf_pool) = pipeline.waf_store() else {
                            return RouteRefresh::FallbackToHyper;
                        };
                        let Some(handle) = waf_pool.resolve_inbound_fast_handle(
                            &site.id,
                            &site.waf,
                            Arc::clone(pipeline.waf_audit_sink()),
                        ) else {
                            return RouteRefresh::FallbackToHyper;
                        };
                        Some(handle)
                    } else {
                        None
                    };
                    let pool_id = site.upstream_pool.clone();
                    let Some(pool) = upstreams_mgr.get(&pool_id) else {
                        return RouteRefresh::PoolMissing(site.id.clone(), pool_id);
                    };
                    if !pool.is_plain_tcp_only() {
                        return RouteRefresh::FallbackToHyper;
                    }
                    RouteRefresh::Ok(CachedRoute {
                        sites_epoch: cur_sites_epoch,
                        pools_epoch: cur_pools_epoch,
                        waf_epoch: cur_waf_epoch,
                        is_wildcard_only: is_wc,
                        host: if is_wc {
                            String::new()
                        } else {
                            host_str.to_owned()
                        },
                        path_matcher: CachedPathMatcher::Any,
                        site_id: site.id.clone(),
                        h3_alt_svc: site.h3_alt_svc,
                        target: DirectRouteTarget::Upstream(pool),
                        inbound_waf,
                    })
                })
            });

            match refresh {
                RouteRefresh::Ok(route) => {
                    cached_route = Some(route);
                }
                RouteRefresh::Unknown => {
                    let bytes = if client_keep_alive {
                        UNKNOWN_SITE_RESP
                    } else {
                        UNKNOWN_SITE_CLOSE_RESP
                    };
                    let _ = write_with_timeout(client_stream, bytes).await;
                    emit_direct_telemetry(
                        pipeline,
                        &SiteId::new("_unknown"),
                        client_addr,
                        method_bytes,
                        StatusCode::NOT_FOUND,
                        RequestOutcomeKind::UnknownSite,
                        req_cl.unwrap_or(0),
                        12,
                        start,
                    );
                    if !client_keep_alive {
                        return None;
                    }
                    if !discard_request_body_after_early_reply(
                        client_stream,
                        &mut read_buf,
                        hdr_len,
                        req_cl,
                        req_chunked,
                    )
                    .await
                    {
                        return None;
                    }
                    continue;
                }
                RouteRefresh::FallbackToHyper => return Some(read_buf),
                RouteRefresh::ModuleMissing(site_id, mod_name) => {
                    let msg = format!("route target not available: {mod_name}");
                    let _ = write_plain_error(
                        client_stream,
                        &mut write_buf,
                        StatusCode::INTERNAL_SERVER_ERROR,
                        &msg,
                        true,
                    )
                    .await;
                    emit_direct_telemetry(
                        pipeline,
                        &site_id,
                        client_addr,
                        method_bytes,
                        StatusCode::INTERNAL_SERVER_ERROR,
                        RequestOutcomeKind::UpstreamError,
                        req_cl.unwrap_or(0),
                        msg.len() as u64,
                        start,
                    );
                    return None;
                }
                RouteRefresh::PoolMissing(site_id, pool_id) => {
                    let close_client =
                        !client_keep_alive || req_cl.is_some_and(|n| n > 0) || req_chunked;
                    let is_invalid = pool_id.as_str()
                        == nozdormu_gateway_ir::INVALID_BACKEND_POOL_ID
                        || pool_id.as_str() == "none";
                    let status = if is_invalid {
                        StatusCode::INTERNAL_SERVER_ERROR
                    } else {
                        StatusCode::SERVICE_UNAVAILABLE
                    };
                    let msg = format!("upstream pool not found: {}", pool_id.as_str());
                    let _ = write_plain_error(
                        client_stream,
                        &mut write_buf,
                        status,
                        &msg,
                        close_client,
                    )
                    .await;
                    emit_direct_telemetry(
                        pipeline,
                        &site_id,
                        client_addr,
                        method_bytes,
                        status,
                        RequestOutcomeKind::UpstreamError,
                        req_cl.unwrap_or(0),
                        msg.len() as u64,
                        start,
                    );
                    return None;
                }
            }
        }

        let route_ref = cached_route.as_ref()?;
        let site_id = &route_ref.site_id;
        let alt_svc_port = if is_tls && route_ref.h3_alt_svc {
            pipeline.h3_alt_svc_port()
        } else {
            None
        };
        let pool_arc = match &route_ref.target {
            DirectRouteTarget::Upstream(pool) => {
                if has_expect_continue {
                    return Some(read_buf);
                }
                pool
            }
            DirectRouteTarget::Static(static_server) => {
                let mut accept_enc: Option<&str> = None;
                let mut range_hdr: Option<&str> = None;
                for hs in &header_spans[..span_count] {
                    let name = &read_buf[hs.name.start..hs.name.end];
                    if name.len() == 15 && name.eq_ignore_ascii_case(b"accept-encoding") {
                        accept_enc =
                            std::str::from_utf8(trim_ascii(&read_buf[hs.val.start..hs.val.end]))
                                .ok();
                    } else if name.len() == 5 && name.eq_ignore_ascii_case(b"range") {
                        range_hdr =
                            std::str::from_utf8(trim_ascii(&read_buf[hs.val.start..hs.val.end]))
                                .ok();
                    }
                }
                let sresp =
                    static_server.serve_raw(method_bytes, req_path_slice, accept_enc, range_hdr);
                let status = sresp.status;
                let body_len = sresp.content_length as u64;
                if has_expect_continue && (req_cl.is_some_and(|n| n > 0) || req_chunked) {
                    let _ = write_with_timeout(client_stream, CONTINUE_100_RESP).await;
                }
                let drained = discard_request_body_after_early_reply(
                    client_stream,
                    &mut read_buf,
                    hdr_len,
                    req_cl,
                    req_chunked,
                )
                .await;
                let close = !client_keep_alive || !drained;
                if write_static_response(
                    client_stream,
                    &mut write_buf,
                    &sresp,
                    client_ver_11,
                    close,
                    alt_svc_port,
                )
                .await
                .is_err()
                {
                    return None;
                }
                emit_direct_telemetry(
                    pipeline,
                    site_id,
                    client_addr,
                    method_bytes,
                    status,
                    RequestOutcomeKind::Normal,
                    req_cl.unwrap_or(0),
                    body_len,
                    start,
                );
                if close {
                    return None;
                }
                continue;
            }
            DirectRouteTarget::Module { module, caps } => {
                if let Some(cl) = req_cl
                    && cl > caps.max_body_bytes as u64
                {
                    let _ = write_with_timeout(client_stream, PAYLOAD_TOO_LARGE_RESP).await;
                    return None;
                }
                if has_expect_continue
                    && client_ver_11
                    && (req_cl.is_some_and(|n| n > 0) || req_chunked)
                    && write_with_timeout(client_stream, CONTINUE_100_RESP)
                        .await
                        .is_err()
                {
                    return None;
                }
                // Copy path/query into small stack/local slices before advancing read_buf.
                let mut pq_stack = [0u8; 512];
                let pq_overflow: Option<Vec<u8>>;
                let raw_pq = &read_buf[origin_path_span.start..origin_path_span.end];
                let pq_bytes: &[u8] = if raw_pq.len() <= pq_stack.len() {
                    pq_stack[..raw_pq.len()].copy_from_slice(raw_pq);
                    &pq_stack[..raw_pq.len()]
                } else {
                    pq_overflow = Some(raw_pq.to_vec());
                    pq_overflow.as_deref().unwrap_or(b"/")
                };
                let (m_path, m_query) = pq_bytes
                    .iter()
                    .position(|&b| b == b'?')
                    .map_or((pq_bytes, &[][..]), |i| {
                        (&pq_bytes[..i], &pq_bytes[i + 1..])
                    });

                // Collect header bytes into a temporary buffer only when module requests headers.
                let raw_hdr_copy: Option<Vec<u8>> = if caps.needs_headers {
                    Some(read_buf[..hdr_len].to_vec())
                } else {
                    None
                };
                let mut overflow_headers = [httparse::EMPTY_HEADER; MAX_STACK_HEADERS];
                let mut hdr_pairs: Vec<(&[u8], &[u8])> = Vec::new();
                if let Some(ref copy) = raw_hdr_copy {
                    if spans_overflow {
                        let mut hreq = httparse::Request::new(&mut overflow_headers);
                        if hreq.parse(copy).is_ok() {
                            hdr_pairs.reserve(hreq.headers.len());
                            for h in hreq.headers {
                                hdr_pairs.push((h.name.as_bytes(), h.value));
                            }
                        }
                    } else {
                        hdr_pairs.reserve(span_count);
                        for hs in &header_spans[..span_count] {
                            hdr_pairs.push((
                                &copy[hs.name.start..hs.name.end],
                                &copy[hs.val.start..hs.val.end],
                            ));
                        }
                    }
                }

                // Read body (CL or chunked) using hardened incremental decoder.
                read_buf.advance(hdr_len);
                local_body_buf.clear();
                if caps.accepts_body {
                    match read_local_request_body(
                        client_stream,
                        &mut read_buf,
                        req_cl,
                        req_chunked,
                        caps.max_body_bytes,
                        &mut local_body_buf,
                    )
                    .await
                    {
                        LocalBodyOutcome::Complete => {}
                        LocalBodyOutcome::TooLarge => {
                            let _ = write_with_timeout(client_stream, PAYLOAD_TOO_LARGE_RESP).await;
                            return None;
                        }
                        LocalBodyOutcome::BadRequest => {
                            let _ = write_with_timeout(client_stream, BAD_REQUEST_RESP).await;
                            return None;
                        }
                        LocalBodyOutcome::HeadersTooLarge => {
                            let _ = write_with_timeout(client_stream, HEADERS_TOO_LARGE_RESP).await;
                            return None;
                        }
                        LocalBodyOutcome::Timeout => {
                            let _ = write_with_timeout(client_stream, REQUEST_TIMEOUT_RESP).await;
                            return None;
                        }
                        LocalBodyOutcome::Eof => return None,
                    }
                } else if !discard_request_body_after_early_reply(
                    client_stream,
                    &mut read_buf,
                    0,
                    req_cl,
                    req_chunked,
                )
                .await
                {
                    return None;
                }

                let mreq = ModuleRequest {
                    method: method_bytes,
                    path: m_path,
                    query: m_query,
                    headers: &hdr_pairs,
                    body: &local_body_buf,
                    protocol: IngressProtocol::Http1,
                    is_tls,
                };
                mod_resp.clear();
                module.handle(&mreq, &mut mod_resp);
                let close = !client_keep_alive;
                let resp_status = mod_resp.status;
                let resp_len = mod_resp.body.len() as u64;
                if write_module_response(
                    client_stream,
                    &mut write_buf,
                    &mod_resp,
                    req_is_head,
                    client_ver_11,
                    close,
                    alt_svc_port,
                )
                .await
                .is_err()
                {
                    return None;
                }
                if local_body_buf.capacity() > MAX_RETAINED_BUF_CAP {
                    local_body_buf = Vec::new();
                }
                emit_direct_telemetry(
                    pipeline,
                    site_id,
                    client_addr,
                    method_bytes,
                    resp_status,
                    RequestOutcomeKind::Normal,
                    req_cl.unwrap_or(local_body_buf.len() as u64),
                    resp_len,
                    start,
                );
                if close {
                    return None;
                }
                continue;
            }
        };

        let mut coalesce_cl = if req_chunked {
            None
        } else {
            req_cl.and_then(|n| {
                if n > 0 && n <= MAX_COALESCE_BODY_BYTES as u64 {
                    usize::try_from(n).ok()
                } else {
                    None
                }
            })
        };
        let mut is_replayable = !req_chunked
            && match req_cl {
                None | Some(0) => true,
                Some(n) => n <= MAX_COALESCE_BODY_BYTES as u64,
            };

        if let Some(waf_handle) = route_ref.inbound_waf.as_ref() {
            let in_mem_limit = pipeline.waf_spool_governor().config().in_memory_limit_bytes;
            let http_ver_bytes: &[u8] = if parsed.version == 0 {
                b"HTTP/1.0"
            } else {
                b"HTTP/1.1"
            };
            if req_chunked || spans_overflow || req_cl.is_some_and(|n| n > in_mem_limit as u64) {
                return Some(read_buf);
            }
            if req_cl.unwrap_or(0) <= MAX_COALESCE_BODY_BYTES as u64 {
                retain_large_buf = false;
            }
            let waf_outcome = run_direct_inbound_waf(
                waf_handle.as_ref(),
                client_stream,
                &mut read_buf,
                &mut write_buf,
                hdr_len,
                client_ip_str,
                client_addr,
                local_ip_str,
                local_addr.port(),
                origin_path_span,
                method_bytes,
                http_ver_bytes,
                &header_spans[..span_count],
                req_cl,
                client_keep_alive,
                pipeline,
                site_id,
                start,
                &mut retain_large_buf,
            )
            .await;
            match waf_outcome {
                DirectWafOutcome::Allow { buffered_body_len } => {
                    if let Some(body_len) = buffered_body_len {
                        coalesce_cl = Some(body_len);
                        is_replayable = true;
                    }
                }
                DirectWafOutcome::BlockedKeepAlive => continue,
                DirectWafOutcome::Close => return None,
                DirectWafOutcome::FallbackToHyper => return Some(read_buf),
            }
        } else if req_cl.unwrap_or(0) <= MAX_COALESCE_BODY_BYTES as u64 {
            retain_large_buf = false;
        }

        let needs_ketama = pool_arc.lb_policy() == nozdormu_proto::LbPolicy::KetamaHash;
        let lb_key = if needs_ketama {
            let path_s =
                std::str::from_utf8(&read_buf[origin_path_span.start..origin_path_span.end])
                    .unwrap_or("/");
            format!("{host_str}{path_s}")
        } else {
            String::new()
        };

        // For `<= 128 KiB` bodies, ensure the entire body resides in `read_buf[hdr_len..]` BEFORE
        // writing to upstream so the request ships in ONE single `writev` syscall and is replayable.
        if let Some(body_len) = coalesce_cl {
            let needed = hdr_len + body_len;
            if read_buf.len() < needed {
                let extra = needed - read_buf.len();
                read_buf.reserve(extra);
                while read_buf.len() < needed {
                    match client_stream.try_read_into(&mut read_buf) {
                        Ok(0) => return None,
                        Ok(_) => {}
                        Err(ref e) if e.kind() == io::ErrorKind::WouldBlock => break,
                        Err(_) => return None,
                    }
                }
                while read_buf.len() < needed {
                    let rem = needed - read_buf.len();
                    if read_buf.capacity() - read_buf.len() < rem {
                        read_buf.reserve(rem);
                    }
                    match tokio::time::timeout(
                        FALLBACK_IDLE_IO_TIMEOUT,
                        client_stream.read_buf(&mut read_buf),
                    )
                    .await
                    {
                        Ok(Ok(0) | Err(_)) | Err(_) => return None,
                        Ok(Ok(_)) => {}
                    }
                }
            }
        }

        // Now serialize the outbound request head directly into a leased upstream `write_buf`
        // (zero `HeaderMap` allocations, single-pass `HeaderSpan` iteration!).
        let mut lease_opt = match pool_arc
            .acquire_direct_h1(&lb_key, None, !is_replayable, false)
            .await
        {
            Ok(Some(l)) => Some(l),
            Ok(None) => return Some(read_buf),
            Err(err) => {
                let status = map_upstream_error(&err);
                let msg = err.to_string();
                let _ = write_plain_error(client_stream, &mut write_buf, status, &msg, true).await;
                emit_direct_telemetry(
                    pipeline,
                    site_id,
                    client_addr,
                    method_bytes,
                    status,
                    RequestOutcomeKind::UpstreamError,
                    req_cl.unwrap_or(0),
                    msg.len() as u64,
                    start,
                );
                return None;
            }
        };

        let req_bytes_in = req_cl.unwrap_or(0);
        let mut streamed_body_bytes = 0u64;
        let mut req_body_consumed = false;
        let mut retried = false;

        let forward_res = loop {
            let Some(lease) = lease_opt.as_mut() else {
                break Err(ForwardError::UpstreamBeforeResponse(
                    UpstreamError::Connect(io::Error::new(
                        io::ErrorKind::BrokenPipe,
                        "missing upstream lease",
                    )),
                ));
            };
            let from_pool = lease.is_from_pool();
            let Some((up_stream, up_read_buf, up_write_buf)) = lease.split_parts() else {
                break Err(ForwardError::UpstreamBeforeResponse(
                    UpstreamError::Connect(io::Error::new(
                        io::ErrorKind::BrokenPipe,
                        "missing upstream lease",
                    )),
                ));
            };
            if is_replayable || !req_body_consumed {
                if spans_overflow {
                    serialize_outbound_request_head(
                        up_write_buf,
                        &read_buf[..hdr_len],
                        host_bytes,
                        client_ip_bytes,
                        is_tls,
                        req_cl,
                        req_chunked,
                    );
                } else {
                    serialize_outbound_from_spans(
                        up_write_buf,
                        &read_buf[..hdr_len],
                        method_span,
                        origin_path_span,
                        uri_auth_span,
                        &header_spans[..span_count],
                        has_dynamic_connection_hops,
                        host_bytes,
                        client_ip_bytes,
                        is_tls,
                        req_cl,
                        req_chunked,
                    );
                }
            }

            let write_res: Result<(), ForwardError> = if let Some(body_len) = coalesce_cl {
                let body_slice = &read_buf[hdr_len..hdr_len + body_len];
                write_vectored_pair(up_stream, up_write_buf, body_slice)
                    .await
                    .map_err(|e| ForwardError::UpstreamBeforeResponse(UpstreamError::Connect(e)))
                    .map(|()| {
                        streamed_body_bytes = body_len as u64;
                    })
            } else if req_chunked {
                req_body_consumed = true;
                forward_chunked_request_body(
                    client_stream,
                    &mut read_buf,
                    hdr_len,
                    up_stream,
                    up_write_buf,
                )
                .await
                .map(|n| {
                    streamed_body_bytes = n;
                })
            } else if let Some(cl) = req_cl.filter(|&n| n > 0) {
                req_body_consumed = true;
                forward_large_fixed_request_body(
                    client_stream,
                    &mut read_buf,
                    hdr_len,
                    cl,
                    up_stream,
                    up_write_buf,
                )
                .await
                .map(|()| {
                    streamed_body_bytes = cl;
                })
            } else {
                up_stream
                    .write_all(up_write_buf)
                    .await
                    .map_err(|e| ForwardError::UpstreamBeforeResponse(UpstreamError::Connect(e)))
            };

            if let Err(err) = write_res {
                if matches!(err, ForwardError::UpstreamBeforeResponse(_))
                    && from_pool
                    && is_replayable
                    && !retried
                {
                    retried = true;
                    if let Some(old) = lease_opt.take() {
                        old.discard_stale();
                    }
                    lease_opt = match pool_arc.retry_direct_h1(&lb_key, None).await {
                        Ok(Some(l)) => Some(l),
                        Ok(None) => break Err(err),
                        Err(re) => break Err(ForwardError::UpstreamBeforeResponse(re)),
                    };
                    continue;
                }
                break Err(err);
            }

            // Read and relay upstream response head (and body).
            let relay_res = read_and_relay_response(
                client_stream,
                &mut write_buf,
                up_stream,
                up_read_buf,
                req_is_head,
                client_keep_alive,
                client_ver_11,
                target_read_cap,
            )
            .await;
            if streamed_body_bytes > 0 {
                lease.add_body_bytes_sent(streamed_body_bytes);
            }
            match relay_res {
                Ok(out) => break Ok(out),
                Err(RelayError::StaleEof) if from_pool && is_replayable && !retried => {
                    retried = true;
                    if let Some(old) = lease_opt.take() {
                        old.discard_stale();
                    }
                    lease_opt = match pool_arc.retry_direct_h1(&lb_key, None).await {
                        Ok(Some(l)) => Some(l),
                        Ok(None) => {
                            break Err(ForwardError::UpstreamBeforeResponse(
                                UpstreamError::Connect(io::Error::new(
                                    io::ErrorKind::UnexpectedEof,
                                    "upstream closed connection before response headers",
                                )),
                            ));
                        }
                        Err(re) => break Err(ForwardError::UpstreamBeforeResponse(re)),
                    };
                }
                Err(RelayError::StaleEof) => {
                    break Err(ForwardError::UpstreamBeforeResponse(
                        UpstreamError::Connect(io::Error::new(
                            io::ErrorKind::UnexpectedEof,
                            "upstream closed connection before response headers",
                        )),
                    ));
                }
                Err(RelayError::UpstreamBeforeHeaders(e)) => {
                    break Err(ForwardError::UpstreamBeforeResponse(e));
                }
                Err(RelayError::UpstreamMidStream) => {
                    break Err(ForwardError::UpstreamMidStream);
                }
                Err(RelayError::ClientDisconnect) => break Err(ForwardError::ClientAbort),
            }
        };

        // Consume client request bytes for zero-body or coalesced fixed-length requests.
        if !req_body_consumed {
            let total_req = hdr_len + coalesce_cl.unwrap_or(0);
            if read_buf.len() >= total_req {
                read_buf.advance(total_req);
            } else {
                read_buf.clear();
            }
        }

        match forward_res {
            Ok(outcome) => {
                if let Some(lease) = lease_opt.take() {
                    if outcome.upstream_reusable && !lease.should_recycle_after_response() {
                        lease.return_to_pool();
                    } else {
                        lease.finish_close();
                    }
                }
                emit_direct_telemetry(
                    pipeline,
                    site_id,
                    client_addr,
                    method_bytes,
                    outcome.status,
                    RequestOutcomeKind::Normal,
                    if streamed_body_bytes > 0 {
                        streamed_body_bytes
                    } else {
                        req_bytes_in
                    },
                    outcome.bytes_out,
                    start,
                );
                if outcome.close_client {
                    return None;
                }
            }
            Err(ForwardError::UpstreamBeforeResponse(err)) => {
                if let Some(lease) = lease_opt.take() {
                    lease.discard_on_error();
                }
                let status = map_upstream_error(&err);
                let msg = err.to_string();
                let close_client = !client_keep_alive || req_body_consumed;
                let _ =
                    write_plain_error(client_stream, &mut write_buf, status, &msg, close_client)
                        .await;
                emit_direct_telemetry(
                    pipeline,
                    site_id,
                    client_addr,
                    method_bytes,
                    status,
                    RequestOutcomeKind::UpstreamError,
                    req_bytes_in,
                    msg.len() as u64,
                    start,
                );
                if close_client {
                    return None;
                }
            }
            Err(ForwardError::UpstreamMidStream) => {
                if let Some(lease) = lease_opt.take() {
                    lease.discard_on_error();
                }
                return None;
            }
            Err(ForwardError::ClientAbort) => {
                if let Some(lease) = lease_opt.take() {
                    lease.discard_client_abort();
                }
                return None;
            }
        }
    }
}

enum ReadReqHeadOutcome {
    Ready(usize),
    Eof,
    Drained,
    BadRequest,
    HeadersTooLarge,
    Timeout,
}

async fn read_next_request_head(
    stream: &mut DirectH1Stream,
    buf: &mut BytesMut,
    target_cap: usize,
    drain_rx: &mut watch::Receiver<bool>,
    pipeline: &ProxyPipeline,
) -> ReadReqHeadOutcome {
    let mut head_deadline: Option<tokio::time::Instant> = if buf.is_empty() {
        None
    } else {
        Some(tokio::time::Instant::now() + HEADER_READ_DEADLINE)
    };
    let evict_notify = pipeline.idle_evict_notifier();

    loop {
        if !buf.is_empty() {
            match find_crlf_header_end(buf) {
                HeaderScanOutcome::Ready(len) => return ReadReqHeadOutcome::Ready(len),
                HeaderScanOutcome::BadLine => return ReadReqHeadOutcome::BadRequest,
                HeaderScanOutcome::Incomplete => {}
            }
            if buf.len() > 64 && memchr::memchr(b' ', &buf[..64]).is_none() {
                return ReadReqHeadOutcome::BadRequest;
            }
            if buf.len() > MAX_HEADER_BYTES {
                return ReadReqHeadOutcome::HeadersTooLarge;
            }
        }

        let spare = buf.capacity() - buf.len();
        if spare < 2048 {
            buf.reserve(target_cap.max(INITIAL_READ_BUF_CAP));
        }

        // Optimistic non-blocking read before registering Tokio timer/notify/watch entries.
        match stream.try_read_into(buf) {
            Ok(0) => return ReadReqHeadOutcome::Eof,
            Ok(_) => {
                if head_deadline.is_none() {
                    head_deadline = Some(tokio::time::Instant::now() + HEADER_READ_DEADLINE);
                }
                continue;
            }
            Err(ref e) if e.kind() == io::ErrorKind::WouldBlock => {}
            Err(_) => return ReadReqHeadOutcome::Eof,
        }

        if buf.is_empty() {
            let max_conns = pipeline.max_client_conns();
            let idle_timeout = if pipeline.active_connections() >= max_conns.saturating_mul(3) / 4 {
                PRESSURE_KEEPALIVE_TIMEOUT
            } else {
                IDLE_KEEPALIVE_TIMEOUT
            };
            tokio::select! {
                biased;
                res = tokio::time::timeout(idle_timeout, stream.read_buf(buf)) => match res {
                    Ok(Ok(0) | Err(_)) | Err(_) => return ReadReqHeadOutcome::Eof,
                    Ok(Ok(_)) => {
                        head_deadline = Some(tokio::time::Instant::now() + HEADER_READ_DEADLINE);
                    }
                },
                () = evict_notify.notified() => return ReadReqHeadOutcome::Eof,
                changed = drain_rx.changed() => {
                    if changed.is_err() || *drain_rx.borrow() {
                        return ReadReqHeadOutcome::Drained;
                    }
                }
            }
        } else {
            let deadline =
                head_deadline.unwrap_or_else(|| tokio::time::Instant::now() + HEADER_READ_DEADLINE);
            let now = tokio::time::Instant::now();
            if now >= deadline {
                return ReadReqHeadOutcome::Timeout;
            }
            match tokio::time::timeout(deadline - now, stream.read_buf(buf)).await {
                Ok(Ok(0) | Err(_)) => return ReadReqHeadOutcome::Eof,
                Err(_) => return ReadReqHeadOutcome::Timeout,
                Ok(Ok(_)) => {}
            }
        }
    }
}

enum HeaderScanOutcome {
    Ready(usize),
    Incomplete,
    BadLine,
}

/// Strict RFC 9112 CRLF header-end scanner rejecting bare `LF` and bare `CR` bytes (SIMD).
fn find_crlf_header_end(buf: &[u8]) -> HeaderScanOutcome {
    let mut i = 0usize;
    while let Some(rel) = memchr::memchr2(b'\r', b'\n', &buf[i..]) {
        i += rel;
        if buf[i] == b'\n' {
            return HeaderScanOutcome::BadLine;
        }
        if i + 1 >= buf.len() {
            return HeaderScanOutcome::Incomplete;
        }
        if buf[i + 1] != b'\n' {
            return HeaderScanOutcome::BadLine;
        }
        if i + 2 >= buf.len() {
            return HeaderScanOutcome::Incomplete;
        }
        if buf[i + 2] == b'\r' {
            if i + 3 >= buf.len() {
                return HeaderScanOutcome::Incomplete;
            }
            if buf[i + 3] == b'\n' {
                return HeaderScanOutcome::Ready(i + 4);
            }
            return HeaderScanOutcome::BadLine;
        }
        if buf[i + 2] == b'\n' {
            return HeaderScanOutcome::BadLine;
        }
        i += 2;
    }
    HeaderScanOutcome::Incomplete
}

enum ClassifyError {
    BadRequest,
    HeadersTooLarge,
    VersionNotSupported,
    NotImplemented,
    ExpectationFailed,
    FallbackToHyper,
}

#[allow(clippy::struct_excessive_bools)]
struct ClassifiedRequest {
    method_span: Span,
    origin_path_span: Span,
    uri_auth_span: Option<Span>,
    version: u8,
    host_span: Option<Span>,
    content_length: Option<u64>,
    is_chunked: bool,
    client_keep_alive: bool,
    has_expect_continue: bool,
    needs_hyper_fallback: bool,
    has_dynamic_connection_hops: bool,
    header_spans: [HeaderSpan; MAX_SPAN_CACHE],
    span_count: usize,
    spans_overflow: bool,
}

fn parse_and_classify_request(head_bytes: &[u8]) -> Result<ClassifiedRequest, ClassifyError> {
    if head_bytes.starts_with(b"PRI * HTTP/2.0\r\n\r\n") {
        return Err(ClassifyError::FallbackToHyper);
    }
    // Pre-screen request-line version and header lines for strict RFC 9112 compliance before
    // handing bytes to `httparse` (which permits some edge cases like spaces before `:`).
    prevalidate_request_head(head_bytes)?;

    let mut stack_headers = [httparse::EMPTY_HEADER; MAX_STACK_HEADERS];
    let mut req = httparse::Request::new(&mut stack_headers);
    match req.parse(head_bytes) {
        Ok(httparse::Status::Complete(_)) => classify_parsed_req(head_bytes, req),
        Err(httparse::Error::TooManyHeaders) => Err(ClassifyError::HeadersTooLarge),
        Ok(httparse::Status::Partial) | Err(_) => Err(ClassifyError::BadRequest),
    }
}

fn prevalidate_request_head(head_bytes: &[u8]) -> Result<(), ClassifyError> {
    let Some(req_line_end) = memchr::memchr(b'\r', head_bytes) else {
        return Err(ClassifyError::BadRequest);
    };
    let req_line = &head_bytes[..req_line_end];
    if req_line_end + 1 >= head_bytes.len() || head_bytes[req_line_end + 1] != b'\n' {
        return Err(ClassifyError::BadRequest);
    }

    // Request-line must have exactly two single SP delimiters: `METHOD SP target SP HTTP/x.y`.
    let mut sp_positions = req_line
        .iter()
        .enumerate()
        .filter_map(|(i, &b)| (b == b' ').then_some(i));
    let Some(sp1) = sp_positions.next() else {
        return Err(ClassifyError::BadRequest);
    };
    let Some(sp2) = sp_positions.next() else {
        return Err(ClassifyError::BadRequest);
    };
    if sp_positions.next().is_some() {
        return Err(ClassifyError::BadRequest);
    }
    let method = &req_line[..sp1];
    let target = &req_line[sp1 + 1..sp2];
    let ver = &req_line[sp2 + 1..];

    if method.is_empty() || method.len() > 32 || !method.iter().all(|&b| is_tchar(b)) {
        return Err(ClassifyError::BadRequest);
    }
    if target.is_empty() || target.iter().any(|&b| b <= 0x20 || b >= 0x7f || b == b'#') {
        return Err(ClassifyError::BadRequest);
    }
    if ver.len() == 8
        && ver.starts_with(b"HTTP/")
        && ver[5].is_ascii_digit()
        && ver[6] == b'.'
        && ver[7].is_ascii_digit()
    {
        if ver != b"HTTP/1.0" && ver != b"HTTP/1.1" {
            return Err(ClassifyError::VersionNotSupported);
        }
    } else {
        return Err(ClassifyError::BadRequest);
    }

    // Validate header line syntax: no obs-fold, strict tchar names, no whitespace before `:`.
    let mut pos = req_line_end + 2;
    while pos + 1 < head_bytes.len() {
        if head_bytes[pos] == b'\r' && head_bytes[pos + 1] == b'\n' {
            break;
        }
        let Some(rel_end) = memchr::memchr(b'\r', &head_bytes[pos..]) else {
            return Err(ClassifyError::BadRequest);
        };
        let line = &head_bytes[pos..pos + rel_end];
        if pos + rel_end + 1 >= head_bytes.len() || head_bytes[pos + rel_end + 1] != b'\n' {
            return Err(ClassifyError::BadRequest);
        }
        if line.is_empty() || line[0] == b' ' || line[0] == b'\t' {
            return Err(ClassifyError::BadRequest);
        }
        let Some(colon) = memchr::memchr(b':', line) else {
            return Err(ClassifyError::BadRequest);
        };
        let name = &line[..colon];
        let val = &line[colon + 1..];
        if name.is_empty() || !name.iter().all(|&b| is_tchar(b)) {
            return Err(ClassifyError::BadRequest);
        }
        if val.iter().any(|&b| b == 0 || b == b'\r' || b == b'\n') {
            return Err(ClassifyError::BadRequest);
        }
        pos += rel_end + 2;
    }
    Ok(())
}

const fn is_tchar(b: u8) -> bool {
    matches!(
        b,
        b'0'..=b'9'
            | b'a'..=b'z'
            | b'A'..=b'Z'
            | b'!'
            | b'#'
            | b'$'
            | b'%'
            | b'&'
            | b'\''
            | b'*'
            | b'+'
            | b'-'
            | b'.'
            | b'^'
            | b'_'
            | b'`'
            | b'|'
            | b'~'
    )
}

fn is_valid_host_header(val: &[u8]) -> bool {
    let trimmed = trim_ascii(val);
    if trimmed.is_empty() {
        return false;
    }
    if trimmed
        .iter()
        .any(|&b| b <= 0x20 || b == 0x7f || b == b'@' || b == b'/' || b == b'?' || b == b'#')
    {
        return false;
    }
    if let Some(rest) = trimmed.strip_prefix(b"[") {
        let Some(close) = memchr::memchr(b']', rest) else {
            return false;
        };
        let after = &rest[close + 1..];
        if !after.is_empty() {
            let Some(port) = after.strip_prefix(b":") else {
                return false;
            };
            if port.is_empty() || !port.iter().all(u8::is_ascii_digit) {
                return false;
            }
        }
        return true;
    }
    if let Some(colon) = memchr::memchr(b':', trimmed) {
        let port = &trimmed[colon + 1..];
        if port.is_empty() || !port.iter().all(u8::is_ascii_digit) {
            return false;
        }
    }
    true
}

#[allow(clippy::too_many_lines)]
fn classify_parsed_req(
    head_bytes: &[u8],
    req: httparse::Request<'_, '_>,
) -> Result<ClassifiedRequest, ClassifyError> {
    let base = head_bytes.as_ptr().addr();
    let method = req.method.ok_or(ClassifyError::BadRequest)?.as_bytes();
    let raw_path = req.path.ok_or(ClassifyError::BadRequest)?.as_bytes();
    let version = req.version.ok_or(ClassifyError::BadRequest)?;
    let method_span = span_of(base, method);

    if method == b"CONNECT" {
        return Ok(ClassifiedRequest {
            method_span,
            origin_path_span: span_of(base, raw_path),
            uri_auth_span: None,
            version,
            host_span: None,
            content_length: None,
            is_chunked: false,
            client_keep_alive: false,
            has_expect_continue: false,
            needs_hyper_fallback: true,
            has_dynamic_connection_hops: false,
            header_spans: [HeaderSpan::default(); MAX_SPAN_CACHE],
            span_count: 0,
            spans_overflow: false,
        });
    }

    let (origin_path, uri_authority) = split_origin_path_and_authority(raw_path);
    let origin_path_span = span_of(base, origin_path);
    let uri_auth_span = uri_authority.map(|a| span_of(base, a));
    if (method == b"GET" || method == b"HEAD") && origin_path.starts_with(WELL_KNOWN_PREFIX) {
        return Ok(ClassifiedRequest {
            method_span,
            origin_path_span,
            uri_auth_span,
            version,
            host_span: None,
            content_length: None,
            is_chunked: false,
            client_keep_alive: false,
            has_expect_continue: false,
            needs_hyper_fallback: true,
            has_dynamic_connection_hops: false,
            header_spans: [HeaderSpan::default(); MAX_SPAN_CACHE],
            span_count: 0,
            spans_overflow: false,
        });
    }

    let mut host_span: Option<Span> = None;
    let mut content_length: Option<u64> = None;
    let mut has_te = false;
    let mut is_chunked = false;
    let mut conn_close = false;
    let mut conn_keep_alive = false;
    let mut has_upgrade = false;
    let mut has_expect_continue = false;
    let mut has_shield_hop = false;
    let mut has_traceparent = false;
    let mut has_dynamic_connection_hops = false;
    let mut header_spans = [HeaderSpan::default(); MAX_SPAN_CACHE];
    let mut span_count = 0usize;
    let spans_overflow = req.headers.len() > MAX_SPAN_CACHE;

    for h in req.headers {
        let name = h.name.as_bytes();
        let val = h.value;
        if !spans_overflow {
            header_spans[span_count] = HeaderSpan {
                name: span_of(base, name),
                val: span_of(base, val),
            };
            span_count += 1;
        }
        match name.len() {
            4 if name.eq_ignore_ascii_case(b"host") => {
                if host_span.is_some() || !is_valid_host_header(val) {
                    return Err(ClassifyError::BadRequest);
                }
                host_span = Some(span_of(base, val));
            }
            6 if name.eq_ignore_ascii_case(b"expect") => {
                let trimmed = trim_ascii(val);
                if trimmed.eq_ignore_ascii_case(b"100-continue") {
                    has_expect_continue = true;
                } else {
                    return Err(ClassifyError::ExpectationFailed);
                }
            }
            7 if name.eq_ignore_ascii_case(b"upgrade") => {
                has_upgrade = true;
            }
            10 if name.eq_ignore_ascii_case(b"connection") => {
                for tok in val.split(|&b| b == b',') {
                    let t = trim_ascii(tok);
                    if t.is_empty() {
                        continue;
                    }
                    if t.eq_ignore_ascii_case(b"close") {
                        conn_close = true;
                    } else if t.eq_ignore_ascii_case(b"keep-alive") {
                        conn_keep_alive = true;
                    } else if t.eq_ignore_ascii_case(b"upgrade") {
                        has_upgrade = true;
                    } else if !t.eq_ignore_ascii_case(b"connection") {
                        has_dynamic_connection_hops = true;
                    }
                }
            }
            11 if name.eq_ignore_ascii_case(b"traceparent") => {
                has_traceparent = true;
            }
            14 if name.eq_ignore_ascii_case(b"content-length") => {
                if content_length.is_some() {
                    return Err(ClassifyError::BadRequest);
                }
                let trimmed = trim_ascii(val);
                if trimmed.is_empty() || !trimmed.iter().all(u8::is_ascii_digit) {
                    return Err(ClassifyError::BadRequest);
                }
                let s = std::str::from_utf8(trimmed).map_err(|_| ClassifyError::BadRequest)?;
                let parsed = s.parse::<u64>().map_err(|_| ClassifyError::BadRequest)?;
                content_length = Some(parsed);
            }
            17 if name.eq_ignore_ascii_case(b"transfer-encoding") => {
                if version == 0 || has_te {
                    return Err(ClassifyError::BadRequest);
                }
                has_te = true;
                let mut saw_coding = false;
                for tok in val.split(|&b| b == b',') {
                    let t = trim_ascii(tok);
                    if t.is_empty() {
                        return Err(ClassifyError::BadRequest);
                    }
                    if t.eq_ignore_ascii_case(b"chunked") {
                        if saw_coding || is_chunked {
                            return Err(ClassifyError::BadRequest);
                        }
                        is_chunked = true;
                        saw_coding = true;
                    } else {
                        return Err(ClassifyError::NotImplemented);
                    }
                }
                if !is_chunked {
                    return Err(ClassifyError::BadRequest);
                }
            }
            21 if name.eq_ignore_ascii_case(SHIELD_HOP_HEADER_LOWER) => {
                has_shield_hop = true;
            }
            n if n >= MESH_HEADER_PREFIX_LOWER.len()
                && name[..MESH_HEADER_PREFIX_LOWER.len()]
                    .eq_ignore_ascii_case(MESH_HEADER_PREFIX_LOWER) =>
            {
                has_shield_hop = true;
            }
            _ => {}
        }
    }

    if has_te && content_length.is_some() {
        return Err(ClassifyError::BadRequest);
    }
    if has_te && !is_chunked {
        return Err(ClassifyError::BadRequest);
    }
    if version == 1 && host_span.is_none() && uri_auth_span.is_none() {
        return Err(ClassifyError::BadRequest);
    }

    let effective_host = uri_auth_span.or(host_span);
    let client_keep_alive = !conn_close && (version == 1 || conn_keep_alive);
    let needs_hyper_fallback = has_upgrade || has_shield_hop || has_traceparent;

    Ok(ClassifiedRequest {
        method_span,
        origin_path_span,
        uri_auth_span,
        version,
        host_span: effective_host,
        content_length,
        is_chunked,
        client_keep_alive,
        has_expect_continue,
        needs_hyper_fallback,
        has_dynamic_connection_hops,
        header_spans,
        span_count,
        spans_overflow,
    })
}

#[allow(clippy::too_many_arguments, clippy::too_many_lines)]
fn serialize_outbound_from_spans(
    out: &mut BytesMut,
    raw_head: &[u8],
    method_span: Span,
    origin_path_span: Span,
    uri_auth_span: Option<Span>,
    spans: &[HeaderSpan],
    has_dynamic_connection_hops: bool,
    normalized_host: &[u8],
    client_ip: &[u8],
    is_tls: bool,
    req_cl: Option<u64>,
    req_chunked: bool,
) {
    out.clear();
    out.reserve(raw_head.len() + 192);
    out.extend_from_slice(&raw_head[method_span.start..method_span.end]);
    out.extend_from_slice(b" ");
    out.extend_from_slice(&raw_head[origin_path_span.start..origin_path_span.end]);
    out.extend_from_slice(b" HTTP/1.1\r\n");

    let mut has_host = false;
    let mut has_via = false;
    let mut has_xff = false;
    let mut has_fwd_host = false;
    let mut has_cl = false;

    let mut dynamic_hops: [&[u8]; 8] = [&[]; 8];
    let mut dyn_count = 0usize;
    if has_dynamic_connection_hops {
        for hs in spans {
            let name = &raw_head[hs.name.start..hs.name.end];
            if name.len() == 10 && name.eq_ignore_ascii_case(b"connection") {
                let val = &raw_head[hs.val.start..hs.val.end];
                for tok in val.split(|&b| b == b',') {
                    let t = trim_ascii(tok);
                    if t.is_empty()
                        || t.eq_ignore_ascii_case(b"keep-alive")
                        || t.eq_ignore_ascii_case(b"close")
                        || t.eq_ignore_ascii_case(b"upgrade")
                        || t.eq_ignore_ascii_case(b"connection")
                    {
                        continue;
                    }
                    if dyn_count < dynamic_hops.len() {
                        dynamic_hops[dyn_count] = t;
                        dyn_count += 1;
                    }
                }
            }
        }
    }

    for hs in spans {
        let name = &raw_head[hs.name.start..hs.name.end];
        let val = &raw_head[hs.val.start..hs.val.end];
        if is_static_hop_by_hop(name) {
            continue;
        }
        if dyn_count > 0
            && dynamic_hops[..dyn_count]
                .iter()
                .any(|d| name.eq_ignore_ascii_case(d))
        {
            continue;
        }
        match name.len() {
            3 if name.eq_ignore_ascii_case(b"via") => {
                has_via = true;
                out.extend_from_slice(b"via: ");
                out.extend_from_slice(val);
                out.extend_from_slice(b", 1.1 nozdormu-edge\r\n");
                continue;
            }
            4 if name.eq_ignore_ascii_case(b"host") => {
                has_host = true;
            }
            14 if name.eq_ignore_ascii_case(b"content-length") => {
                has_cl = true;
            }
            15 if name.eq_ignore_ascii_case(b"x-forwarded-for") => {
                has_xff = true;
                out.extend_from_slice(b"x-forwarded-for: ");
                out.extend_from_slice(val);
                out.extend_from_slice(b", ");
                out.extend_from_slice(client_ip);
                out.extend_from_slice(b"\r\n");
                continue;
            }
            16 if name.eq_ignore_ascii_case(b"x-forwarded-host") => {
                has_fwd_host = true;
            }
            17 if name.eq_ignore_ascii_case(b"x-forwarded-proto") => {
                continue;
            }
            _ => {}
        }

        out.extend_from_slice(name);
        out.extend_from_slice(b": ");
        out.extend_from_slice(val);
        out.extend_from_slice(b"\r\n");
    }

    if !has_host && let Some(auth) = uri_auth_span {
        out.extend_from_slice(b"host: ");
        out.extend_from_slice(&raw_head[auth.start..auth.end]);
        out.extend_from_slice(b"\r\n");
    }
    if req_chunked {
        out.extend_from_slice(b"transfer-encoding: chunked\r\n");
    } else if !has_cl && let Some(cl) = req_cl {
        out.extend_from_slice(b"content-length: ");
        push_decimal_u64(out, cl);
        out.extend_from_slice(b"\r\n");
    }
    if !has_via {
        out.extend_from_slice(b"via: 1.1 nozdormu-edge\r\n");
    }
    if !has_xff {
        out.extend_from_slice(b"x-forwarded-for: ");
        out.extend_from_slice(client_ip);
        out.extend_from_slice(b"\r\n");
    }
    out.extend_from_slice(if is_tls {
        b"x-forwarded-proto: https\r\n"
    } else {
        b"x-forwarded-proto: http\r\n"
    });
    if !has_fwd_host && !normalized_host.is_empty() {
        out.extend_from_slice(b"x-forwarded-host: ");
        out.extend_from_slice(normalized_host);
        out.extend_from_slice(b"\r\n");
    }
    out.extend_from_slice(b"\r\n");
}

#[allow(clippy::too_many_lines)]
fn serialize_outbound_request_head(
    out: &mut BytesMut,
    raw_head: &[u8],
    normalized_host: &[u8],
    client_ip: &[u8],
    is_tls: bool,
    req_cl: Option<u64>,
    req_chunked: bool,
) {
    out.clear();
    let mut stack_headers = [httparse::EMPTY_HEADER; MAX_STACK_HEADERS];
    let mut req = httparse::Request::new(&mut stack_headers);
    let Ok(httparse::Status::Complete(_)) = req.parse(raw_head) else {
        return;
    };

    let method = req.method.unwrap_or("GET").as_bytes();
    let raw_path = req.path.unwrap_or("/").as_bytes();
    let (origin_path, uri_authority) = split_origin_path_and_authority(raw_path);

    // Reserve generously once to avoid reallocating during header copy.
    out.reserve(raw_head.len() + 192);
    out.extend_from_slice(method);
    out.extend_from_slice(b" ");
    out.extend_from_slice(origin_path);
    out.extend_from_slice(b" HTTP/1.1\r\n");

    let mut has_host = false;
    let mut has_via = false;
    let mut has_xff = false;
    let mut has_fwd_host = false;
    let mut has_cl = false;

    // Collect dynamic hop-by-hop names from `Connection:` header if any rare ones exist.
    let mut dynamic_hops: [&[u8]; 8] = [&[]; 8];
    let mut dyn_count = 0usize;
    for h in req.headers.iter() {
        if h.name.len() == 10 && h.name.eq_ignore_ascii_case("connection") {
            for tok in h.value.split(|&b| b == b',') {
                let t = trim_ascii(tok);
                if t.is_empty()
                    || t.eq_ignore_ascii_case(b"keep-alive")
                    || t.eq_ignore_ascii_case(b"close")
                    || t.eq_ignore_ascii_case(b"upgrade")
                    || t.eq_ignore_ascii_case(b"connection")
                {
                    continue;
                }
                if dyn_count < dynamic_hops.len() {
                    dynamic_hops[dyn_count] = t;
                    dyn_count += 1;
                }
            }
        }
    }

    for h in req.headers.iter() {
        let name = h.name.as_bytes();
        if is_static_hop_by_hop(name) {
            continue;
        }
        if dyn_count > 0
            && dynamic_hops[..dyn_count]
                .iter()
                .any(|d| name.eq_ignore_ascii_case(d))
        {
            continue;
        }
        match name.len() {
            3 if name.eq_ignore_ascii_case(b"via") => {
                has_via = true;
                out.extend_from_slice(b"via: ");
                out.extend_from_slice(h.value);
                out.extend_from_slice(b", 1.1 nozdormu-edge\r\n");
                continue;
            }
            4 if name.eq_ignore_ascii_case(b"host") => {
                has_host = true;
            }
            14 if name.eq_ignore_ascii_case(b"content-length") => {
                has_cl = true;
            }
            15 if name.eq_ignore_ascii_case(b"x-forwarded-for") => {
                has_xff = true;
                out.extend_from_slice(b"x-forwarded-for: ");
                out.extend_from_slice(h.value);
                out.extend_from_slice(b", ");
                out.extend_from_slice(client_ip);
                out.extend_from_slice(b"\r\n");
                continue;
            }
            16 if name.eq_ignore_ascii_case(b"x-forwarded-host") => {
                has_fwd_host = true;
            }
            17 if name.eq_ignore_ascii_case(b"x-forwarded-proto") => {
                continue;
            }
            _ => {}
        }

        out.extend_from_slice(name);
        out.extend_from_slice(b": ");
        out.extend_from_slice(h.value);
        out.extend_from_slice(b"\r\n");
    }

    if !has_host && let Some(auth) = uri_authority {
        out.extend_from_slice(b"host: ");
        out.extend_from_slice(auth);
        out.extend_from_slice(b"\r\n");
    }
    if req_chunked {
        out.extend_from_slice(b"transfer-encoding: chunked\r\n");
    } else if !has_cl && let Some(cl) = req_cl {
        out.extend_from_slice(b"content-length: ");
        push_decimal_u64(out, cl);
        out.extend_from_slice(b"\r\n");
    }
    if !has_via {
        out.extend_from_slice(b"via: 1.1 nozdormu-edge\r\n");
    }
    if !has_xff {
        out.extend_from_slice(b"x-forwarded-for: ");
        out.extend_from_slice(client_ip);
        out.extend_from_slice(b"\r\n");
    }
    out.extend_from_slice(if is_tls {
        b"x-forwarded-proto: https\r\n"
    } else {
        b"x-forwarded-proto: http\r\n"
    });
    if !has_fwd_host && !normalized_host.is_empty() {
        out.extend_from_slice(b"x-forwarded-host: ");
        out.extend_from_slice(normalized_host);
        out.extend_from_slice(b"\r\n");
    }
    out.extend_from_slice(b"\r\n");
}

enum ForwardError {
    UpstreamBeforeResponse(UpstreamError),
    UpstreamMidStream,
    ClientAbort,
}

#[inline(never)]
async fn forward_large_fixed_request_body(
    client_stream: &mut DirectH1Stream,
    client_read_buf: &mut BytesMut,
    hdr_len: usize,
    content_length: u64,
    up_stream: &mut TcpStream,
    up_write_buf: &[u8],
) -> Result<(), ForwardError> {
    client_read_buf.advance(hdr_len);
    let mut remaining = content_length;

    let avail = client_read_buf.len();
    let take = usize::try_from(remaining.min(avail as u64)).unwrap_or(avail);
    if take > 0 {
        write_vectored_pair(up_stream, up_write_buf, &client_read_buf[..take])
            .await
            .map_err(|e| ForwardError::UpstreamBeforeResponse(UpstreamError::Connect(e)))?;
        client_read_buf.advance(take);
        remaining -= take as u64;
    } else {
        up_stream
            .write_all(up_write_buf)
            .await
            .map_err(|e| ForwardError::UpstreamBeforeResponse(UpstreamError::Connect(e)))?;
    }

    while remaining > 0 {
        if client_read_buf.is_empty() {
            let want = usize::try_from(remaining.min(STREAM_READ_BUF_CAP as u64))
                .unwrap_or(STREAM_READ_BUF_CAP);
            if client_read_buf.capacity() < want {
                client_read_buf.reserve(want - client_read_buf.capacity());
            }
            match client_stream.read_buf(client_read_buf).await {
                Ok(0) | Err(_) => return Err(ForwardError::ClientAbort),
                Ok(_) => {}
            }
            // Opportunistically drain already-queued loopback segments up to `STREAM_READ_BUF_CAP`.
            while client_read_buf.len() < want {
                match client_stream.try_read_into(client_read_buf) {
                    Ok(0) => return Err(ForwardError::ClientAbort),
                    Ok(_) => {}
                    Err(ref e) if e.kind() == io::ErrorKind::WouldBlock => break,
                    Err(_) => return Err(ForwardError::ClientAbort),
                }
            }
        }
        let avail = client_read_buf.len();
        let take = usize::try_from(remaining.min(avail as u64)).unwrap_or(avail);
        up_stream
            .write_all(&client_read_buf[..take])
            .await
            .map_err(|_| ForwardError::UpstreamMidStream)?;
        client_read_buf.advance(take);
        remaining -= take as u64;
    }
    Ok(())
}

#[inline(never)]
async fn forward_chunked_request_body(
    client_stream: &mut DirectH1Stream,
    client_read_buf: &mut BytesMut,
    hdr_len: usize,
    up_stream: &mut TcpStream,
    up_write_buf: &[u8],
) -> Result<u64, ForwardError> {
    client_read_buf.advance(hdr_len);
    up_stream
        .write_all(up_write_buf)
        .await
        .map_err(|e| ForwardError::UpstreamBeforeResponse(UpstreamError::Connect(e)))?;
    let mut decoder = RawChunkTracker::new();
    let mut body_bytes = 0u64;
    loop {
        if !client_read_buf.is_empty() {
            match decoder.consume(client_read_buf) {
                Ok((forward_len, data_bytes, done)) => {
                    if forward_len > 0 {
                        up_stream
                            .write_all(&client_read_buf[..forward_len])
                            .await
                            .map_err(|_| ForwardError::UpstreamMidStream)?;
                        client_read_buf.advance(forward_len);
                    }
                    body_bytes = body_bytes.saturating_add(data_bytes);
                    if done {
                        return Ok(body_bytes);
                    }
                }
                Err(()) => return Err(ForwardError::ClientAbort),
            }
        }
        if client_read_buf.capacity() - client_read_buf.len() < 4096 {
            client_read_buf.reserve(STREAM_READ_BUF_CAP);
        }
        match client_stream.read_buf(client_read_buf).await {
            Ok(0) | Err(_) => return Err(ForwardError::ClientAbort),
            Ok(_) => {}
        }
    }
}

struct RelayOutcome {
    status: StatusCode,
    bytes_out: u64,
    upstream_reusable: bool,
    close_client: bool,
}

enum RelayError {
    StaleEof,
    UpstreamBeforeHeaders(UpstreamError),
    UpstreamMidStream,
    ClientDisconnect,
}

#[inline(never)]
#[allow(clippy::too_many_lines, clippy::too_many_arguments)]
async fn read_and_relay_response(
    client_stream: &mut DirectH1Stream,
    client_write_buf: &mut BytesMut,
    up_stream: &mut TcpStream,
    up_read_buf: &mut BytesMut,
    req_is_head: bool,
    client_keep_alive: bool,
    client_ver_11: bool,
    target_read_cap: usize,
) -> Result<RelayOutcome, RelayError> {
    let mut ever_read = false;
    let (hdr_len, meta) = loop {
        if !up_read_buf.is_empty() {
            match parse_response_head_stream(up_read_buf) {
                Ok(Some((len, parsed))) => {
                    if parsed.status.is_informational()
                        && parsed.status != StatusCode::SWITCHING_PROTOCOLS
                    {
                        up_read_buf.advance(len);
                        continue;
                    }
                    break (len, parsed);
                }
                Ok(None) => {
                    if up_read_buf.len() > MAX_HEADER_BYTES {
                        return Err(RelayError::UpstreamBeforeHeaders(UpstreamError::Protocol(
                            "response headers exceed 64 KiB limit".to_owned(),
                        )));
                    }
                }
                Err(e) => return Err(RelayError::UpstreamBeforeHeaders(e)),
            }
        }

        if up_read_buf.capacity() - up_read_buf.len() < 4096 {
            up_read_buf.reserve(target_read_cap.max(INITIAL_READ_BUF_CAP));
        }
        let n = match up_stream.read_buf(up_read_buf).await {
            Ok(n) => n,
            Err(e) => {
                return Err(if ever_read {
                    RelayError::UpstreamBeforeHeaders(UpstreamError::Connect(e))
                } else {
                    RelayError::StaleEof
                });
            }
        };
        if n == 0 {
            return Err(if ever_read {
                RelayError::UpstreamBeforeHeaders(UpstreamError::Connect(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "upstream closed connection mid-response headers",
                )))
            } else {
                RelayError::StaleEof
            });
        }
        ever_read = true;
    };

    let zero_body = req_is_head
        || meta.status.is_informational()
        || meta.status == StatusCode::NO_CONTENT
        || meta.status == StatusCode::NOT_MODIFIED;

    // Sub-path A: ZERO-COPY RAW BYTE SPLICE (beats H2O's header re-serialization!).
    if !meta.has_hop_by_hop
        && meta.has_date
        && client_keep_alive
        && meta.http_ver_11
        && !meta.has_te
        && let Some(cl) = meta.content_length
        && !zero_body
    {
        let total = hdr_len.saturating_add(usize::try_from(cl).unwrap_or(usize::MAX));
        if usize::try_from(cl).is_ok() && up_read_buf.len() >= total {
            client_stream
                .write_all(&up_read_buf[..total])
                .await
                .map_err(|_| RelayError::ClientDisconnect)?;
            up_read_buf.advance(total);
            return Ok(RelayOutcome {
                status: meta.status,
                bytes_out: cl,
                upstream_reusable: meta.upstream_keep_alive && up_read_buf.is_empty(),
                close_client: false,
            });
        }

        // Streaming fixed-length raw splice
        let body_in_buf = (up_read_buf.len() - hdr_len) as u64;
        let first_body_take = body_in_buf.min(cl);
        let first_total = hdr_len + usize::try_from(first_body_take).unwrap_or(0);
        client_stream
            .write_all(&up_read_buf[..first_total])
            .await
            .map_err(|_| RelayError::ClientDisconnect)?;
        up_read_buf.advance(first_total);

        let mut remaining = cl - first_body_take;
        stream_fixed_body(
            up_stream,
            up_read_buf,
            client_stream,
            &mut remaining,
            target_read_cap,
        )
        .await?;
        return Ok(RelayOutcome {
            status: meta.status,
            bytes_out: cl,
            upstream_reusable: meta.upstream_keep_alive && up_read_buf.is_empty(),
            close_client: false,
        });
    }

    // Sub-path B: Filtered re-serialization (hop-by-hop stripped, cached RFC 7231 Date injected).
    let close_client = !client_keep_alive
        || (!meta.has_te && meta.content_length.is_none() && !zero_body)
        || (meta.has_te && meta.is_chunked && !client_ver_11);
    let relay_chunked_raw = meta.has_te && meta.is_chunked && client_ver_11 && !zero_body;

    serialize_filtered_response_head(
        client_write_buf,
        &up_read_buf[..hdr_len],
        meta.has_date,
        close_client,
        relay_chunked_raw,
    );
    up_read_buf.advance(hdr_len);

    if zero_body {
        client_stream
            .write_all(client_write_buf)
            .await
            .map_err(|_| RelayError::ClientDisconnect)?;
        return Ok(RelayOutcome {
            status: meta.status,
            bytes_out: 0,
            upstream_reusable: meta.upstream_keep_alive && up_read_buf.is_empty(),
            close_client,
        });
    }

    if let Some(cl) = meta.content_length
        && !meta.has_te
    {
        let avail = up_read_buf.len() as u64;
        let take_u64 = avail.min(cl);
        let take = usize::try_from(take_u64).unwrap_or(0);
        if take > 0 {
            write_vectored_pair(client_stream, client_write_buf, &up_read_buf[..take])
                .await
                .map_err(|_| RelayError::ClientDisconnect)?;
            up_read_buf.advance(take);
        } else {
            client_stream
                .write_all(client_write_buf)
                .await
                .map_err(|_| RelayError::ClientDisconnect)?;
        }
        let mut remaining = cl - take_u64;
        stream_fixed_body(
            up_stream,
            up_read_buf,
            client_stream,
            &mut remaining,
            target_read_cap,
        )
        .await?;
        return Ok(RelayOutcome {
            status: meta.status,
            bytes_out: cl,
            upstream_reusable: meta.upstream_keep_alive && up_read_buf.is_empty(),
            close_client,
        });
    }

    if relay_chunked_raw {
        client_stream
            .write_all(client_write_buf)
            .await
            .map_err(|_| RelayError::ClientDisconnect)?;
        let mut decoder = RawChunkTracker::new();
        let mut bytes_out = 0u64;
        loop {
            if !up_read_buf.is_empty() {
                match decoder.consume(up_read_buf) {
                    Ok((forward_len, data_bytes, done)) => {
                        if forward_len > 0 {
                            client_stream
                                .write_all(&up_read_buf[..forward_len])
                                .await
                                .map_err(|_| RelayError::ClientDisconnect)?;
                            up_read_buf.advance(forward_len);
                        }
                        bytes_out = bytes_out.saturating_add(data_bytes);
                        if done {
                            return Ok(RelayOutcome {
                                status: meta.status,
                                bytes_out,
                                upstream_reusable: meta.upstream_keep_alive
                                    && up_read_buf.is_empty(),
                                close_client,
                            });
                        }
                    }
                    Err(()) => return Err(RelayError::UpstreamMidStream),
                }
            }
            if up_read_buf.capacity() - up_read_buf.len() < 4096 {
                up_read_buf.reserve(STREAM_READ_BUF_CAP);
            }
            match up_stream.read_buf(up_read_buf).await {
                Ok(0) | Err(_) => return Err(RelayError::UpstreamMidStream),
                Ok(_) => {}
            }
        }
    }

    // Close-delimited fallback
    if up_read_buf.is_empty() {
        client_stream
            .write_all(client_write_buf)
            .await
            .map_err(|_| RelayError::ClientDisconnect)?;
    } else {
        write_vectored_pair(client_stream, client_write_buf, up_read_buf)
            .await
            .map_err(|_| RelayError::ClientDisconnect)?;
    }
    let mut bytes_out = up_read_buf.len() as u64;
    up_read_buf.clear();
    loop {
        if up_read_buf.capacity() < STREAM_READ_BUF_CAP {
            up_read_buf.reserve(STREAM_READ_BUF_CAP - up_read_buf.capacity());
        }
        match up_stream.read_buf(up_read_buf).await {
            Ok(0) => {
                return Ok(RelayOutcome {
                    status: meta.status,
                    bytes_out,
                    upstream_reusable: false,
                    close_client: true,
                });
            }
            Ok(n) => {
                client_stream
                    .write_all(&up_read_buf[..n])
                    .await
                    .map_err(|_| RelayError::ClientDisconnect)?;
                bytes_out = bytes_out.saturating_add(n as u64);
                up_read_buf.clear();
            }
            Err(_) => return Err(RelayError::UpstreamMidStream),
        }
    }
}

#[inline(never)]
async fn stream_fixed_body(
    up_stream: &mut TcpStream,
    up_read_buf: &mut BytesMut,
    client_stream: &mut DirectH1Stream,
    remaining: &mut u64,
    target_read_cap: usize,
) -> Result<(), RelayError> {
    while *remaining > 0 {
        if up_read_buf.is_empty() {
            let want = usize::try_from((*remaining).min(STREAM_READ_BUF_CAP as u64))
                .unwrap_or(STREAM_READ_BUF_CAP)
                .max(target_read_cap.min(STREAM_READ_BUF_CAP));
            if up_read_buf.capacity() < want {
                up_read_buf.reserve(want - up_read_buf.capacity());
            }
            match up_stream.read_buf(up_read_buf).await {
                Ok(0) | Err(_) => return Err(RelayError::UpstreamMidStream),
                Ok(_) => {}
            }
        }
        let avail = up_read_buf.len();
        let take = usize::try_from((*remaining).min(avail as u64)).unwrap_or(avail);
        client_stream
            .write_all(&up_read_buf[..take])
            .await
            .map_err(|_| RelayError::ClientDisconnect)?;
        up_read_buf.advance(take);
        *remaining -= take as u64;
    }
    Ok(())
}

#[allow(clippy::struct_excessive_bools)]
struct ResponseMeta {
    status: StatusCode,
    http_ver_11: bool,
    has_hop_by_hop: bool,
    has_date: bool,
    upstream_keep_alive: bool,
    has_te: bool,
    is_chunked: bool,
    content_length: Option<u64>,
}

fn parse_response_head_stream(
    raw_head: &[u8],
) -> Result<Option<(usize, ResponseMeta)>, UpstreamError> {
    let mut stack_headers = [httparse::EMPTY_HEADER; MAX_STACK_HEADERS];
    let mut resp = httparse::Response::new(&mut stack_headers);
    match resp.parse(raw_head) {
        Ok(httparse::Status::Complete(len)) => build_response_meta(resp).map(|m| Some((len, m))),
        Ok(httparse::Status::Partial) => Ok(None),
        Err(httparse::Error::TooManyHeaders) => {
            let mut heap_headers = vec![httparse::EMPTY_HEADER; MAX_HEAP_HEADERS];
            let mut resp2 = httparse::Response::new(&mut heap_headers);
            match resp2.parse(raw_head) {
                Ok(httparse::Status::Complete(len)) => {
                    build_response_meta(resp2).map(|m| Some((len, m)))
                }
                Ok(httparse::Status::Partial) => Ok(None),
                Err(e) => Err(UpstreamError::Protocol(format!("malformed response: {e}"))),
            }
        }
        Err(e) => Err(UpstreamError::Protocol(format!("malformed response: {e}"))),
    }
}

fn build_response_meta(resp: httparse::Response<'_, '_>) -> Result<ResponseMeta, UpstreamError> {
    let code = resp
        .code
        .ok_or_else(|| UpstreamError::Protocol("missing HTTP status code".to_owned()))?;
    let status = StatusCode::from_u16(code)
        .map_err(|_| UpstreamError::Protocol(format!("invalid HTTP status code {code}")))?;
    let http_ver_11 = resp.version != Some(0);

    let mut has_hop_by_hop = false;
    let mut has_date = false;
    let mut conn_close = false;
    let mut conn_keep_alive = false;
    let mut has_te = false;
    let mut is_chunked = false;
    let mut content_length: Option<u64> = None;

    for h in resp.headers {
        let name = h.name.as_bytes();
        match name.len() {
            2 if name.eq_ignore_ascii_case(b"te") => has_hop_by_hop = true,
            4 if name.eq_ignore_ascii_case(b"date") => has_date = true,
            7 if name.eq_ignore_ascii_case(b"upgrade") || name.eq_ignore_ascii_case(b"trailer") => {
                has_hop_by_hop = true;
            }
            8 if name.eq_ignore_ascii_case(b"trailers") => has_hop_by_hop = true,
            10 => {
                if name.eq_ignore_ascii_case(b"connection") {
                    has_hop_by_hop = true;
                    for tok in h.value.split(|&b| b == b',') {
                        let t = trim_ascii(tok);
                        if t.eq_ignore_ascii_case(b"close") {
                            conn_close = true;
                        } else if t.eq_ignore_ascii_case(b"keep-alive") {
                            conn_keep_alive = true;
                        }
                    }
                } else if name.eq_ignore_ascii_case(b"keep-alive") {
                    has_hop_by_hop = true;
                }
            }
            14 if name.eq_ignore_ascii_case(b"content-length") => {
                let s = std::str::from_utf8(trim_ascii(h.value))
                    .map_err(|_| UpstreamError::Protocol("invalid Content-Length".to_owned()))?;
                let parsed = s
                    .parse::<u64>()
                    .map_err(|_| UpstreamError::Protocol("invalid Content-Length".to_owned()))?;
                if let Some(prev) = content_length
                    && prev != parsed
                {
                    return Err(UpstreamError::Protocol(
                        "conflicting duplicate Content-Length headers".to_owned(),
                    ));
                }
                content_length = Some(parsed);
            }
            17 if name.eq_ignore_ascii_case(b"transfer-encoding") => {
                has_hop_by_hop = true;
                has_te = true;
                let last = h.value.rsplit(|&b| b == b',').next().map(trim_ascii);
                is_chunked = last.is_some_and(|t| t.eq_ignore_ascii_case(b"chunked"));
            }
            18 if name.eq_ignore_ascii_case(b"proxy-authenticate") => has_hop_by_hop = true,
            19 if name.eq_ignore_ascii_case(b"proxy-authorization") => has_hop_by_hop = true,
            _ => {}
        }
    }

    let upstream_keep_alive = !conn_close
        && status != StatusCode::SWITCHING_PROTOCOLS
        && (http_ver_11 || conn_keep_alive);

    Ok(ResponseMeta {
        status,
        http_ver_11,
        has_hop_by_hop,
        has_date,
        upstream_keep_alive,
        has_te,
        is_chunked,
        content_length,
    })
}

fn serialize_filtered_response_head(
    out: &mut BytesMut,
    raw_head: &[u8],
    has_date: bool,
    close_client: bool,
    relay_chunked_raw: bool,
) {
    out.clear();
    let mut stack_headers = [httparse::EMPTY_HEADER; MAX_STACK_HEADERS];
    let mut heap_headers: Vec<httparse::Header<'_>>;
    let resp = {
        let mut r = httparse::Response::new(&mut stack_headers);
        if let Ok(httparse::Status::Complete(_)) = r.parse(raw_head) {
            r
        } else {
            heap_headers = vec![httparse::EMPTY_HEADER; MAX_HEAP_HEADERS];
            let mut r2 = httparse::Response::new(&mut heap_headers);
            if !matches!(r2.parse(raw_head), Ok(httparse::Status::Complete(_))) {
                return;
            }
            write_filtered_resp_from_parsed(
                out,
                &r2,
                raw_head.len(),
                has_date,
                close_client,
                relay_chunked_raw,
            );
            return;
        }
    };
    write_filtered_resp_from_parsed(
        out,
        &resp,
        raw_head.len(),
        has_date,
        close_client,
        relay_chunked_raw,
    );
}

fn write_filtered_resp_from_parsed(
    out: &mut BytesMut,
    resp: &httparse::Response<'_, '_>,
    raw_len: usize,
    has_date: bool,
    close_client: bool,
    relay_chunked_raw: bool,
) {
    out.reserve(raw_len + 96);
    out.extend_from_slice(b"HTTP/1.1 ");
    let code = resp.code.unwrap_or(502);
    push_decimal_u64(out, u64::from(code));
    out.extend_from_slice(b" ");
    let reason = resp
        .reason
        .filter(|r| !r.is_empty())
        .or_else(|| {
            StatusCode::from_u16(code)
                .ok()
                .and_then(|s| s.canonical_reason())
        })
        .unwrap_or("");
    out.extend_from_slice(reason.as_bytes());
    out.extend_from_slice(b"\r\n");

    let mut dynamic_hops: [&[u8]; 8] = [&[]; 8];
    let mut dyn_count = 0usize;
    for h in resp.headers.iter() {
        if h.name.len() == 10 && h.name.eq_ignore_ascii_case("connection") {
            for tok in h.value.split(|&b| b == b',') {
                let t = trim_ascii(tok);
                if t.is_empty()
                    || t.eq_ignore_ascii_case(b"keep-alive")
                    || t.eq_ignore_ascii_case(b"close")
                    || t.eq_ignore_ascii_case(b"upgrade")
                    || t.eq_ignore_ascii_case(b"connection")
                {
                    continue;
                }
                if dyn_count < dynamic_hops.len() {
                    dynamic_hops[dyn_count] = t;
                    dyn_count += 1;
                }
            }
        }
    }

    for h in resp.headers.iter() {
        let name = h.name.as_bytes();
        if is_static_hop_by_hop(name) {
            continue;
        }
        if dyn_count > 0
            && dynamic_hops[..dyn_count]
                .iter()
                .any(|d| name.eq_ignore_ascii_case(d))
        {
            continue;
        }
        out.extend_from_slice(name);
        out.extend_from_slice(b": ");
        out.extend_from_slice(h.value);
        out.extend_from_slice(b"\r\n");
    }

    if relay_chunked_raw {
        out.extend_from_slice(b"transfer-encoding: chunked\r\n");
    }
    if !has_date {
        write_cached_http_date_header(out);
    }
    if close_client {
        out.extend_from_slice(b"connection: close\r\n");
    }
    out.extend_from_slice(b"\r\n");
}

async fn discard_request_body_after_early_reply(
    client_stream: &mut DirectH1Stream,
    read_buf: &mut BytesMut,
    hdr_len: usize,
    content_length: Option<u64>,
    is_chunked: bool,
) -> bool {
    read_buf.advance(hdr_len);
    if is_chunked {
        return false;
    }
    let Some(mut rem) = content_length else {
        return true;
    };
    while rem > 0 {
        if !read_buf.is_empty() {
            let take = usize::try_from(rem.min(read_buf.len() as u64)).unwrap_or(read_buf.len());
            read_buf.advance(take);
            rem -= take as u64;
            continue;
        }
        read_buf.reserve(INITIAL_READ_BUF_CAP);
        match tokio::time::timeout(Duration::from_secs(5), client_stream.read_buf(read_buf)).await {
            Ok(Ok(0) | Err(_)) | Err(_) => return false,
            Ok(Ok(_)) => {}
        }
    }
    true
}

#[inline(never)]
async fn write_waf_interruption(
    stream: &mut DirectH1Stream,
    buf: &mut BytesMut,
    intr: &WafInterruption,
    close: bool,
) -> io::Result<()> {
    buf.clear();
    if intr.action == WafInterruptionAction::Redirect && !intr.data.is_empty() {
        let status = StatusCode::from_u16(intr.status)
            .ok()
            .filter(StatusCode::is_redirection)
            .unwrap_or(StatusCode::FOUND);
        buf.extend_from_slice(b"HTTP/1.1 ");
        push_decimal_u64(buf, u64::from(status.as_u16()));
        buf.extend_from_slice(b" ");
        buf.extend_from_slice(status.canonical_reason().unwrap_or("Found").as_bytes());
        buf.extend_from_slice(b"\r\nlocation: ");
        buf.extend_from_slice(intr.data.as_bytes());
        buf.extend_from_slice(b"\r\ncontent-length: 0");
        if close {
            buf.extend_from_slice(b"\r\nconnection: close\r\n\r\n");
        } else {
            buf.extend_from_slice(b"\r\n\r\n");
        }
        return stream.write_all(buf).await;
    }

    let status = StatusCode::from_u16(intr.status)
        .ok()
        .filter(|s| s.as_u16() >= 400)
        .unwrap_or(StatusCode::FORBIDDEN);
    let mut id_buf = [0u8; 16];
    let id_len = write_decimal_u64_stack(u64::from(intr.rule_id), &mut id_buf);
    let body_prefix = b"blocked by WAF (rule ";
    let body_suffix = b")";
    let body_len = body_prefix.len() + id_len + body_suffix.len();

    buf.extend_from_slice(b"HTTP/1.1 ");
    push_decimal_u64(buf, u64::from(status.as_u16()));
    buf.extend_from_slice(b" ");
    buf.extend_from_slice(status.canonical_reason().unwrap_or("Forbidden").as_bytes());
    buf.extend_from_slice(b"\r\ncontent-type: text/plain; charset=utf-8\r\ncontent-length: ");
    push_decimal_u64(buf, body_len as u64);
    if close {
        buf.extend_from_slice(b"\r\nconnection: close\r\n\r\n");
    } else {
        buf.extend_from_slice(b"\r\n\r\n");
    }
    buf.extend_from_slice(body_prefix);
    buf.extend_from_slice(&id_buf[..id_len]);
    buf.extend_from_slice(body_suffix);
    stream.write_all(buf).await
}

fn write_decimal_u64_stack(mut v: u64, dst: &mut [u8; 16]) -> usize {
    if v == 0 {
        dst[0] = b'0';
        return 1;
    }
    let mut tmp = [0u8; 20];
    let mut i = tmp.len();
    while v > 0 {
        i -= 1;
        tmp[i] = b'0' + u8::try_from(v % 10).unwrap_or(0);
        v /= 10;
    }
    let len = (tmp.len() - i).min(dst.len());
    dst[..len].copy_from_slice(&tmp[i..i + len]);
    len
}

enum DirectWafOutcome {
    Allow { buffered_body_len: Option<usize> },
    BlockedKeepAlive,
    Close,
    FallbackToHyper,
}

#[inline(never)]
#[allow(clippy::too_many_arguments, clippy::too_many_lines)]
async fn run_direct_inbound_waf(
    waf_handle: &dyn InboundWafFastHandle,
    client_stream: &mut DirectH1Stream,
    read_buf: &mut BytesMut,
    write_buf: &mut BytesMut,
    hdr_len: usize,
    client_ip_str: &str,
    client_addr: SocketAddr,
    local_ip_str: &str,
    local_port: u16,
    origin_path_span: Span,
    method_bytes: &[u8],
    http_ver_bytes: &[u8],
    header_spans: &[HeaderSpan],
    req_cl: Option<u64>,
    client_keep_alive: bool,
    pipeline: &ProxyPipeline,
    site_id: &SiteId,
    start: Option<Instant>,
    retain_large_buf: &mut bool,
) -> DirectWafOutcome {
    let mut waf_tx = waf_handle.begin_session();
    let phase1_intr = {
        let head = &read_buf[..hdr_len];
        let mut raw_headers: smallvec::SmallVec<[(&[u8], &[u8]); 32]> =
            smallvec::SmallVec::with_capacity(header_spans.len());
        for hs in header_spans {
            raw_headers.push((
                &head[hs.name.start..hs.name.end],
                &head[hs.val.start..hs.val.end],
            ));
        }
        waf_tx.eval_phase1_raw(
            client_ip_str,
            client_addr.port(),
            local_ip_str,
            local_port,
            &head[origin_path_span.start..origin_path_span.end],
            method_bytes,
            http_ver_bytes,
            &raw_headers,
        )
    };
    if let Some(intr) = phase1_intr {
        let req_bytes_in = req_cl.unwrap_or(0);
        let can_keep_alive = client_keep_alive
            && match req_cl {
                None | Some(0) => true,
                Some(n) => usize::try_from(n).is_ok_and(|b| read_buf.len() >= hdr_len + b),
            };
        let _ = write_waf_interruption(client_stream, write_buf, &intr, !can_keep_alive).await;
        waf_tx.finish_logging();
        let status = StatusCode::from_u16(intr.status)
            .ok()
            .filter(|s| s.as_u16() >= 300)
            .unwrap_or(StatusCode::FORBIDDEN);
        emit_direct_telemetry(
            pipeline,
            site_id,
            client_addr,
            method_bytes,
            status,
            RequestOutcomeKind::WafBlocked,
            req_bytes_in,
            0,
            start,
        );
        if can_keep_alive {
            let consume = hdr_len + usize::try_from(req_bytes_in).unwrap_or(0);
            if read_buf.len() >= consume {
                read_buf.advance(consume);
            } else {
                read_buf.clear();
            }
            return DirectWafOutcome::BlockedKeepAlive;
        }
        return DirectWafOutcome::Close;
    }

    let has_inspectable_body = waf_tx.is_request_body_accessible()
        && method_bytes != b"HEAD"
        && req_cl.is_some_and(|n| n > 0);

    if !has_inspectable_body {
        return match waf_tx.process_request_body() {
            Ok(Some(intr)) => {
                let req_bytes_in = req_cl.unwrap_or(0);
                let can_keep_alive = client_keep_alive
                    && match req_cl {
                        None | Some(0) => true,
                        Some(n) => usize::try_from(n).is_ok_and(|b| read_buf.len() >= hdr_len + b),
                    };
                let _ =
                    write_waf_interruption(client_stream, write_buf, &intr, !can_keep_alive).await;
                waf_tx.finish_logging();
                let status = StatusCode::from_u16(intr.status)
                    .ok()
                    .filter(|s| s.as_u16() >= 300)
                    .unwrap_or(StatusCode::FORBIDDEN);
                emit_direct_telemetry(
                    pipeline,
                    site_id,
                    client_addr,
                    method_bytes,
                    status,
                    RequestOutcomeKind::WafBlocked,
                    req_bytes_in,
                    0,
                    start,
                );
                if can_keep_alive {
                    let consume = hdr_len + usize::try_from(req_bytes_in).unwrap_or(0);
                    if read_buf.len() >= consume {
                        read_buf.advance(consume);
                    } else {
                        read_buf.clear();
                    }
                    DirectWafOutcome::BlockedKeepAlive
                } else {
                    DirectWafOutcome::Close
                }
            }
            Err(_) => {
                let msg = "request phase 2 inspection failed";
                let _ =
                    write_plain_error(client_stream, write_buf, StatusCode::BAD_REQUEST, msg, true)
                        .await;
                waf_tx.finish_logging();
                emit_direct_telemetry(
                    pipeline,
                    site_id,
                    client_addr,
                    method_bytes,
                    StatusCode::BAD_REQUEST,
                    RequestOutcomeKind::WafBlocked,
                    req_cl.unwrap_or(0),
                    msg.len() as u64,
                    start,
                );
                DirectWafOutcome::Close
            }
            Ok(None) => {
                waf_tx.finish_logging();
                DirectWafOutcome::Allow {
                    buffered_body_len: None,
                }
            }
        };
    }

    let cl = req_cl.unwrap_or(0);
    let limit = waf_tx.request_body_limit();
    let reject_on_limit = waf_tx.request_body_reject_on_limit();
    if cl > limit as u64 {
        if reject_on_limit {
            let msg = "request body exceeds SecRequestBodyLimit";
            let _ = write_plain_error(
                client_stream,
                write_buf,
                StatusCode::PAYLOAD_TOO_LARGE,
                msg,
                true,
            )
            .await;
            waf_tx.finish_logging();
            emit_direct_telemetry(
                pipeline,
                site_id,
                client_addr,
                method_bytes,
                StatusCode::PAYLOAD_TOO_LARGE,
                RequestOutcomeKind::WafBlocked,
                cl,
                msg.len() as u64,
                start,
            );
            return DirectWafOutcome::Close;
        }
        return DirectWafOutcome::FallbackToHyper;
    }

    let Ok(body_len) = usize::try_from(cl) else {
        return DirectWafOutcome::FallbackToHyper;
    };
    let needed = hdr_len.saturating_add(body_len);

    if body_len <= MAX_COALESCE_BODY_BYTES {
        if read_buf.len() < needed {
            let extra = needed - read_buf.len();
            read_buf.reserve(extra);
            let read_ok = read_until_len(client_stream, read_buf, needed).await;
            if !read_ok {
                let msg = "request body stream error";
                let _ =
                    write_plain_error(client_stream, write_buf, StatusCode::BAD_REQUEST, msg, true)
                        .await;
                waf_tx.finish_logging();
                emit_direct_telemetry(
                    pipeline,
                    site_id,
                    client_addr,
                    method_bytes,
                    StatusCode::BAD_REQUEST,
                    RequestOutcomeKind::Normal,
                    cl,
                    msg.len() as u64,
                    start,
                );
                return DirectWafOutcome::Close;
            }
        }
        let body_slice = &read_buf[hdr_len..needed];
        return match waf_tx.process_request_body_chunks(&[body_slice]) {
            Ok(Some(intr)) => {
                let close = !client_keep_alive;
                let _ = write_waf_interruption(client_stream, write_buf, &intr, close).await;
                waf_tx.finish_logging();
                let status = StatusCode::from_u16(intr.status)
                    .ok()
                    .filter(|s| s.as_u16() >= 300)
                    .unwrap_or(StatusCode::FORBIDDEN);
                emit_direct_telemetry(
                    pipeline,
                    site_id,
                    client_addr,
                    method_bytes,
                    status,
                    RequestOutcomeKind::WafBlocked,
                    cl,
                    0,
                    start,
                );
                if close {
                    DirectWafOutcome::Close
                } else {
                    read_buf.advance(needed);
                    DirectWafOutcome::BlockedKeepAlive
                }
            }
            Err(_) => {
                let msg = "request body inspection failed";
                let _ =
                    write_plain_error(client_stream, write_buf, StatusCode::BAD_REQUEST, msg, true)
                        .await;
                waf_tx.finish_logging();
                emit_direct_telemetry(
                    pipeline,
                    site_id,
                    client_addr,
                    method_bytes,
                    StatusCode::BAD_REQUEST,
                    RequestOutcomeKind::WafBlocked,
                    cl,
                    msg.len() as u64,
                    start,
                );
                DirectWafOutcome::Close
            }
            Ok(None) => {
                waf_tx.finish_logging();
                DirectWafOutcome::Allow {
                    buffered_body_len: Some(body_len),
                }
            }
        };
    }

    // Subcase B2: `128 KiB < cl <= in_memory_limit_bytes` (e.g. `body_1m_allow`).
    // Retain the allocated buffer across keep-alive requests during large-body bursts,
    // streaming each `128 KiB` batch incrementally into the WAF engine (0 bytes to origin on block).
    *retain_large_buf = true;
    if read_buf.capacity() < needed {
        read_buf.reserve(needed.saturating_sub(read_buf.len()));
    }
    let mut fed_end = hdr_len;
    loop {
        let cur_end = read_buf.len().min(needed);
        if cur_end > fed_end {
            let chunk = &read_buf[fed_end..cur_end];
            match waf_tx.write_request_body(chunk) {
                Ok((Some(intr), _)) => {
                    let close = !client_keep_alive || read_buf.len() < needed;
                    let _ = write_waf_interruption(client_stream, write_buf, &intr, close).await;
                    waf_tx.finish_logging();
                    let status = StatusCode::from_u16(intr.status)
                        .ok()
                        .filter(|s| s.as_u16() >= 300)
                        .unwrap_or(StatusCode::FORBIDDEN);
                    emit_direct_telemetry(
                        pipeline,
                        site_id,
                        client_addr,
                        method_bytes,
                        status,
                        RequestOutcomeKind::WafBlocked,
                        cl,
                        0,
                        start,
                    );
                    if close {
                        return DirectWafOutcome::Close;
                    }
                    read_buf.advance(needed);
                    return DirectWafOutcome::BlockedKeepAlive;
                }
                Ok((None, _)) => {
                    fed_end = cur_end;
                }
                Err(_) => {
                    let msg = "request body inspection failed";
                    let _ = write_plain_error(
                        client_stream,
                        write_buf,
                        StatusCode::BAD_REQUEST,
                        msg,
                        true,
                    )
                    .await;
                    waf_tx.finish_logging();
                    emit_direct_telemetry(
                        pipeline,
                        site_id,
                        client_addr,
                        method_bytes,
                        StatusCode::BAD_REQUEST,
                        RequestOutcomeKind::WafBlocked,
                        cl,
                        msg.len() as u64,
                        start,
                    );
                    return DirectWafOutcome::Close;
                }
            }
        }
        if fed_end >= needed {
            break;
        }
        let target_batch = needed.min(fed_end.saturating_add(STREAM_READ_BUF_CAP));
        if read_buf.capacity() < needed {
            read_buf.reserve(needed.saturating_sub(read_buf.len()));
        }
        let mut got_bytes = false;
        while read_buf.len() < target_batch {
            match client_stream.try_read_into(read_buf) {
                Ok(0) => {
                    let msg = "request body stream error";
                    let _ = write_plain_error(
                        client_stream,
                        write_buf,
                        StatusCode::BAD_REQUEST,
                        msg,
                        true,
                    )
                    .await;
                    waf_tx.finish_logging();
                    emit_direct_telemetry(
                        pipeline,
                        site_id,
                        client_addr,
                        method_bytes,
                        StatusCode::BAD_REQUEST,
                        RequestOutcomeKind::Normal,
                        cl,
                        msg.len() as u64,
                        start,
                    );
                    return DirectWafOutcome::Close;
                }
                Ok(_) => {
                    got_bytes = true;
                }
                Err(ref e) if e.kind() == io::ErrorKind::WouldBlock => break,
                Err(_) => {
                    let msg = "request body stream error";
                    let _ = write_plain_error(
                        client_stream,
                        write_buf,
                        StatusCode::BAD_REQUEST,
                        msg,
                        true,
                    )
                    .await;
                    waf_tx.finish_logging();
                    emit_direct_telemetry(
                        pipeline,
                        site_id,
                        client_addr,
                        method_bytes,
                        StatusCode::BAD_REQUEST,
                        RequestOutcomeKind::Normal,
                        cl,
                        msg.len() as u64,
                        start,
                    );
                    return DirectWafOutcome::Close;
                }
            }
        }
        if !got_bytes {
            match tokio::time::timeout(FALLBACK_IDLE_IO_TIMEOUT, client_stream.read_buf(read_buf))
                .await
            {
                Ok(Ok(0) | Err(_)) | Err(_) => {
                    let msg = "request body stream error";
                    let _ = write_plain_error(
                        client_stream,
                        write_buf,
                        StatusCode::BAD_REQUEST,
                        msg,
                        true,
                    )
                    .await;
                    waf_tx.finish_logging();
                    emit_direct_telemetry(
                        pipeline,
                        site_id,
                        client_addr,
                        method_bytes,
                        StatusCode::BAD_REQUEST,
                        RequestOutcomeKind::Normal,
                        cl,
                        msg.len() as u64,
                        start,
                    );
                    return DirectWafOutcome::Close;
                }
                Ok(Ok(_)) => {}
            }
        }
    }

    match waf_tx.process_request_body() {
        Ok(Some(intr)) => {
            let close = !client_keep_alive;
            let _ = write_waf_interruption(client_stream, write_buf, &intr, close).await;
            waf_tx.finish_logging();
            let status = StatusCode::from_u16(intr.status)
                .ok()
                .filter(|s| s.as_u16() >= 300)
                .unwrap_or(StatusCode::FORBIDDEN);
            emit_direct_telemetry(
                pipeline,
                site_id,
                client_addr,
                method_bytes,
                status,
                RequestOutcomeKind::WafBlocked,
                cl,
                0,
                start,
            );
            if close {
                DirectWafOutcome::Close
            } else {
                read_buf.advance(needed);
                DirectWafOutcome::BlockedKeepAlive
            }
        }
        Err(_) => {
            let msg = "request body inspection failed";
            let _ = write_plain_error(client_stream, write_buf, StatusCode::BAD_REQUEST, msg, true)
                .await;
            waf_tx.finish_logging();
            emit_direct_telemetry(
                pipeline,
                site_id,
                client_addr,
                method_bytes,
                StatusCode::BAD_REQUEST,
                RequestOutcomeKind::WafBlocked,
                cl,
                msg.len() as u64,
                start,
            );
            DirectWafOutcome::Close
        }
        Ok(None) => {
            waf_tx.finish_logging();
            DirectWafOutcome::Allow {
                buffered_body_len: Some(body_len),
            }
        }
    }
}

async fn read_until_len(stream: &mut DirectH1Stream, buf: &mut BytesMut, needed: usize) -> bool {
    while buf.len() < needed {
        match stream.try_read_into(buf) {
            Ok(0) => return false,
            Ok(_) => {}
            Err(ref e) if e.kind() == io::ErrorKind::WouldBlock => break,
            Err(_) => return false,
        }
    }
    while buf.len() < needed {
        let rem = needed - buf.len();
        if buf.capacity() - buf.len() < rem {
            buf.reserve(rem);
        }
        match tokio::time::timeout(FALLBACK_IDLE_IO_TIMEOUT, stream.read_buf(buf)).await {
            Ok(Ok(0) | Err(_)) | Err(_) => return false,
            Ok(Ok(_)) => {}
        }
    }
    true
}

async fn write_with_timeout(stream: &mut DirectH1Stream, data: &[u8]) -> io::Result<()> {
    let mut off = 0usize;
    while off < data.len() {
        match stream.try_write_slice(&data[off..]) {
            Ok(0) => {
                return Err(io::Error::new(
                    io::ErrorKind::WriteZero,
                    "failed to write whole buffer",
                ));
            }
            Ok(n) => off += n,
            Err(ref e) if e.kind() == io::ErrorKind::WouldBlock => break,
            Err(e) => return Err(e),
        }
    }
    if off >= data.len() {
        return Ok(());
    }
    match tokio::time::timeout(CLIENT_WRITE_TIMEOUT, stream.write_all(&data[off..])).await {
        Ok(res) => res,
        Err(_) => Err(io::Error::new(
            io::ErrorKind::TimedOut,
            "client write timed out",
        )),
    }
}

enum LocalBodyOutcome {
    Complete,
    TooLarge,
    BadRequest,
    HeadersTooLarge,
    Timeout,
    Eof,
}

/// Hardened incremental HTTP/1.1 request body reader for local `Static`/`Module` targets.
/// Never preallocates from `Content-Length`, strictly validates chunked framing, bounds
/// chunk-extensions, trailers, and micro-chunk floods, and enforces total/stall timeouts.
#[inline(never)]
#[allow(clippy::too_many_lines)]
async fn read_local_request_body(
    stream: &mut DirectH1Stream,
    buf: &mut BytesMut,
    content_length: Option<u64>,
    is_chunked: bool,
    max_body_bytes: usize,
    out: &mut Vec<u8>,
) -> LocalBodyOutcome {
    let deadline = tokio::time::Instant::now() + BODY_READ_DEADLINE;
    if is_chunked {
        let mut chunk_count: usize = 0;
        loop {
            // Read chunk-size line ending strictly with `\r\n`.
            let (line_end, semi_or_end) = loop {
                let mut found = None;
                let mut i = 0;
                while i < buf.len() {
                    let b = buf[i];
                    if b == b'\n' {
                        return LocalBodyOutcome::BadRequest;
                    }
                    if b == b'\r' {
                        if i + 1 < buf.len() {
                            if buf[i + 1] != b'\n' {
                                return LocalBodyOutcome::BadRequest;
                            }
                            let semi = memchr::memchr(b';', &buf[..i]).unwrap_or(i);
                            found = Some((i, semi));
                            break;
                        }
                        break;
                    }
                    i += 1;
                }
                if let Some(pair) = found {
                    break pair;
                }
                if buf.len() > MAX_CHUNK_EXT_BYTES + 32 {
                    return LocalBodyOutcome::BadRequest;
                }
                match read_buf_with_deadlines(stream, buf, deadline).await {
                    ReadStep::Ok => {}
                    ReadStep::Eof => return LocalBodyOutcome::Eof,
                    ReadStep::Timeout => return LocalBodyOutcome::Timeout,
                }
            };
            if line_end.saturating_sub(semi_or_end) > MAX_CHUNK_EXT_BYTES {
                return LocalBodyOutcome::BadRequest;
            }
            let raw_size = &buf[..semi_or_end];
            let size_slice = if semi_or_end < line_end {
                trim_trailing_ows(raw_size)
            } else {
                raw_size
            };
            if size_slice.is_empty() || !size_slice.iter().all(u8::is_ascii_hexdigit) {
                return LocalBodyOutcome::BadRequest;
            }
            let Some(chunk_len) = parse_hex_usize(size_slice) else {
                return LocalBodyOutcome::BadRequest;
            };
            buf.advance(line_end + 2);

            if chunk_len == 0 {
                // Parse optional trailer section strictly up to `\r\n`.
                let mut trailer_lines = 0usize;
                let mut trailer_bytes = 0usize;
                loop {
                    let line_len = loop {
                        let mut found = None;
                        let mut i = 0;
                        while i < buf.len() {
                            let b = buf[i];
                            if b == b'\n' {
                                return LocalBodyOutcome::BadRequest;
                            }
                            if b == b'\r' {
                                if i + 1 < buf.len() {
                                    if buf[i + 1] != b'\n' {
                                        return LocalBodyOutcome::BadRequest;
                                    }
                                    found = Some(i);
                                    break;
                                }
                                break;
                            }
                            i += 1;
                        }
                        if let Some(len) = found {
                            break len;
                        }
                        if trailer_bytes.saturating_add(buf.len()) > MAX_TRAILER_BYTES {
                            return LocalBodyOutcome::HeadersTooLarge;
                        }
                        match read_buf_with_deadlines(stream, buf, deadline).await {
                            ReadStep::Ok => {}
                            ReadStep::Eof => return LocalBodyOutcome::Eof,
                            ReadStep::Timeout => return LocalBodyOutcome::Timeout,
                        }
                    };
                    if line_len == 0 {
                        buf.advance(2);
                        return LocalBodyOutcome::Complete;
                    }
                    trailer_lines += 1;
                    trailer_bytes = trailer_bytes.saturating_add(line_len + 2);
                    if trailer_lines > MAX_TRAILER_LINES || trailer_bytes > MAX_TRAILER_BYTES {
                        return LocalBodyOutcome::HeadersTooLarge;
                    }
                    let line = &buf[..line_len];
                    if line[0] == b' ' || line[0] == b'\t' {
                        return LocalBodyOutcome::BadRequest;
                    }
                    let Some(colon) = memchr::memchr(b':', line) else {
                        return LocalBodyOutcome::BadRequest;
                    };
                    if colon == 0 || !line[..colon].iter().all(|&b| is_tchar(b)) {
                        return LocalBodyOutcome::BadRequest;
                    }
                    buf.advance(line_len + 2);
                }
            }

            chunk_count += 1;
            if chunk_count > 4096
                && out.len().saturating_add(chunk_len) < chunk_count.saturating_mul(8)
            {
                return LocalBodyOutcome::BadRequest;
            }
            let Some(new_total) = out.len().checked_add(chunk_len) else {
                return LocalBodyOutcome::TooLarge;
            };
            if new_total > max_body_bytes {
                return LocalBodyOutcome::TooLarge;
            }

            let mut rem = chunk_len;
            while rem > 0 {
                if !buf.is_empty() {
                    let take = rem.min(buf.len());
                    out.extend_from_slice(&buf[..take]);
                    buf.advance(take);
                    rem -= take;
                    continue;
                }
                match read_buf_with_deadlines(stream, buf, deadline).await {
                    ReadStep::Ok => {}
                    ReadStep::Eof => return LocalBodyOutcome::Eof,
                    ReadStep::Timeout => return LocalBodyOutcome::Timeout,
                }
            }

            // Require exact trailing CRLF after each chunk payload.
            while buf.len() < 2 {
                match read_buf_with_deadlines(stream, buf, deadline).await {
                    ReadStep::Ok => {}
                    ReadStep::Eof => return LocalBodyOutcome::Eof,
                    ReadStep::Timeout => return LocalBodyOutcome::Timeout,
                }
            }
            if buf[0] != b'\r' || buf[1] != b'\n' {
                return LocalBodyOutcome::BadRequest;
            }
            buf.advance(2);
        }
    }

    let Some(cl) = content_length else {
        return LocalBodyOutcome::Complete;
    };
    if cl > max_body_bytes as u64 {
        return LocalBodyOutcome::TooLarge;
    }
    let Ok(mut rem) = usize::try_from(cl) else {
        return LocalBodyOutcome::TooLarge;
    };
    // Deliberately cap initial reservation to 16 KiB so a lying Content-Length cannot OOM us.
    let reserve_init = rem.min(16 * 1024);
    if out.capacity() < reserve_init {
        out.reserve(reserve_init - out.capacity());
    }
    while rem > 0 {
        if !buf.is_empty() {
            let take = rem.min(buf.len());
            out.extend_from_slice(&buf[..take]);
            buf.advance(take);
            rem -= take;
            continue;
        }
        match read_buf_with_deadlines(stream, buf, deadline).await {
            ReadStep::Ok => {}
            ReadStep::Eof => return LocalBodyOutcome::Eof,
            ReadStep::Timeout => return LocalBodyOutcome::Timeout,
        }
    }
    LocalBodyOutcome::Complete
}

enum ReadStep {
    Ok,
    Eof,
    Timeout,
}

async fn read_buf_with_deadlines(
    stream: &mut DirectH1Stream,
    buf: &mut BytesMut,
    deadline: tokio::time::Instant,
) -> ReadStep {
    let now = tokio::time::Instant::now();
    if now >= deadline {
        return ReadStep::Timeout;
    }
    let wait = (deadline - now).min(BODY_STALL_TIMEOUT);
    if buf.capacity() - buf.len() < 4096 {
        buf.reserve(INITIAL_READ_BUF_CAP);
    }
    match tokio::time::timeout(wait, stream.read_buf(buf)).await {
        Ok(Ok(0) | Err(_)) => ReadStep::Eof,
        Err(_) => ReadStep::Timeout,
        Ok(Ok(_)) => ReadStep::Ok,
    }
}

fn parse_hex_usize(bytes: &[u8]) -> Option<usize> {
    let mut acc: usize = 0;
    for &b in bytes {
        let d = match b {
            b'0'..=b'9' => b - b'0',
            b'a'..=b'f' => b - b'a' + 10,
            b'A'..=b'F' => b - b'A' + 10,
            _ => return None,
        };
        acc = acc.checked_mul(16)?.checked_add(usize::from(d))?;
    }
    Some(acc)
}

fn trim_trailing_ows(mut s: &[u8]) -> &[u8] {
    while let Some((&last, rest)) = s.split_last() {
        if last == b' ' || last == b'\t' {
            s = rest;
        } else {
            break;
        }
    }
    s
}

async fn write_static_response(
    stream: &mut DirectH1Stream,
    hdr_buf: &mut BytesMut,
    sresp: &nozdormu_edge_static::StaticResponse,
    ver_11: bool,
    close: bool,
    alt_svc_port: Option<u16>,
) -> io::Result<()> {
    hdr_buf.clear();
    hdr_buf.extend_from_slice(if ver_11 { b"HTTP/1.1 " } else { b"HTTP/1.0 " });
    push_decimal_u64(hdr_buf, u64::from(sresp.status.as_u16()));
    hdr_buf.extend_from_slice(b" ");
    hdr_buf.extend_from_slice(sresp.status.canonical_reason().unwrap_or("OK").as_bytes());
    hdr_buf.extend_from_slice(b"\r\ncontent-type: ");
    hdr_buf.extend_from_slice(sresp.content_type.as_bytes());
    hdr_buf.extend_from_slice(b"\r\ncontent-length: ");
    push_decimal_u64(hdr_buf, sresp.content_length as u64);
    hdr_buf.extend_from_slice(b"\r\n");
    write_cached_http_date_header(hdr_buf);
    if matches!(sresp.status, StatusCode::OK | StatusCode::PARTIAL_CONTENT) {
        hdr_buf.extend_from_slice(b"accept-ranges: bytes\r\n");
    }
    if let Some(enc) = sresp.content_encoding {
        hdr_buf.extend_from_slice(b"content-encoding: ");
        hdr_buf.extend_from_slice(enc.as_bytes());
        hdr_buf.extend_from_slice(b"\r\n");
    }
    if sresp.vary_accept_encoding {
        hdr_buf.extend_from_slice(b"vary: Accept-Encoding\r\n");
    }
    if let Some(ref cr) = sresp.content_range {
        hdr_buf.extend_from_slice(b"content-range: ");
        hdr_buf.extend_from_slice(cr.as_bytes());
        hdr_buf.extend_from_slice(b"\r\n");
    }
    if let Some(allow) = sresp.allow {
        hdr_buf.extend_from_slice(b"allow: ");
        hdr_buf.extend_from_slice(allow.as_bytes());
        hdr_buf.extend_from_slice(b"\r\n");
    }
    if let Some(port) = alt_svc_port {
        hdr_buf.extend_from_slice(b"alt-svc: h3=\":");
        push_decimal_u64(hdr_buf, u64::from(port));
        hdr_buf.extend_from_slice(b"\"; ma=86400\r\n");
    }
    if close {
        hdr_buf.extend_from_slice(b"connection: close\r\n\r\n");
    } else if !ver_11 {
        hdr_buf.extend_from_slice(b"connection: keep-alive\r\n\r\n");
    } else {
        hdr_buf.extend_from_slice(b"\r\n");
    }

    if sresp.body.is_empty() {
        return write_with_timeout(stream, hdr_buf).await;
    }
    if sresp.body.len() <= COALESCE_RESPONSE_MAX_BYTES {
        hdr_buf.extend_from_slice(&sresp.body);
        return write_with_timeout(stream, hdr_buf).await;
    }
    write_pair_fast_with_timeout(stream, hdr_buf, &sresp.body).await
}

async fn write_module_response(
    stream: &mut DirectH1Stream,
    hdr_buf: &mut BytesMut,
    mresp: &ModuleResponse,
    is_head: bool,
    ver_11: bool,
    close: bool,
    alt_svc_port: Option<u16>,
) -> io::Result<()> {
    hdr_buf.clear();
    hdr_buf.extend_from_slice(if ver_11 { b"HTTP/1.1 " } else { b"HTTP/1.0 " });
    push_decimal_u64(hdr_buf, u64::from(mresp.status.as_u16()));
    hdr_buf.extend_from_slice(b" ");
    hdr_buf.extend_from_slice(mresp.status.canonical_reason().unwrap_or("OK").as_bytes());
    hdr_buf.extend_from_slice(b"\r\n");
    if let Some(ref ct) = mresp.content_type {
        hdr_buf.extend_from_slice(b"content-type: ");
        hdr_buf.extend_from_slice(ct.as_bytes());
        hdr_buf.extend_from_slice(b"\r\n");
    }
    hdr_buf.extend_from_slice(b"content-length: ");
    push_decimal_u64(hdr_buf, mresp.body.len() as u64);
    hdr_buf.extend_from_slice(b"\r\n");
    write_cached_http_date_header(hdr_buf);
    let mut has_alt_svc = false;
    for (name, val) in &mresp.headers {
        if name == http::header::ALT_SVC {
            has_alt_svc = true;
        }
        hdr_buf.extend_from_slice(name.as_str().as_bytes());
        hdr_buf.extend_from_slice(b": ");
        hdr_buf.extend_from_slice(val.as_bytes());
        hdr_buf.extend_from_slice(b"\r\n");
    }
    if !has_alt_svc && let Some(port) = alt_svc_port {
        hdr_buf.extend_from_slice(b"alt-svc: h3=\":");
        push_decimal_u64(hdr_buf, u64::from(port));
        hdr_buf.extend_from_slice(b"\"; ma=86400\r\n");
    }
    if close {
        hdr_buf.extend_from_slice(b"connection: close\r\n\r\n");
    } else if !ver_11 {
        hdr_buf.extend_from_slice(b"connection: keep-alive\r\n\r\n");
    } else {
        hdr_buf.extend_from_slice(b"\r\n");
    }
    let body: &[u8] = if is_head { b"" } else { &mresp.body };
    if body.is_empty() {
        return write_with_timeout(stream, hdr_buf).await;
    }
    if body.len() <= COALESCE_RESPONSE_MAX_BYTES {
        hdr_buf.extend_from_slice(body);
        return write_with_timeout(stream, hdr_buf).await;
    }
    write_pair_fast_with_timeout(stream, hdr_buf, body).await
}

async fn write_pair_fast_with_timeout(
    stream: &mut DirectH1Stream,
    a: &[u8],
    b: &[u8],
) -> io::Result<()> {
    let mut off_a = 0usize;
    while off_a < a.len() {
        match stream.try_write_slice(&a[off_a..]) {
            Ok(0) => {
                return Err(io::Error::new(
                    io::ErrorKind::WriteZero,
                    "failed to write whole buffer",
                ));
            }
            Ok(n) => off_a += n,
            Err(ref e) if e.kind() == io::ErrorKind::WouldBlock => break,
            Err(e) => return Err(e),
        }
    }
    let mut off_b = 0usize;
    if off_a >= a.len() {
        while off_b < b.len() {
            match stream.try_write_slice(&b[off_b..]) {
                Ok(0) => {
                    return Err(io::Error::new(
                        io::ErrorKind::WriteZero,
                        "failed to write whole buffer",
                    ));
                }
                Ok(n) => off_b += n,
                Err(ref e) if e.kind() == io::ErrorKind::WouldBlock => break,
                Err(e) => return Err(e),
            }
        }
        if off_b >= b.len() {
            return Ok(());
        }
    }
    match tokio::time::timeout(
        CLIENT_WRITE_TIMEOUT,
        write_vectored_pair(stream, &a[off_a..], &b[off_b..]),
    )
    .await
    {
        Ok(res) => res,
        Err(_) => Err(io::Error::new(
            io::ErrorKind::TimedOut,
            "client write timed out",
        )),
    }
}

async fn write_plain_error(
    stream: &mut DirectH1Stream,
    buf: &mut BytesMut,
    status: StatusCode,
    msg: &str,
    close: bool,
) -> io::Result<()> {
    buf.clear();
    buf.extend_from_slice(b"HTTP/1.1 ");
    push_decimal_u64(buf, u64::from(status.as_u16()));
    buf.extend_from_slice(b" ");
    buf.extend_from_slice(status.canonical_reason().unwrap_or("Error").as_bytes());
    buf.extend_from_slice(b"\r\ncontent-type: text/plain; charset=utf-8\r\ncontent-length: ");
    push_decimal_u64(buf, msg.len() as u64);
    if close {
        buf.extend_from_slice(b"\r\nconnection: close\r\n\r\n");
    } else {
        buf.extend_from_slice(b"\r\n\r\n");
    }
    buf.extend_from_slice(msg.as_bytes());
    write_with_timeout(stream, buf).await
}

async fn write_vectored_pair<S: AsyncWrite + Unpin>(
    stream: &mut S,
    a: &[u8],
    b: &[u8],
) -> Result<(), io::Error> {
    let mut off_a = 0usize;
    let mut off_b = 0usize;
    while off_a < a.len() || off_b < b.len() {
        let n = if off_a < a.len() && off_b < b.len() {
            let bufs = [IoSlice::new(&a[off_a..]), IoSlice::new(&b[off_b..])];
            stream.write_vectored(&bufs).await?
        } else if off_a < a.len() {
            stream.write(&a[off_a..]).await?
        } else {
            stream.write(&b[off_b..]).await?
        };
        if n == 0 {
            return Err(io::Error::new(
                io::ErrorKind::WriteZero,
                "failed to write whole buffer",
            ));
        }
        let take_a = n.min(a.len() - off_a);
        off_a += take_a;
        off_b += n - take_a;
    }
    Ok(())
}

/// Lossless Hyper fallback preserving already-read bytes in `prefix` (handles `Upgrade`/WebSocket,
/// ACME HTTP-01, `Expect`, Origin Shield, TLS upstreams, or hot-reloaded WAF/Cache/Rules).
struct PrefixedIo<T> {
    prefix: BytesMut,
    inner: T,
}

impl<T: AsyncRead + Unpin> AsyncRead for PrefixedIo<T> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if !self.prefix.is_empty() {
            let take = buf.remaining().min(self.prefix.len());
            buf.put_slice(&self.prefix[..take]);
            self.prefix.advance(take);
            return Poll::Ready(Ok(()));
        }
        Pin::new(&mut self.inner).poll_read(cx, buf)
    }
}

impl<T: AsyncWrite + Unpin> AsyncWrite for PrefixedIo<T> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.inner).poll_write(cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }

    fn poll_write_vectored(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bufs: &[IoSlice<'_>],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.inner).poll_write_vectored(cx, bufs)
    }

    fn is_write_vectored(&self) -> bool {
        self.inner.is_write_vectored()
    }
}

#[inline(never)]
#[allow(clippy::too_many_arguments)]
async fn handoff_to_hyper(
    stream: DirectH1Stream,
    prefix: BytesMut,
    client_addr: SocketAddr,
    local_addr: SocketAddr,
    is_tls: bool,
    tls_sni: Option<String>,
    pipeline: Arc<ProxyPipeline>,
    mut drain_rx: watch::Receiver<bool>,
) {
    let client_xff = format_ip_header_value(client_addr.ip());
    let svc = service_fn(move |req: http::Request<Incoming>| {
        let pipeline = Arc::clone(&pipeline);
        let client_xff = client_xff.clone();
        let tls_sni = tls_sni.clone();
        async move {
            let protocol = if req.version() == http::Version::HTTP_2 {
                IngressProtocol::Http2
            } else {
                IngressProtocol::Http1
            };
            let conn_ctx = ConnContext {
                client_addr,
                local_addr,
                is_tls,
                tls_sni,
                protocol,
            };
            let (parts, body) = req.into_parts();
            let boxed = http::Request::from_parts(parts, BoxBody::incoming(body));
            Ok::<_, Infallible>(
                Box::pin(pipeline.handle_with_xff(boxed, &conn_ctx, client_xff.as_ref())).await,
            )
        }
    });
    let io = PrefixedIo {
        prefix,
        inner: stream,
    };
    let builder = auto::Builder::new(TokioExecutor::new());
    if is_tls {
        let (tracked, reclaim) = ReclaimableTlsIo::new(io);
        {
            let mut conn =
                std::pin::pin!(builder.serve_connection_with_upgrades(TokioIo::new(tracked), svc));
            tokio::select! {
                res = &mut conn => {
                    if let Err(err) = res {
                        tracing::debug!(error = %err, %client_addr, "fallback HTTPS connection ended");
                    }
                }
                changed = drain_rx.changed() => {
                    if changed.is_ok() && *drain_rx.borrow() {
                        conn.as_mut().graceful_shutdown();
                        let _ = conn.await;
                    }
                }
            }
        }
        finish_reclaimed_tls_shutdown(reclaim).await;
    } else {
        let mut conn =
            std::pin::pin!(builder.serve_connection_with_upgrades(TokioIo::new(io), svc));
        tokio::select! {
            res = &mut conn => {
                if let Err(err) = res {
                    tracing::debug!(error = %err, %client_addr, "fallback HTTP connection ended");
                }
            }
            changed = drain_rx.changed() => {
                if changed.is_ok() && *drain_rx.borrow() {
                    conn.as_mut().graceful_shutdown();
                    let _ = conn.await;
                }
            }
        }
    }
}

/// Validates and tracks chunked transfer-encoding boundaries in-place without copying payload.
struct RawChunkTracker {
    state: RawChunkState,
}

enum RawChunkState {
    SizeLine {
        acc: usize,
        saw_digit: bool,
        in_ext: bool,
        saw_cr: bool,
        line_len: usize,
    },
    Data {
        remaining: usize,
    },
    DataCr,
    DataLf,
    Trailers {
        at_line_start: bool,
        total_len: usize,
    },
    Done,
}

impl RawChunkTracker {
    const fn new() -> Self {
        Self {
            state: RawChunkState::SizeLine {
                acc: 0,
                saw_digit: false,
                in_ext: false,
                saw_cr: false,
                line_len: 0,
            },
        }
    }

    #[allow(clippy::too_many_lines)]
    fn consume(&mut self, buf: &[u8]) -> Result<(usize, u64, bool), ()> {
        let mut pos = 0usize;
        let mut data_bytes = 0u64;
        while pos < buf.len() {
            match self.state {
                RawChunkState::SizeLine {
                    ref mut acc,
                    ref mut saw_digit,
                    ref mut in_ext,
                    ref mut saw_cr,
                    ref mut line_len,
                } => {
                    let b = buf[pos];
                    pos += 1;
                    *line_len += 1;
                    if *line_len > MAX_HEADER_BYTES {
                        return Err(());
                    }
                    if b == b'\n' {
                        if !*saw_digit {
                            return Err(());
                        }
                        let sz = *acc;
                        self.state = if sz == 0 {
                            RawChunkState::Trailers {
                                at_line_start: true,
                                total_len: 0,
                            }
                        } else {
                            RawChunkState::Data { remaining: sz }
                        };
                    } else if b == b'\r' {
                        *saw_cr = true;
                    } else if *saw_cr {
                        return Err(());
                    } else if *in_ext {
                        // ignore chunk extensions
                    } else if b == b';' {
                        *in_ext = true;
                    } else if b == b' ' || b == b'\t' {
                        if *saw_digit {
                            *in_ext = true;
                        }
                    } else if let Some(d) = hex_digit(b) {
                        *acc = acc
                            .checked_mul(16)
                            .and_then(|v| v.checked_add(d))
                            .ok_or(())?;
                        *saw_digit = true;
                    } else {
                        return Err(());
                    }
                }
                RawChunkState::Data { ref mut remaining } => {
                    let avail = buf.len() - pos;
                    let take = (*remaining).min(avail);
                    pos += take;
                    *remaining -= take;
                    data_bytes = data_bytes.saturating_add(take as u64);
                    if *remaining == 0 {
                        self.state = RawChunkState::DataCr;
                    } else {
                        return Ok((pos, data_bytes, false));
                    }
                }
                RawChunkState::DataCr => {
                    let b = buf[pos];
                    pos += 1;
                    if b == b'\r' {
                        self.state = RawChunkState::DataLf;
                    } else if b == b'\n' {
                        self.state = RawChunkState::SizeLine {
                            acc: 0,
                            saw_digit: false,
                            in_ext: false,
                            saw_cr: false,
                            line_len: 0,
                        };
                    } else {
                        return Err(());
                    }
                }
                RawChunkState::DataLf => {
                    if buf[pos] != b'\n' {
                        return Err(());
                    }
                    pos += 1;
                    self.state = RawChunkState::SizeLine {
                        acc: 0,
                        saw_digit: false,
                        in_ext: false,
                        saw_cr: false,
                        line_len: 0,
                    };
                }
                RawChunkState::Trailers {
                    ref mut at_line_start,
                    ref mut total_len,
                } => {
                    let b = buf[pos];
                    pos += 1;
                    *total_len += 1;
                    if *total_len > MAX_TRAILER_BYTES {
                        return Err(());
                    }
                    if b == b'\n' {
                        if *at_line_start {
                            self.state = RawChunkState::Done;
                            return Ok((pos, data_bytes, true));
                        }
                        *at_line_start = true;
                    } else if b != b'\r' {
                        *at_line_start = false;
                    }
                }
                RawChunkState::Done => return Ok((pos, data_bytes, true)),
            }
        }
        Ok((pos, data_bytes, matches!(self.state, RawChunkState::Done)))
    }
}

#[inline]
const fn hex_digit(b: u8) -> Option<usize> {
    match b {
        b'0'..=b'9' => Some((b - b'0') as usize),
        b'a'..=b'f' => Some((b - b'a' + 10) as usize),
        b'A'..=b'F' => Some((b - b'A' + 10) as usize),
        _ => None,
    }
}

#[inline]
fn is_static_hop_by_hop(name: &[u8]) -> bool {
    match name.len() {
        2 => name.eq_ignore_ascii_case(b"te"),
        7 => name.eq_ignore_ascii_case(b"upgrade") || name.eq_ignore_ascii_case(b"trailer"),
        8 => name.eq_ignore_ascii_case(b"trailers"),
        10 => name.eq_ignore_ascii_case(b"connection") || name.eq_ignore_ascii_case(b"keep-alive"),
        17 => name.eq_ignore_ascii_case(b"transfer-encoding"),
        18 => name.eq_ignore_ascii_case(b"proxy-authenticate"),
        19 => name.eq_ignore_ascii_case(b"proxy-authorization"),
        _ => false,
    }
}

#[inline]
fn trim_ascii(mut s: &[u8]) -> &[u8] {
    while let Some(&first) = s.first() {
        if first == b' ' || first == b'\t' {
            s = &s[1..];
        } else {
            break;
        }
    }
    while let Some(&last) = s.last() {
        if last == b' ' || last == b'\t' {
            s = &s[..s.len() - 1];
        } else {
            break;
        }
    }
    s
}

fn split_origin_path_and_authority(raw_path: &[u8]) -> (&[u8], Option<&[u8]>) {
    if raw_path.starts_with(b"/") || raw_path == b"*" {
        return (raw_path, None);
    }
    let after_scheme = if raw_path.len() > 7 && raw_path[..7].eq_ignore_ascii_case(b"http://") {
        &raw_path[7..]
    } else if raw_path.len() > 8 && raw_path[..8].eq_ignore_ascii_case(b"https://") {
        &raw_path[8..]
    } else {
        return (raw_path, None);
    };
    let slash_pos = memchr::memchr(b'/', after_scheme);
    let q_pos = memchr::memchr(b'?', after_scheme);
    match (slash_pos, q_pos) {
        (Some(s), Some(q)) if q < s => (&after_scheme[q..], Some(&after_scheme[..q])),
        (Some(s), _) => (&after_scheme[s..], Some(&after_scheme[..s])),
        (None, Some(q)) => (&after_scheme[q..], Some(&after_scheme[..q])),
        (None, None) => (b"/", Some(after_scheme)),
    }
}

enum HostNorm {
    Inline(usize),
    Owned(String),
    Empty,
}

fn normalize_host_bytes(raw: &[u8], stack: &mut [u8; 256]) -> HostNorm {
    let trimmed = trim_ascii(raw);
    if trimmed.is_empty() {
        return HostNorm::Empty;
    }
    let host_part = if let Some(rest) = trimmed.strip_prefix(b"[") {
        match memchr::memchr(b']', rest) {
            Some(end) => &rest[..end],
            None => return HostNorm::Empty,
        }
    } else if let Some(colon) = memchr::memrchr(b':', trimmed)
        && trimmed[colon + 1..].iter().all(u8::is_ascii_digit)
    {
        &trimmed[..colon]
    } else {
        trimmed
    };
    let no_dot = host_part.strip_suffix(b".").unwrap_or(host_part);
    if no_dot.is_empty() {
        return HostNorm::Empty;
    }
    if no_dot.len() <= stack.len() {
        for (dst, &src) in stack.iter_mut().zip(no_dot.iter()) {
            *dst = src.to_ascii_lowercase();
        }
        HostNorm::Inline(no_dot.len())
    } else {
        HostNorm::Owned(String::from_utf8_lossy(no_dot).to_ascii_lowercase())
    }
}

#[inline]
fn method_from_bytes(raw: &[u8]) -> Method {
    match raw {
        b"GET" => Method::GET,
        b"POST" => Method::POST,
        b"HEAD" => Method::HEAD,
        b"PUT" => Method::PUT,
        b"DELETE" => Method::DELETE,
        b"OPTIONS" => Method::OPTIONS,
        b"PATCH" => Method::PATCH,
        other => Method::from_bytes(other).unwrap_or(Method::GET),
    }
}

#[inline]
fn map_upstream_error(err: &UpstreamError) -> StatusCode {
    match err {
        UpstreamError::NoHealthyEndpoints(_) | UpstreamError::PoolNotFound(_) => {
            StatusCode::SERVICE_UNAVAILABLE
        }
        UpstreamError::Timeout => StatusCode::GATEWAY_TIMEOUT,
        _ => StatusCode::BAD_GATEWAY,
    }
}

#[allow(clippy::too_many_arguments)]
fn emit_direct_telemetry(
    pipeline: &ProxyPipeline,
    site_id: &SiteId,
    client_addr: SocketAddr,
    method_bytes: &[u8],
    status: StatusCode,
    outcome: RequestOutcomeKind,
    bytes_in: u64,
    bytes_out: u64,
    start: Option<Instant>,
) {
    let Some(telemetry) = pipeline.telemetry() else {
        return;
    };
    let duration_us = start.map(|s| u64::try_from(s.elapsed().as_micros()).unwrap_or(u64::MAX));
    let method = method_from_bytes(method_bytes);
    telemetry.record_request_borrowed_sampled(
        site_id,
        client_addr.ip(),
        &method,
        IngressProtocol::Http1,
        status,
        None,
        false,
        outcome,
        bytes_in,
        bytes_out,
        duration_us,
    );
}

fn push_decimal_u64(buf: &mut BytesMut, mut v: u64) {
    if v == 0 {
        buf.extend_from_slice(b"0");
        return;
    }
    let mut tmp = [0u8; 20];
    let mut i = tmp.len();
    while v > 0 {
        i -= 1;
        tmp[i] = b'0' + u8::try_from(v % 10).unwrap_or(0);
        v /= 10;
    }
    buf.extend_from_slice(&tmp[i..]);
}

/// Writes a 1-second thread-local cached RFC 7231 `date: ...` header without allocating.
fn write_cached_http_date_header(out: &mut BytesMut) {
    thread_local! {
        static TL_DATE: RefCell<(u64, [u8; 37])> = const { RefCell::new((0, [0u8; 37])) };
    }
    let secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs();
    TL_DATE.with(|cell| {
        let mut guard = cell.borrow_mut();
        if guard.0 != secs {
            guard.0 = secs;
            format_http_date_header(secs, &mut guard.1);
        }
        out.extend_from_slice(&guard.1);
    });
}

fn format_http_date_header(unix_secs: u64, dst: &mut [u8; 37]) {
    const DAYS: [&[u8; 3]; 7] = [b"Thu", b"Fri", b"Sat", b"Sun", b"Mon", b"Tue", b"Wed"];
    const MONTHS: [&[u8; 3]; 12] = [
        b"Jan", b"Feb", b"Mar", b"Apr", b"May", b"Jun", b"Jul", b"Aug", b"Sep", b"Oct", b"Nov",
        b"Dec",
    ];
    let days = unix_secs / 86_400;
    let sod = unix_secs % 86_400;
    let hour = sod / 3_600;
    let min = (sod % 3_600) / 60;
    let sec = sod % 60;
    let wday = DAYS[usize::try_from(days % 7).unwrap_or(0)];

    // Howard Hinnant's civil_from_days algorithm (unsigned arithmetic for unix_secs >= 0).
    let z = days + 719_468;
    let era = z / 146_097;
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = if m <= 2 { y + 1 } else { y };
    let mon = MONTHS[usize::try_from(m.saturating_sub(1)).unwrap_or(0)];

    // "date: Mon, 01 Jan 2026 00:00:00 GMT\r\n" (37 bytes exact)
    dst[0..6].copy_from_slice(b"date: ");
    dst[6..9].copy_from_slice(wday);
    dst[9..11].copy_from_slice(b", ");
    write_2d(&mut dst[11..13], d);
    dst[13] = b' ';
    dst[14..17].copy_from_slice(mon);
    dst[17] = b' ';
    write_4d(&mut dst[18..22], year);
    dst[22] = b' ';
    write_2d(&mut dst[23..25], hour);
    dst[25] = b':';
    write_2d(&mut dst[26..28], min);
    dst[28] = b':';
    write_2d(&mut dst[29..31], sec);
    dst[31..37].copy_from_slice(b" GMT\r\n");
}

#[inline]
fn write_2d(dst: &mut [u8], v: u64) {
    dst[0] = b'0' + u8::try_from((v / 10) % 10).unwrap_or(0);
    dst[1] = b'0' + u8::try_from(v % 10).unwrap_or(0);
}

#[inline]
fn write_4d(dst: &mut [u8], v: u64) {
    dst[0] = b'0' + u8::try_from((v / 1_000) % 10).unwrap_or(0);
    dst[1] = b'0' + u8::try_from((v / 100) % 10).unwrap_or(0);
    dst[2] = b'0' + u8::try_from((v / 10) % 10).unwrap_or(0);
    dst[3] = b'0' + u8::try_from(v % 10).unwrap_or(0);
}

/// Internal fuzzing entrypoint validating zero-copy request classification spans and response
/// head parsing/filtering invariants without panics or out-of-bounds slicing.
#[doc(hidden)]
pub fn fuzz_direct_ingress_h1_parsers(req_bytes: &[u8], resp_bytes: &[u8]) {
    if let Ok(c) = parse_and_classify_request(req_bytes) {
        let check_span = |s: Span| {
            assert!(s.start <= s.end && s.end <= req_bytes.len());
        };
        check_span(c.method_span);
        check_span(c.origin_path_span);
        if let Some(s) = c.uri_auth_span {
            check_span(s);
        }
        if let Some(s) = c.host_span {
            check_span(s);
        }
        for hs in &c.header_spans[..c.span_count] {
            check_span(hs.name);
            check_span(hs.val);
        }
        assert!(!(c.is_chunked && c.content_length.is_some()));
    }

    if let Ok(Some((len, meta))) = parse_response_head_stream(resp_bytes) {
        assert!(len <= resp_bytes.len());
        let mut out = BytesMut::new();
        serialize_filtered_response_head(
            &mut out,
            &resp_bytes[..len],
            meta.has_date,
            false,
            meta.is_chunked,
        );
        serialize_filtered_response_head(
            &mut out,
            &resp_bytes[..len],
            meta.has_date,
            true,
            meta.is_chunked,
        );
    }
}
