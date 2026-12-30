//! QUIC/HTTP/3 endpoint binding, stream adaptation into [`ProxyPipeline`], and graceful drain.

use std::cell::RefCell;
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::task::{Context, Poll, Waker};
use std::time::{Duration, Instant};

use bytes::{Buf as _, Bytes};
use futures_util::StreamExt as _;
use futures_util::stream::FuturesUnordered;
use h3::error::Code;
use h3::server::RequestResolver;
use http::Request;
use http::header::{
    ACCEPT_RANGES, ALLOW, ALT_SVC, CONNECTION, CONTENT_ENCODING, CONTENT_LENGTH, CONTENT_RANGE,
    CONTENT_TYPE, HeaderMap, HeaderName, TRANSFER_ENCODING, UPGRADE, VARY,
};
use http_body_util::BodyExt as _;
use hyper::body::{Body, Frame};
use nozdormu_edge_proxy::{
    ConnContext, IngressProtocol, LocalFastOutcome, LocalFastResponse, ModuleResponse,
    ProxyPipeline, ServerDrainConfig, fast_content_length_header_value,
};
use nozdormu_edge_tls::TlsIngressState;
use nozdormu_edge_upstream::{BoxBody, UpstreamError, empty_body};
use parking_lot::Mutex;
use tokio::sync::{Notify, watch};

use crate::congestion::H3TransportOptions;
use crate::error::H3Error;
use crate::tls::{build_quic_server_config_with_options, build_quic_server_config_with_router};

const KEEP_ALIVE_HEADER: HeaderName = HeaderName::from_static("keep-alive");
const PROXY_CONNECTION_HEADER: HeaderName = HeaderName::from_static("proxy-connection");

/// Binds a `quinn::Endpoint` over a pre-configured non-blocking UDP socket using `tls_state`
/// with PQC-prioritized key exchange (`pqc_strict = false`).
///
/// # Errors
///
/// Returns [`H3Error`] if socket inspection, QUIC TLS configuration, or endpoint creation fails.
pub fn bind_h3_endpoint(
    socket: std::net::UdpSocket,
    tls_state: &TlsIngressState,
) -> Result<quinn::Endpoint, H3Error> {
    bind_h3_endpoint_with_pqc(socket, tls_state, false)
}

/// Binds a `quinn::Endpoint` over a pre-configured non-blocking UDP socket using `tls_state`
/// and an explicit `pqc_strict` policy.
///
/// # Errors
///
/// Returns [`H3Error`] if socket inspection, QUIC TLS configuration, or endpoint creation fails.
pub fn bind_h3_endpoint_with_pqc(
    socket: std::net::UdpSocket,
    tls_state: &TlsIngressState,
    pqc_strict: bool,
) -> Result<quinn::Endpoint, H3Error> {
    bind_h3_endpoint_with_options(socket, tls_state, pqc_strict, H3TransportOptions::default())
}

/// Binds a `quinn::Endpoint` over a pre-configured non-blocking UDP socket using `tls_state`,
/// explicit `pqc_strict` policy, and [`H3TransportOptions`].
///
/// # Errors
///
/// Returns [`H3Error`] if socket inspection, QUIC TLS configuration, or endpoint creation fails.
pub fn bind_h3_endpoint_with_options(
    socket: std::net::UdpSocket,
    tls_state: &TlsIngressState,
    pqc_strict: bool,
    options: H3TransportOptions,
) -> Result<quinn::Endpoint, H3Error> {
    let local_ip = socket.local_addr().ok().map(|addr| addr.ip());
    let server_config =
        build_quic_server_config_with_options(tls_state, local_ip, pqc_strict, options)?;
    let endpoint = quinn::Endpoint::new(
        quinn::EndpointConfig::default(),
        Some(server_config),
        socket,
        Arc::new(quinn::TokioRuntime),
    )?;
    Ok(endpoint)
}

/// Binds a `quinn::Endpoint` over a pre-configured non-blocking UDP socket using a
/// listener-scoped [`nozdormu_edge_tls::SniCertRouter`] and optional explicit ALPN list.
///
/// # Errors
///
/// Returns [`H3Error`] if socket inspection, QUIC TLS configuration, or endpoint creation fails.
pub fn bind_h3_endpoint_with_router(
    socket: std::net::UdpSocket,
    router: Arc<nozdormu_edge_tls::SniCertRouter>,
    pqc_strict: bool,
    options: H3TransportOptions,
    alpn_protocols: &[String],
) -> Result<quinn::Endpoint, H3Error> {
    let local_ip = socket.local_addr().ok().map(|addr| addr.ip());
    let server_config = build_quic_server_config_with_router(
        router,
        local_ip,
        pqc_strict,
        options,
        alpn_protocols,
    )?;
    let endpoint = quinn::Endpoint::new(
        quinn::EndpointConfig::default(),
        Some(server_config),
        socket,
        Arc::new(quinn::TokioRuntime),
    )?;
    Ok(endpoint)
}

/// Serves HTTP/3 traffic on `endpoint` into `pipeline` until `shutdown` becomes `true`, then
/// sends GOAWAY, waits for requests, closes the endpoint and waits for post-close idle.
pub async fn serve_h3_endpoint(
    endpoint: quinn::Endpoint,
    pipeline: Arc<ProxyPipeline>,
    shutdown: watch::Receiver<bool>,
    drain: ServerDrainConfig,
) {
    serve_with_outcome(endpoint, pipeline, shutdown, drain).await;
}

pub(super) async fn serve_with_outcome(
    endpoint: quinn::Endpoint,
    pipeline: Arc<ProxyPipeline>,
    mut shutdown: watch::Receiver<bool>,
    drain: ServerDrainConfig,
) -> DrainOutcome {
    let local_addr = endpoint
        .local_addr()
        .unwrap_or_else(|_| SocketAddr::from(([0, 0, 0, 0], 0)));
    let active_requests = Arc::new(AtomicUsize::new(0));
    let drain_notify = Arc::new(Notify::new());

    loop {
        if *shutdown.borrow() {
            break;
        }
        tokio::select! {
            incoming_opt = endpoint.accept() => {
                let Some(incoming) = incoming_opt else {
                    break;
                };
                let pipeline = Arc::clone(&pipeline);
                let shutdown_rx = shutdown.clone();
                let active_requests = Arc::clone(&active_requests);
                let drain_notify = Arc::clone(&drain_notify);
                tokio::spawn(async move {
                    serve_quic_connection(
                        incoming,
                        local_addr,
                        pipeline,
                        shutdown_rx,
                        active_requests,
                        drain_notify,
                    )
                    .await;
                });
            }
            changed = shutdown.changed() => {
                if changed.is_err() || *shutdown.borrow() {
                    break;
                }
            }
        }
    }

    // Refuse any new QUIC handshakes while draining in-flight HTTP/3 requests.
    endpoint.set_server_config(None);

    let outcome = drain_endpoint(
        &active_requests,
        &drain_notify,
        drain.drain_timeout,
        || endpoint.open_connections(),
        || {
            endpoint.close(quinn::VarInt::from_u32(0), b"graceful shutdown");
            endpoint.wait_idle()
        },
    )
    .await;
    if outcome.idle_after_close == IdleAfterClose::TimedOut {
        tracing::warn!(
            timeout_secs = drain.drain_timeout.as_secs_f64(),
            "HTTP/3 endpoint idle drain timed out"
        );
    }
    tracing::info!(
        %local_addr,
        request_wait = ?outcome.request_wait,
        active_requests_before_close = outcome.active_requests_before_close,
        open_connections_before_close = outcome.open_connections_before_close,
        idle_after_close = ?outcome.idle_after_close,
        natural_retirement = "unknown",
        "HTTP/3 endpoint close outcome"
    );
    outcome
}

#[derive(Debug, PartialEq, Eq)]
enum RequestWait {
    ObservedZero,
    TimedOut,
}

#[derive(Debug, PartialEq, Eq)]
enum IdleAfterClose {
    Idle,
    TimedOut,
}

// The two pre-close samples are not atomic. Neither they nor post-close idle
// establish why any connection ended.
pub(super) struct DrainOutcome {
    request_wait: RequestWait,
    active_requests_before_close: usize,
    open_connections_before_close: usize,
    idle_after_close: IdleAfterClose,
}

impl DrainOutcome {
    pub(super) fn was_idle_before_close(&self) -> bool {
        self.request_wait == RequestWait::ObservedZero
            && self.active_requests_before_close == 0
            && self.open_connections_before_close == 0
            && self.idle_after_close == IdleAfterClose::Idle
    }
}

async fn drain_endpoint<F: Future<Output = ()>>(
    active_requests: &AtomicUsize,
    drain_notify: &Notify,
    timeout: Duration,
    open_connections: impl FnOnce() -> usize,
    close_and_wait_idle: impl FnOnce() -> F,
) -> DrainOutcome {
    let drain_start = Instant::now();
    let request_wait = wait_for_active_requests(active_requests, drain_notify, timeout).await;
    let active_requests_before_close = active_requests.load(Ordering::Acquire);
    let open_connections_before_close = open_connections();
    let wait_idle = close_and_wait_idle();
    let remaining = timeout
        .saturating_sub(drain_start.elapsed())
        .max(Duration::from_millis(250));
    let idle_after_close = match tokio::time::timeout(remaining, wait_idle).await {
        Ok(()) => IdleAfterClose::Idle,
        Err(_) => IdleAfterClose::TimedOut,
    };
    DrainOutcome {
        request_wait,
        active_requests_before_close,
        open_connections_before_close,
        idle_after_close,
    }
}

async fn wait_for_active_requests(
    active_requests: &AtomicUsize,
    drain_notify: &Notify,
    timeout: Duration,
) -> RequestWait {
    let deadline = tokio::time::sleep(timeout);
    tokio::pin!(deadline);

    loop {
        let notified = drain_notify.notified();
        if active_requests.load(Ordering::Acquire) == 0 {
            return RequestWait::ObservedZero;
        }
        tokio::select! {
            () = notified => {}
            () = &mut deadline => {
                tracing::warn!(
                    remaining_requests = active_requests.load(Ordering::Acquire),
                    "HTTP/3 in-flight request drain timed out"
                );
                return RequestWait::TimedOut;
            }
        }
    }
}

#[inline]
fn is_shutdown_pending(rx: &mut watch::Receiver<bool>) -> bool {
    match rx.has_changed() {
        Ok(false) => false,
        Ok(true) => *rx.borrow_and_update(),
        Err(_) => true,
    }
}

async fn wait_for_shutdown(mut rx: watch::Receiver<bool>) {
    loop {
        if rx.changed().await.is_err() || *rx.borrow_and_update() {
            break;
        }
    }
}

async fn serve_quic_connection(
    incoming: quinn::Incoming,
    local_addr: SocketAddr,
    pipeline: Arc<ProxyPipeline>,
    mut shutdown: watch::Receiver<bool>,
    active_requests: Arc<AtomicUsize>,
    drain_notify: Arc<Notify>,
) {
    let _conn_guard = ConnGuard::new(Arc::clone(&pipeline));
    let conn = match incoming.await {
        Ok(conn) => conn,
        Err(err) => {
            tracing::debug!(error = %err, "QUIC handshake failed");
            return;
        }
    };

    let client_addr = conn.remote_address();
    let tls_sni = conn
        .handshake_data()
        .and_then(|any| any.downcast::<quinn::crypto::rustls::HandshakeData>().ok())
        .and_then(|hs| hs.server_name);

    let conn_ctx = ConnContext {
        client_addr,
        local_addr,
        is_tls: true,
        tls_sni,
        protocol: IngressProtocol::Http3,
    };

    #[cfg(all(unix, feature = "experimental-generation"))]
    let peer = conn.clone();
    let mut h3_conn = match h3::server::Connection::new(h3_quinn::Connection::new(conn)).await {
        Ok(conn) => conn,
        Err(err) => {
            tracing::debug!(error = %err, %client_addr, "HTTP/3 connection setup failed");
            return;
        }
    };

    let mut goaway_sent = *shutdown.borrow_and_update();
    if goaway_sent && let Err(err) = h3_conn.shutdown(0).await {
        tracing::debug!(error = %err, %client_addr, "HTTP/3 initial GOAWAY failed");
        return;
    }
    let mut shutdown_probe = shutdown.clone();
    let shutdown_fut = wait_for_shutdown(shutdown);
    tokio::pin!(shutdown_fut);

    // Hold a single RequestGuard per active QUIC connection while streams run instead of
    // touching global atomic counters + spawning a Tokio task per HTTP/3 request stream.
    let mut in_flight = FuturesUnordered::new();
    let mut conn_req_guard: Option<RequestGuard> = None;

    loop {
        if !goaway_sent && is_shutdown_pending(&mut shutdown_probe) {
            goaway_sent = true;
            if let Err(err) = h3_conn.shutdown(0).await {
                tracing::debug!(error = %err, %client_addr, "HTTP/3 GOAWAY failed");
                break;
            }
        }
        tokio::select! {
            biased;
            Some(()) = in_flight.next(), if !in_flight.is_empty() => {
                if in_flight.is_empty() {
                    conn_req_guard = None;
                }
            }
            accepted = h3_conn.accept() => {
                match accepted {
                    Ok(Some(resolver)) => {
                        if conn_req_guard.is_none() {
                            active_requests.fetch_add(1, Ordering::AcqRel);
                            conn_req_guard = Some(RequestGuard::new(
                                Arc::clone(&active_requests),
                                Arc::clone(&drain_notify),
                            ));
                        }
                        // Snapshot Quinn's current path for this request only. Existing
                        // streams retain the context they entered the pipeline with.
                        #[cfg(all(unix, feature = "experimental-generation"))]
                        let req_ctx = ConnContext { client_addr: peer.remote_address(), ..conn_ctx.clone() };
                        #[cfg(not(all(unix, feature = "experimental-generation")))]
                        let req_ctx = &conn_ctx;
                        #[cfg(all(unix, feature = "experimental-generation"))]
                        in_flight.push(handle_h3_request_owned(resolver, &pipeline, req_ctx));
                        #[cfg(not(all(unix, feature = "experimental-generation")))]
                        in_flight.push(handle_h3_request(resolver, &pipeline, req_ctx));
                    }
                    Ok(None) => break,
                    Err(err) => {
                        tracing::debug!(error = %err, %client_addr, "HTTP/3 connection ended");
                        break;
                    }
                }
            }
            () = &mut shutdown_fut, if !goaway_sent => {
                goaway_sent = true;
                if let Err(err) = h3_conn.shutdown(0).await {
                    tracing::debug!(error = %err, %client_addr, "HTTP/3 GOAWAY failed");
                    break;
                }
            }
        }
    }

    while in_flight.next().await.is_some() {}
    drop(conn_req_guard);
}

#[cfg(all(unix, feature = "experimental-generation"))]
async fn handle_h3_request_owned(
    resolver: RequestResolver<h3_quinn::Connection, Bytes>,
    pipeline: &ProxyPipeline,
    conn_ctx: ConnContext,
) {
    handle_h3_request(resolver, pipeline, &conn_ctx).await;
}

fn build_h3_local_fast_head(fast: &LocalFastResponse) -> http::Response<()> {
    let mut head = http::Response::new(());
    *head.status_mut() = fast.status;
    let headers = head.headers_mut();
    if let Some(ref ct) = fast.content_type {
        headers.insert(CONTENT_TYPE, ct.clone());
    }
    if !fast.omit_content_length {
        headers.insert(
            CONTENT_LENGTH,
            fast_content_length_header_value(fast.content_length),
        );
    }
    if fast.accept_ranges {
        headers.insert(ACCEPT_RANGES, http::HeaderValue::from_static("bytes"));
    }
    if let Some(enc) = fast.content_encoding {
        headers.insert(CONTENT_ENCODING, http::HeaderValue::from_static(enc));
    }
    if fast.vary_accept_encoding {
        headers.insert(VARY, http::HeaderValue::from_static("Accept-Encoding"));
    }
    if let Some(ref cr) = fast.content_range {
        headers.insert(CONTENT_RANGE, cr.clone());
    }
    if let Some(allow) = fast.allow {
        headers.insert(ALLOW, http::HeaderValue::from_static(allow));
    }
    for (name, val) in &fast.extra_headers {
        headers.append(name.clone(), val.clone());
    }
    if let Some(ref alt) = fast.alt_svc {
        headers.insert(ALT_SVC, alt.clone());
    }
    head
}

#[allow(clippy::too_many_lines)]
async fn handle_h3_request(
    resolver: RequestResolver<h3_quinn::Connection, Bytes>,
    pipeline: &ProxyPipeline,
    conn_ctx: &ConnContext,
) {
    let (req_head, req_stream) = match resolver.resolve_request().await {
        Ok(pair) => pair,
        Err(err) => {
            tracing::debug!(error = %err, "failed to resolve HTTP/3 request headers");
            return;
        }
    };

    let (mut send_stream, mut recv_stream) = req_stream.split();
    let (parts, ()) = req_head.into_parts();
    if let Err(code) = validate_h3_request_headers(&parts) {
        recv_stream.stop_sending(code);
        send_stream.stop_stream(code);
        return;
    }

    // For requests with no declared non-zero Content-Length (virtually all GET/HEAD requests),
    // poll the QUIC receive stream once non-blockingly. When FIN arrived with HEADERS, passing
    // straight into `try_handle_local_fast` avoids boxing `H3RecvBody`, `BoxBody`, and triggering
    // `STOP_SENDING(0)` when an early/static handler drops the request body without polling it.
    let has_nonzero_cl = parts
        .headers
        .get(CONTENT_LENGTH)
        .and_then(|v| v.to_str().ok())
        .is_some_and(|s| s.trim() != "0");

    let mut unconsumed_stash: Option<RecvStreamStash> = None;

    let body: BoxBody = if has_nonzero_cl {
        BoxBody::boxed(H3RecvBody::new(recv_stream, None, None))
    } else {
        let first_poll = {
            let mut cx = Context::from_waker(Waker::noop());
            recv_stream.poll_recv_data(&mut cx)
        };
        match first_poll {
            Poll::Ready(Ok(Some(mut buf))) => {
                let n = buf.remaining();
                let first = (n > 0).then(|| buf.copy_to_bytes(n));
                BoxBody::boxed(H3RecvBody::new(recv_stream, first, None))
            }
            Poll::Ready(Ok(None) | Err(_)) => {
                let fast_outcome = {
                    thread_local! {
                        static TL_H3_MOD_RESP: RefCell<ModuleResponse> =
                            RefCell::new(ModuleResponse::new());
                    }
                    TL_H3_MOD_RESP.with(|cell| {
                        if let Ok(mut mod_resp) = cell.try_borrow_mut() {
                            pipeline.try_handle_local_fast(
                                &parts.method,
                                &parts.uri,
                                &parts.headers,
                                true,
                                conn_ctx,
                                &mut mod_resp,
                            )
                        } else {
                            let mut mod_resp = ModuleResponse::new();
                            pipeline.try_handle_local_fast(
                                &parts.method,
                                &parts.uri,
                                &parts.headers,
                                true,
                                conn_ctx,
                                &mut mod_resp,
                            )
                        }
                    })
                };
                match fast_outcome {
                    LocalFastOutcome::Handled(fast) => {
                        let head = build_h3_local_fast_head(&fast);
                        if send_stream.send_response(head).await.is_err() {
                            return;
                        }
                        if !fast.body.is_empty() && send_stream.send_data(fast.body).await.is_err()
                        {
                            return;
                        }
                        let _ = send_stream.finish().await;
                        return;
                    }
                    LocalFastOutcome::Misdirected => {
                        let mut head = http::Response::new(());
                        *head.status_mut() = http::StatusCode::MISDIRECTED_REQUEST;
                        head.headers_mut().insert(
                            CONTENT_TYPE,
                            http::HeaderValue::from_static("text/plain; charset=utf-8"),
                        );
                        head.headers_mut()
                            .insert(CONTENT_LENGTH, http::HeaderValue::from_static("19"));
                        if send_stream.send_response(head).await.is_ok() {
                            let _ = send_stream
                                .send_data(Bytes::from_static(b"misdirected request"))
                                .await;
                            let _ = send_stream.finish().await;
                        }
                        return;
                    }
                    LocalFastOutcome::NotFound => {
                        let mut head = http::Response::new(());
                        *head.status_mut() = http::StatusCode::NOT_FOUND;
                        head.headers_mut().insert(
                            CONTENT_TYPE,
                            http::HeaderValue::from_static("text/plain; charset=utf-8"),
                        );
                        head.headers_mut()
                            .insert(CONTENT_LENGTH, http::HeaderValue::from_static("17"));
                        if send_stream.send_response(head).await.is_ok() {
                            let _ = send_stream
                                .send_data(Bytes::from_static(b"no matching route"))
                                .await;
                            let _ = send_stream.finish().await;
                        }
                        return;
                    }
                    LocalFastOutcome::DataPlaneNotReady | LocalFastOutcome::NeedsFullPipeline => {
                        empty_body()
                    }
                }
            }
            Poll::Pending => {
                let stash = Arc::new(Mutex::new(None));
                unconsumed_stash = Some(Arc::clone(&stash));
                BoxBody::boxed(H3RecvBody::new(recv_stream, None, Some(stash)))
            }
        }
    };
    let req = Request::from_parts(parts, body);

    let resp = Box::pin(pipeline.handle(req, conn_ctx)).await;
    let (mut resp_parts, mut resp_body) = resp.into_parts();
    strip_h3_forbidden_headers(&mut resp_parts.headers);

    let mut head = http::Response::new(());
    *head.status_mut() = resp_parts.status;
    *head.headers_mut() = resp_parts.headers;

    if let Err(err) = send_stream.send_response(head).await {
        tracing::debug!(error = %err, "failed to send HTTP/3 response headers");
        return;
    }

    while let Some(frame_res) = resp_body.frame().await {
        match frame_res {
            Ok(frame) => {
                if let Ok(data) = frame.into_data()
                    && !data.is_empty()
                    && let Err(err) = send_stream.send_data(data).await
                {
                    tracing::debug!(error = %err, "failed to send HTTP/3 response chunk");
                    return;
                }
            }
            Err(err) => {
                tracing::debug!(error = %err, "upstream/pipeline body error on HTTP/3 stream");
                send_stream.stop_stream(Code::H3_INTERNAL_ERROR);
                return;
            }
        }
    }

    if let Err(err) = send_stream.finish().await {
        tracing::debug!(error = %err, "failed to finish HTTP/3 response stream");
    }

    // If a bodyless request's FIN arrived slightly after HEADERS and the handler dropped the body
    // without polling it, briefly check for FIN so Quinn does not send `STOP_SENDING(0)` on drop.
    let leftover = unconsumed_stash.and_then(|stash| stash.lock().take());
    if let Some(mut stream) = leftover {
        let _ = tokio::time::timeout(Duration::from_millis(20), async {
            let _ = stream.recv_data().await;
        })
        .await;
    }
}

/// Validates incoming HTTP/3 request headers per RFC 9114 §4.2 / §4.3.
fn validate_h3_request_headers(parts: &http::request::Parts) -> Result<(), Code> {
    let headers = &parts.headers;
    for forbidden in [
        &CONNECTION,
        &KEEP_ALIVE_HEADER,
        &PROXY_CONNECTION_HEADER,
        &TRANSFER_ENCODING,
        &UPGRADE,
    ] {
        if headers.contains_key(forbidden) {
            return Err(Code::H3_MESSAGE_ERROR);
        }
    }
    for te_val in headers.get_all(http::header::TE) {
        let Ok(s) = te_val.to_str() else {
            return Err(Code::H3_MESSAGE_ERROR);
        };
        for tok in s.split(',') {
            if tok.trim() != "trailers" {
                return Err(Code::H3_MESSAGE_ERROR);
            }
        }
    }
    let mut host_iter = headers.get_all(http::header::HOST).iter();
    if let Some(host_val) = host_iter.next() {
        if host_iter.next().is_some() {
            return Err(Code::H3_MESSAGE_ERROR);
        }
        let Ok(host_str) = host_val.to_str() else {
            return Err(Code::H3_MESSAGE_ERROR);
        };
        if host_str.is_empty() {
            return Err(Code::H3_MESSAGE_ERROR);
        }
        if let Some(auth) = parts.uri.authority()
            && !auth.as_str().eq_ignore_ascii_case(host_str)
        {
            return Err(Code::H3_MESSAGE_ERROR);
        }
    }
    Ok(())
}

fn strip_h3_forbidden_headers(headers: &mut HeaderMap) {
    headers.remove(CONNECTION);
    headers.remove(KEEP_ALIVE_HEADER);
    headers.remove(PROXY_CONNECTION_HEADER);
    headers.remove(TRANSFER_ENCODING);
    headers.remove(UPGRADE);
}

type RecvStreamStash = Arc<Mutex<Option<h3::server::RequestStream<h3_quinn::RecvStream, Bytes>>>>;

struct H3RecvBody {
    stream: Mutex<Option<h3::server::RequestStream<h3_quinn::RecvStream, Bytes>>>,
    first_chunk: Option<Bytes>,
    stash: Option<RecvStreamStash>,
    ended: bool,
}

impl H3RecvBody {
    fn new(
        stream: h3::server::RequestStream<h3_quinn::RecvStream, Bytes>,
        first_chunk: Option<Bytes>,
        stash: Option<RecvStreamStash>,
    ) -> Self {
        Self {
            stream: Mutex::new(Some(stream)),
            first_chunk,
            stash,
            ended: false,
        }
    }
}

impl Drop for H3RecvBody {
    fn drop(&mut self) {
        if !self.ended
            && let Some(ref stash) = self.stash
            && let Some(stream) = self.stream.get_mut().take()
        {
            *stash.lock() = Some(stream);
        }
    }
}

impl Body for H3RecvBody {
    type Data = Bytes;
    type Error = UpstreamError;

    fn poll_frame(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Self::Data>, Self::Error>>> {
        let this = self.get_mut();
        if let Some(chunk) = this.first_chunk.take() {
            return Poll::Ready(Some(Ok(Frame::data(chunk))));
        }
        if this.ended {
            return Poll::Ready(None);
        }

        let Some(stream) = this.stream.get_mut().as_mut() else {
            this.ended = true;
            return Poll::Ready(None);
        };
        loop {
            match stream.poll_recv_data(cx) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Ok(Some(mut buf))) => {
                    let remaining = buf.remaining();
                    if remaining == 0 {
                        continue;
                    }
                    let bytes = buf.copy_to_bytes(remaining);
                    return Poll::Ready(Some(Ok(Frame::data(bytes))));
                }
                Poll::Ready(Ok(None)) => {
                    this.ended = true;
                    return Poll::Ready(None);
                }
                Poll::Ready(Err(err)) => {
                    this.ended = true;
                    return Poll::Ready(Some(Err(UpstreamError::Connect(std::io::Error::other(
                        err.to_string(),
                    )))));
                }
            }
        }
    }
}

struct ConnGuard {
    pipeline: Arc<ProxyPipeline>,
}

impl ConnGuard {
    fn new(pipeline: Arc<ProxyPipeline>) -> Self {
        pipeline.connection_opened();
        Self { pipeline }
    }
}

impl Drop for ConnGuard {
    fn drop(&mut self) {
        self.pipeline.connection_closed();
    }
}

struct RequestGuard {
    active_requests: Arc<AtomicUsize>,
    drain_notify: Arc<Notify>,
}

impl RequestGuard {
    fn new(active_requests: Arc<AtomicUsize>, drain_notify: Arc<Notify>) -> Self {
        Self {
            active_requests,
            drain_notify,
        }
    }
}

impl Drop for RequestGuard {
    fn drop(&mut self) {
        if self.active_requests.fetch_sub(1, Ordering::AcqRel) == 1 {
            self.drain_notify.notify_waiters();
        }
    }
}

#[cfg(test)]
mod drain_tests {
    use std::cell::Cell;
    use std::future::{pending, ready};

    use super::*;

    #[tokio::test]
    async fn post_close_idle_preserves_request_timeout_and_pre_close_counts() {
        let active = Arc::new(AtomicUsize::new(1));
        let notify = Arc::new(Notify::new());
        let guard = RequestGuard::new(active.clone(), notify.clone());
        let connections = Cell::new(1);
        let outcome = drain_endpoint(
            &active,
            &notify,
            Duration::ZERO,
            || connections.get(),
            || {
                drop(guard);
                connections.set(0);
                ready(())
            },
        )
        .await;
        assert_eq!(outcome.request_wait, RequestWait::TimedOut);
        assert_eq!(outcome.active_requests_before_close, 1);
        assert_eq!(outcome.open_connections_before_close, 1);
        assert_eq!(outcome.idle_after_close, IdleAfterClose::Idle);
    }

    #[tokio::test]
    async fn request_finishes_before_close() {
        let active = Arc::new(AtomicUsize::new(1));
        let notify = Arc::new(Notify::new());
        let guard = RequestGuard::new(active.clone(), notify.clone());
        let connections = Cell::new(1);
        let drain = drain_endpoint(
            &active,
            &notify,
            Duration::from_secs(5),
            || connections.get(),
            || {
                assert_eq!(active.load(Ordering::Acquire), 0);
                ready(())
            },
        );
        let (outcome, ()) = tokio::join!(biased; drain, async {
            drop(guard);
            connections.set(0);
        });
        assert_eq!(outcome.request_wait, RequestWait::ObservedZero);
        assert_eq!(outcome.active_requests_before_close, 0);
        assert_eq!(outcome.open_connections_before_close, 0);
        assert_eq!(outcome.idle_after_close, IdleAfterClose::Idle);
    }

    #[tokio::test]
    async fn zero_requests_does_not_imply_idle() {
        let outcome = drain_endpoint(
            &AtomicUsize::new(0),
            &Notify::new(),
            Duration::ZERO,
            || 1,
            pending,
        )
        .await;
        assert_eq!(outcome.request_wait, RequestWait::ObservedZero);
        assert_eq!(outcome.active_requests_before_close, 0);
        assert_eq!(outcome.open_connections_before_close, 1);
        assert_eq!(outcome.idle_after_close, IdleAfterClose::TimedOut);
    }
}
