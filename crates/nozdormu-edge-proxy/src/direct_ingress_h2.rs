//! Direct zero-`hyper::Service` inline HTTP/2 ingress engine backed by `h2` with 64 KiB
//! userspace TLS record staging, zero per-stream task spawns for local `Static` and bodyless
//! `Module` routes, and lossless `ProxyPipeline` fallback for upstream/streaming routes.

use std::cell::Cell;
use std::io::{self, IoSlice};
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::Duration;

use bytes::{Buf as _, Bytes, BytesMut};
use futures_util::StreamExt as _;
use futures_util::stream::FuturesUnordered;
use h2::Reason;
use h2::server::SendResponse;
use http::header::{
    ACCEPT_RANGES, ALLOW, ALT_SVC, CONNECTION, CONTENT_ENCODING, CONTENT_LENGTH, CONTENT_RANGE,
    CONTENT_TYPE, DATE, HOST, HeaderMap, HeaderName, HeaderValue, TRANSFER_ENCODING, UPGRADE, VARY,
};
use http::{Request, Response, StatusCode};
use http_body_util::BodyExt as _;
use hyper::body::{Body, Frame};
use nozdormu_edge_upstream::{BoxBody, IngressTransportTuning, UpstreamError};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::sync::watch;

use crate::headers::{fast_content_length_header_value, format_ip_header_value};
use crate::module::ModuleResponse;
use crate::pipeline::{
    ConnContext, IngressProtocol, LocalFastOutcome, LocalFastResponse, ProxyPipeline,
    cached_http_date_header_value,
};
use crate::server::{ReclaimableTlsIo, finish_reclaimed_tls_shutdown};

const H2_MAX_CONCURRENT_STREAMS: u32 = 256;
const H2_MAX_HEADER_LIST_SIZE: u32 = 64 * 1024;
const H2_MAX_SEND_BUF_SIZE: usize = 1024 * 1024;
const H2_MAX_LOCAL_ERROR_RESET_STREAMS: usize = 128;
const H2_ACCEPT_BATCH_MAX: usize = 128;
const TLS_STAGE_CAP: usize = 64 * 1024;
const TLS_STAGE_FLUSH_AT: usize = 32 * 1024;

thread_local! {
    static TL_H2_BATCH_DRAIN: Cell<bool> = const { Cell::new(false) };
}

struct H2BatchDrainGuard;

impl H2BatchDrainGuard {
    #[inline]
    fn enter() -> Self {
        TL_H2_BATCH_DRAIN.with(|flag| flag.set(true));
        Self
    }
}

impl Drop for H2BatchDrainGuard {
    #[inline]
    fn drop(&mut self) {
        TL_H2_BATCH_DRAIN.with(|flag| flag.set(false));
    }
}

const KEEP_ALIVE_HEADER: HeaderName = HeaderName::from_static("keep-alive");
const PROXY_CONNECTION_HEADER: HeaderName = HeaderName::from_static("proxy-connection");

/// Userspace 64 KiB write staging wrapper coalescing multiple small HTTP/2 frames into full
/// TLS 1.3 records while skipping redundant `poll_flush` calls when already drained.
pub(crate) struct BufferedWriteIo<S> {
    inner: S,
    buf: BytesMut,
    dirty: bool,
    saw_read_pending: bool,
}

impl<S> BufferedWriteIo<S> {
    fn new(inner: S) -> Self {
        Self {
            inner,
            buf: BytesMut::with_capacity(TLS_STAGE_CAP),
            dirty: false,
            saw_read_pending: false,
        }
    }

    fn poll_flush_buf(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>>
    where
        S: AsyncWrite + Unpin,
    {
        let this = self.get_mut();
        while !this.buf.is_empty() {
            let n = match Pin::new(&mut this.inner).poll_write(cx, &this.buf) {
                Poll::Ready(Ok(n)) => n,
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Pending => return Poll::Pending,
            };
            if n == 0 {
                return Poll::Ready(Err(io::Error::new(
                    io::ErrorKind::WriteZero,
                    "failed to flush staged TLS write buffer",
                )));
            }
            this.buf.advance(n);
            this.dirty = true;
        }
        Poll::Ready(Ok(()))
    }
}

impl<S: AsyncRead + Unpin> AsyncRead for BufferedWriteIo<S> {
    #[inline]
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if TL_H2_BATCH_DRAIN.with(Cell::get) {
            if self.saw_read_pending {
                return Poll::Pending;
            }
        } else {
            self.saw_read_pending = false;
        }
        let poll = Pin::new(&mut self.inner).poll_read(cx, buf);
        if poll.is_pending() {
            self.saw_read_pending = true;
        }
        poll
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for BufferedWriteIo<S> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        src: &[u8],
    ) -> Poll<io::Result<usize>> {
        if self.buf.len() + src.len() <= TLS_STAGE_CAP {
            self.buf.extend_from_slice(src);
            if self.buf.len() >= TLS_STAGE_FLUSH_AT {
                let _ = self.as_mut().poll_flush_buf(cx);
            }
            return Poll::Ready(Ok(src.len()));
        }
        match self.as_mut().poll_flush_buf(cx) {
            Poll::Ready(Ok(())) => {}
            Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
            Poll::Pending => return Poll::Pending,
        }
        if src.len() >= TLS_STAGE_FLUSH_AT {
            let poll = Pin::new(&mut self.inner).poll_write(cx, src);
            if let Poll::Ready(Ok(n)) = poll
                && n > 0
            {
                self.dirty = true;
            }
            return poll;
        }
        self.buf.extend_from_slice(src);
        Poll::Ready(Ok(src.len()))
    }

    fn poll_write_vectored(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bufs: &[IoSlice<'_>],
    ) -> Poll<io::Result<usize>> {
        let total: usize = bufs.iter().map(|b| b.len()).sum();
        if self.buf.len() + total <= TLS_STAGE_CAP {
            for b in bufs {
                self.buf.extend_from_slice(b);
            }
            if self.buf.len() >= TLS_STAGE_FLUSH_AT {
                let _ = self.as_mut().poll_flush_buf(cx);
            }
            return Poll::Ready(Ok(total));
        }
        match self.as_mut().poll_flush_buf(cx) {
            Poll::Ready(Ok(())) => {}
            Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
            Poll::Pending => return Poll::Pending,
        }
        let poll = Pin::new(&mut self.inner).poll_write_vectored(cx, bufs);
        if let Poll::Ready(Ok(n)) = poll
            && n > 0
        {
            self.dirty = true;
        }
        poll
    }

    fn is_write_vectored(&self) -> bool {
        self.inner.is_write_vectored()
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match self.as_mut().poll_flush_buf(cx) {
            Poll::Ready(Ok(())) => {}
            Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
            Poll::Pending => return Poll::Pending,
        }
        if !self.dirty {
            return Poll::Ready(Ok(()));
        }
        let poll = Pin::new(&mut self.inner).poll_flush(cx);
        if matches!(poll, Poll::Ready(Ok(()))) {
            self.dirty = false;
        }
        poll
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match self.as_mut().poll_flush_buf(cx) {
            Poll::Ready(Ok(())) => {}
            Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
            Poll::Pending => return Poll::Pending,
        }
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

struct H2RecvBody {
    recv: h2::RecvStream,
    done_data: bool,
    done_trailers: bool,
}

impl H2RecvBody {
    fn new(recv: h2::RecvStream) -> Self {
        let end = recv.is_end_stream();
        Self {
            recv,
            done_data: end,
            done_trailers: end,
        }
    }
}

impl Body for H2RecvBody {
    type Data = Bytes;
    type Error = UpstreamError;

    fn is_end_stream(&self) -> bool {
        self.done_data && self.done_trailers
    }

    fn poll_frame(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Self::Data>, Self::Error>>> {
        if !self.done_data {
            match self.recv.poll_data(cx) {
                Poll::Ready(Some(Ok(chunk))) => {
                    let len = chunk.len();
                    if len > 0 {
                        let _ = self.recv.flow_control().release_capacity(len);
                        return Poll::Ready(Some(Ok(Frame::data(chunk))));
                    }
                }
                Poll::Ready(Some(Err(err))) => {
                    self.done_data = true;
                    self.done_trailers = true;
                    return Poll::Ready(Some(Err(UpstreamError::Connect(io::Error::other(
                        err.to_string(),
                    )))));
                }
                Poll::Ready(None) => {
                    self.done_data = true;
                }
                Poll::Pending => return Poll::Pending,
            }
        }
        if !self.done_trailers {
            match self.recv.poll_trailers(cx) {
                Poll::Ready(Ok(Some(trailers))) => {
                    self.done_trailers = true;
                    return Poll::Ready(Some(Ok(Frame::trailers(trailers))));
                }
                Poll::Ready(Ok(None)) => {
                    self.done_trailers = true;
                    return Poll::Ready(None);
                }
                Poll::Ready(Err(err)) => {
                    self.done_trailers = true;
                    return Poll::Ready(Some(Err(UpstreamError::Connect(io::Error::other(
                        err.to_string(),
                    )))));
                }
                Poll::Pending => return Poll::Pending,
            }
        }
        Poll::Ready(None)
    }
}

enum H2BatchAccept {
    Batch { saw_eof: bool },
    Closed,
    Err(h2::Error),
}

async fn accept_h2_batch<T>(
    h2_conn: &mut h2::server::Connection<T, Bytes>,
    batch: &mut Vec<(Request<h2::RecvStream>, SendResponse<Bytes>)>,
) -> H2BatchAccept
where
    T: AsyncRead + AsyncWrite + Unpin,
{
    std::future::poll_fn(|cx| match h2_conn.poll_accept(cx) {
        Poll::Pending => Poll::Pending,
        Poll::Ready(None) => Poll::Ready(H2BatchAccept::Closed),
        Poll::Ready(Some(Err(err))) => Poll::Ready(H2BatchAccept::Err(err)),
        Poll::Ready(Some(Ok(first))) => {
            batch.push(first);
            let mut saw_eof = false;
            {
                let _drain = H2BatchDrainGuard::enter();
                while batch.len() < H2_ACCEPT_BATCH_MAX {
                    match h2_conn.poll_accept(cx) {
                        Poll::Ready(Some(Ok(pair))) => batch.push(pair),
                        Poll::Ready(None) => {
                            saw_eof = true;
                            break;
                        }
                        Poll::Ready(Some(Err(_))) | Poll::Pending => break,
                    }
                }
            }
            Poll::Ready(H2BatchAccept::Batch { saw_eof })
        }
    })
    .await
}

enum H2Deferred {
    Remaining(h2::SendStream<Bytes>, Bytes),
    FullPipeline(Request<BoxBody>, SendResponse<Bytes>),
}

fn dispatch_h2_stream(
    req: Request<h2::RecvStream>,
    mut respond: SendResponse<Bytes>,
    pipeline: &ProxyPipeline,
    conn_ctx: &ConnContext,
    mod_resp: &mut ModuleResponse,
) -> Option<H2Deferred> {
    if !validate_h2_host_header(&req) {
        respond.send_reset(Reason::PROTOCOL_ERROR);
        return None;
    }
    let body_empty = req.body().is_end_stream();
    match pipeline.try_handle_local_fast(
        req.method(),
        req.uri(),
        req.headers(),
        body_empty,
        conn_ctx,
        mod_resp,
    ) {
        LocalFastOutcome::Handled(fast) => {
            let head = build_local_fast_head(&fast);
            if fast.body.is_empty() {
                let _ = respond.send_response(head, true);
            } else if let Ok(mut send) = respond.send_response(head, false) {
                let mut payload = fast.body;
                send.reserve_capacity(payload.len());
                let cap = send.capacity();
                if cap >= payload.len() {
                    let _ = send.send_data(payload, true);
                } else {
                    if cap > 0 {
                        let prefix = payload.split_to(cap);
                        if send.send_data(prefix, false).is_err() {
                            return None;
                        }
                    }
                    return Some(H2Deferred::Remaining(send, payload));
                }
            }
            None
        }
        LocalFastOutcome::Misdirected => {
            send_simple_h2_error(
                respond,
                StatusCode::MISDIRECTED_REQUEST,
                Bytes::from_static(b"misdirected request"),
            );
            None
        }
        LocalFastOutcome::NotFound => {
            send_simple_h2_error(
                respond,
                StatusCode::NOT_FOUND,
                Bytes::from_static(b"no matching route"),
            );
            None
        }
        LocalFastOutcome::DataPlaneNotReady => {
            send_simple_h2_error(
                respond,
                StatusCode::SERVICE_UNAVAILABLE,
                Bytes::from_static(b"edge data plane isolated pending compacted snapshot recovery"),
            );
            None
        }
        LocalFastOutcome::NeedsFullPipeline => {
            let (parts, recv) = req.into_parts();
            let boxed = Request::from_parts(parts, BoxBody::boxed(H2RecvBody::new(recv)));
            Some(H2Deferred::FullPipeline(boxed, respond))
        }
    }
}

/// Serves an already-accepted TLS HTTP/2 connection directly on `h2` without `hyper::Service`
/// or per-stream `tokio::spawn` overhead on local `Static` and bodyless `Module` routes.
#[allow(clippy::too_many_lines, clippy::too_many_arguments)]
pub(crate) async fn serve_direct_h2_tls_connection<S>(
    tls_stream: S,
    client_addr: SocketAddr,
    local_addr: SocketAddr,
    tls_sni: Option<String>,
    mut shutdown: watch::Receiver<bool>,
    tuning: &IngressTransportTuning,
    conn_guard: crate::server::ConnGuard,
) where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let pipeline = Arc::clone(conn_guard.pipeline());
    let _guard = conn_guard;
    let mut builder = h2::server::Builder::new();
    builder
        .initial_window_size(tuning.h2.effective_stream_window())
        .initial_connection_window_size(tuning.h2.effective_connection_window())
        .max_concurrent_streams(H2_MAX_CONCURRENT_STREAMS)
        .max_header_list_size(H2_MAX_HEADER_LIST_SIZE)
        .max_send_buffer_size(H2_MAX_SEND_BUF_SIZE)
        .max_local_error_reset_streams(Some(H2_MAX_LOCAL_ERROR_RESET_STREAMS));

    let (tracked, reclaim) = ReclaimableTlsIo::new(BufferedWriteIo::new(tls_stream));
    let conn_res = tokio::time::timeout(
        Duration::from_secs(5),
        builder.handshake::<_, Bytes>(tracked),
    )
    .await;
    let mut h2_conn = match conn_res {
        Ok(Ok(conn)) => conn,
        Ok(Err(err)) => {
            tracing::debug!(error = %err, %client_addr, "direct HTTP/2 handshake failed");
            finish_reclaimed_tls_shutdown(reclaim).await;
            return;
        }
        Err(_) => {
            tracing::debug!(%client_addr, "direct HTTP/2 handshake timed out");
            finish_reclaimed_tls_shutdown(reclaim).await;
            return;
        }
    };

    let conn_ctx = ConnContext {
        client_addr,
        local_addr,
        is_tls: true,
        tls_sni,
        protocol: IngressProtocol::Http2,
    };
    let client_xff = format_ip_header_value(client_addr.ip());
    let mut mod_resp = ModuleResponse::new();
    let mut accept_batch = Vec::with_capacity(H2_ACCEPT_BATCH_MAX);
    let mut pending_data = FuturesUnordered::new();
    let mut async_streams = FuturesUnordered::new();
    let mut goaway_sent = *shutdown.borrow_and_update();
    if goaway_sent {
        h2_conn.graceful_shutdown();
    }
    let mut shutdown_probe = shutdown.clone();
    let shutdown_fut = async move {
        loop {
            if shutdown.changed().await.is_err() || *shutdown.borrow_and_update() {
                break;
            }
        }
    };
    tokio::pin!(shutdown_fut);

    loop {
        if !goaway_sent
            && match shutdown_probe.has_changed() {
                Ok(false) => false,
                Ok(true) => *shutdown_probe.borrow_and_update(),
                Err(_) => true,
            }
        {
            goaway_sent = true;
            h2_conn.graceful_shutdown();
        }
        tokio::select! {
            biased;
            Some(()) = pending_data.next(), if !pending_data.is_empty() => {}
            Some(()) = async_streams.next(), if !async_streams.is_empty() => {}
            accepted = accept_h2_batch(&mut h2_conn, &mut accept_batch) => {
                match accepted {
                    H2BatchAccept::Batch { saw_eof } => {
                        for (req, respond) in accept_batch.drain(..) {
                            match dispatch_h2_stream(req, respond, &pipeline, &conn_ctx, &mut mod_resp) {
                                Some(H2Deferred::Remaining(send, payload)) => {
                                    pending_data.push(drive_h2_remaining_bytes(send, payload));
                                }
                                Some(H2Deferred::FullPipeline(boxed, respond)) => {
                                    async_streams.push(drive_h2_full_pipeline(
                                        boxed,
                                        respond,
                                        &pipeline,
                                        &conn_ctx,
                                        client_xff.as_ref(),
                                    ));
                                }
                                None => {}
                            }
                        }
                        if saw_eof {
                            break;
                        }
                    }
                    H2BatchAccept::Err(err) => {
                        tracing::debug!(error = %err, %client_addr, "direct HTTP/2 connection ended");
                        break;
                    }
                    H2BatchAccept::Closed => break,
                }
            }
            () = &mut shutdown_fut, if !goaway_sent => {
                goaway_sent = true;
                h2_conn.graceful_shutdown();
            }
        }
    }

    let mut h2_closed = false;
    while !h2_closed || !pending_data.is_empty() || !async_streams.is_empty() {
        std::future::poll_fn(|cx| {
            let mut progressed = false;
            while let Poll::Ready(Some(())) = pending_data.poll_next_unpin(cx) {
                progressed = true;
            }
            while let Poll::Ready(Some(())) = async_streams.poll_next_unpin(cx) {
                progressed = true;
            }
            if !h2_closed && h2_conn.poll_closed(cx).is_ready() {
                h2_closed = true;
                progressed = true;
            }
            if h2_closed && pending_data.is_empty() && async_streams.is_empty() {
                return Poll::Ready(());
            }
            if progressed {
                Poll::Ready(())
            } else {
                Poll::Pending
            }
        })
        .await;
    }
    drop(h2_conn);
    finish_reclaimed_tls_shutdown(reclaim).await;
}

fn validate_h2_host_header(req: &Request<h2::RecvStream>) -> bool {
    let mut host_iter = req.headers().get_all(HOST).iter();
    if let Some(host_val) = host_iter.next() {
        if host_iter.next().is_some() {
            return false;
        }
        let Ok(host_str) = host_val.to_str() else {
            return false;
        };
        if host_str.is_empty() {
            return false;
        }
        if let Some(auth) = req.uri().authority()
            && !auth.as_str().eq_ignore_ascii_case(host_str)
        {
            return false;
        }
    }
    true
}

fn build_local_fast_head(fast: &LocalFastResponse) -> Response<()> {
    let mut head = Response::new(());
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
    headers.insert(DATE, cached_http_date_header_value());
    if fast.accept_ranges {
        headers.insert(ACCEPT_RANGES, HeaderValue::from_static("bytes"));
    }
    if let Some(enc) = fast.content_encoding {
        headers.insert(CONTENT_ENCODING, HeaderValue::from_static(enc));
    }
    if fast.vary_accept_encoding {
        headers.insert(VARY, HeaderValue::from_static("Accept-Encoding"));
    }
    if let Some(ref cr) = fast.content_range {
        headers.insert(CONTENT_RANGE, cr.clone());
    }
    if let Some(allow) = fast.allow {
        headers.insert(ALLOW, HeaderValue::from_static(allow));
    }
    for (name, val) in &fast.extra_headers {
        headers.append(name.clone(), val.clone());
    }
    if let Some(ref alt) = fast.alt_svc {
        headers.insert(ALT_SVC, alt.clone());
    }
    head
}

fn send_simple_h2_error(mut respond: SendResponse<Bytes>, status: StatusCode, body: Bytes) {
    let mut head = Response::new(());
    *head.status_mut() = status;
    let headers = head.headers_mut();
    headers.insert(
        CONTENT_TYPE,
        HeaderValue::from_static("text/plain; charset=utf-8"),
    );
    headers.insert(CONTENT_LENGTH, HeaderValue::from(body.len()));
    headers.insert(DATE, cached_http_date_header_value());
    if let Ok(mut send) = respond.send_response(head, body.is_empty())
        && !body.is_empty()
    {
        send.reserve_capacity(body.len());
        let _ = send.send_data(body, true);
    }
}

async fn drive_h2_remaining_bytes(mut send: h2::SendStream<Bytes>, mut payload: Bytes) {
    while !payload.is_empty() {
        send.reserve_capacity(payload.len());
        let granted = std::future::poll_fn(|cx| send.poll_capacity(cx)).await;
        match granted {
            Some(Ok(0)) => {}
            Some(Ok(n)) => {
                let take = n.min(payload.len());
                let chunk = payload.split_to(take);
                let end = payload.is_empty();
                if send.send_data(chunk, end).is_err() {
                    return;
                }
            }
            Some(Err(_)) | None => return,
        }
    }
}

fn strip_h2_forbidden_headers(headers: &mut HeaderMap) {
    headers.remove(CONNECTION);
    headers.remove(KEEP_ALIVE_HEADER);
    headers.remove(PROXY_CONNECTION_HEADER);
    headers.remove(TRANSFER_ENCODING);
    headers.remove(UPGRADE);
}

async fn drive_h2_full_pipeline(
    req: Request<BoxBody>,
    mut respond: SendResponse<Bytes>,
    pipeline: &ProxyPipeline,
    conn_ctx: &ConnContext,
    client_xff: Option<&HeaderValue>,
) {
    let resp = Box::pin(pipeline.handle_with_xff(req, conn_ctx, client_xff)).await;
    let (mut parts, mut body) = resp.into_parts();
    strip_h2_forbidden_headers(&mut parts.headers);
    if !parts.headers.contains_key(DATE) {
        parts.headers.insert(DATE, cached_http_date_header_value());
    }
    let mut head = Response::new(());
    *head.status_mut() = parts.status;
    *head.headers_mut() = parts.headers;

    if body.is_end_stream() {
        let _ = respond.send_response(head, true);
        return;
    }

    let Ok(mut send) = respond.send_response(head, false) else {
        return;
    };

    let mut trailers_opt: Option<HeaderMap> = None;
    while let Some(frame_res) = body.frame().await {
        if let Ok(frame) = frame_res {
            if frame.is_data() {
                if let Ok(mut data) = frame.into_data() {
                    while !data.is_empty() {
                        send.reserve_capacity(data.len());
                        let granted = std::future::poll_fn(|cx| send.poll_capacity(cx)).await;
                        match granted {
                            Some(Ok(0)) => {}
                            Some(Ok(n)) => {
                                let take = n.min(data.len());
                                let chunk = data.split_to(take);
                                if send.send_data(chunk, false).is_err() {
                                    return;
                                }
                            }
                            Some(Err(_)) | None => return,
                        }
                    }
                }
            } else if let Ok(tr) = frame.into_trailers() {
                trailers_opt = Some(tr);
            }
        } else {
            send.send_reset(Reason::INTERNAL_ERROR);
            return;
        }
    }

    if let Some(trailers) = trailers_opt {
        let _ = send.send_trailers(trailers);
    } else {
        let _ = send.send_data(Bytes::new(), true);
    }
}
