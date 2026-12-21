//! Inline zero-channel, reusable-buffer HTTP/1.1 upstream transport with a worker-local LIFO
//! connection pool.
//!
//! Avoids spawning a background `hyper::client::conn::http1` driver task and eliminates the
//! per-request dispatch/oneshot/`Incoming` channel hops on plain-TCP reverse-proxy requests.

use std::cell::RefCell;
use std::collections::VecDeque;
use std::io::{self, IoSlice};
use std::pin::Pin;
use std::sync::{Arc, Weak};
use std::task::{Context, Poll};
use std::time::{Duration, Instant};

use bytes::{Buf as _, Bytes, BytesMut};
use http::header::{CONNECTION, CONTENT_LENGTH, HeaderName, HeaderValue, TRANSFER_ENCODING};
use http::{Method, Request, Response, StatusCode, Version};
use http_body_util::BodyExt as _;
use hyper::body::{Body, Frame, SizeHint};
use rustc_hash::FxHashMap;
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
use tokio::net::TcpStream;

use crate::body::{BoxBody, EdgeBody};
use crate::error::UpstreamError;
use crate::pool::EndpointState;

const INITIAL_BUF_CAP: usize = 16 * 1024;
const MAX_RETAINED_BUF_CAP: usize = 256 * 1024;
const MAX_HEADER_BYTES: usize = 64 * 1024;
const MAX_TRAILER_BYTES: usize = 64 * 1024;
const MAX_LOCAL_IDLE_PER_EP: usize = 32;
const IDLE_LIVENESS_THRESHOLD: Duration = Duration::from_millis(200);
const PRUNE_INTERVAL: u32 = 256;

struct DirectH1Conn {
    stream: TcpStream,
    read_buf: BytesMut,
    write_buf: BytesMut,
    runtime_id: tokio::runtime::Id,
    endpoint_id: u64,
    weak_ep: Weak<EndpointState>,
    returned_at: Instant,
}

struct EndpointBucket {
    weak_ep: Weak<EndpointState>,
    conns: Vec<DirectH1Conn>,
}

#[derive(Default)]
struct LocalH1Pool {
    runtime_id: Option<tokio::runtime::Id>,
    buckets: FxHashMap<u64, EndpointBucket>,
    ops: u32,
}

impl LocalH1Pool {
    fn sync_runtime(&mut self, cur_rt: tokio::runtime::Id) {
        if self.runtime_id != Some(cur_rt) {
            self.buckets.clear();
            self.runtime_id = Some(cur_rt);
        }
    }

    fn maybe_prune(&mut self) {
        self.ops = self.ops.wrapping_add(1);
        if self.ops.is_multiple_of(PRUNE_INTERVAL) {
            self.buckets.retain(|_, bucket| {
                bucket.weak_ep.strong_count() > 0 && !bucket.conns.is_empty()
            });
        }
    }

    fn pop(&mut self, cur_rt: tokio::runtime::Id, endpoint_id: u64) -> Option<DirectH1Conn> {
        self.sync_runtime(cur_rt);
        self.maybe_prune();
        let conn = self.buckets.get_mut(&endpoint_id)?.conns.pop()?;
        Some(conn)
    }

    fn push(&mut self, mut conn: DirectH1Conn) {
        let Ok(handle) = tokio::runtime::Handle::try_current() else {
            return;
        };
        let cur_rt = handle.id();
        if conn.runtime_id != cur_rt {
            return;
        }
        self.sync_runtime(cur_rt);
        if !conn.read_buf.is_empty() {
            return;
        }
        if conn.read_buf.capacity() > MAX_RETAINED_BUF_CAP {
            conn.read_buf = BytesMut::with_capacity(INITIAL_BUF_CAP);
        }
        if conn.write_buf.capacity() > MAX_RETAINED_BUF_CAP {
            conn.write_buf = BytesMut::with_capacity(INITIAL_BUF_CAP);
        }
        conn.returned_at = Instant::now();
        let ep_id = conn.endpoint_id;
        let bucket = self
            .buckets
            .entry(ep_id)
            .or_insert_with(|| EndpointBucket {
                weak_ep: Weak::clone(&conn.weak_ep),
                conns: Vec::with_capacity(4),
            });
        if bucket.conns.len() < MAX_LOCAL_IDLE_PER_EP {
            bucket.conns.push(conn);
        }
    }

    fn clear(&mut self) {
        self.buckets.clear();
        self.runtime_id = None;
    }
}

thread_local! {
    static LOCAL_H1_POOL: RefCell<LocalH1Pool> = RefCell::new(LocalH1Pool::default());
}

/// Drops all idle direct HTTP/1.1 upstream connections cached on the current thread.
///
/// Called by dedicated `current_thread` I/O worker threads before their Tokio runtime shuts down.
pub fn clear_thread_local_h1_pool() {
    LOCAL_H1_POOL.with(|cell| cell.borrow_mut().clear());
}

fn pop_local_conn(rt_id: tokio::runtime::Id, endpoint_id: u64) -> Option<DirectH1Conn> {
    LOCAL_H1_POOL.with(|cell| cell.borrow_mut().pop(rt_id, endpoint_id))
}

fn push_local_conn(conn: DirectH1Conn) {
    LOCAL_H1_POOL.with(|cell| cell.borrow_mut().push(conn));
}

/// Returns `true` when `req` is eligible for the inline direct HTTP/1.1 transport.
pub(crate) fn is_direct_h1_eligible(ep_tls: bool, force_h1: bool, req: &Request<BoxBody>) -> bool {
    !ep_tls
        && !force_h1
        && req.method() != Method::CONNECT
        && req.headers().contains_key(http::header::HOST)
        && !req.headers().contains_key(http::header::EXPECT)
        && !req.headers().contains_key(http::header::UPGRADE)
}

async fn dial_conn(
    ep: &Arc<EndpointState>,
    rt_id: tokio::runtime::Id,
    connect_timeout: Duration,
) -> Result<DirectH1Conn, UpstreamError> {
    let stream = tokio::time::timeout(connect_timeout, TcpStream::connect(&ep.addr))
        .await
        .map_err(|_| UpstreamError::Timeout)??;
    let _ = stream.set_nodelay(true);
    Ok(DirectH1Conn {
        stream,
        read_buf: BytesMut::with_capacity(INITIAL_BUF_CAP),
        write_buf: BytesMut::with_capacity(INITIAL_BUF_CAP),
        runtime_id: rt_id,
        endpoint_id: ep.endpoint_id,
        weak_ep: Arc::downgrade(ep),
        returned_at: Instant::now(),
    })
}

fn is_conn_alive_for_reuse(conn: &mut DirectH1Conn, must_probe: bool) -> bool {
    if !conn.read_buf.is_empty() {
        return false;
    }
    if must_probe || conn.returned_at.elapsed() > IDLE_LIVENESS_THRESHOLD {
        return matches!(
            conn.stream.try_read_buf(&mut conn.read_buf),
            Err(ref e) if e.kind() == io::ErrorKind::WouldBlock
        ) && conn.read_buf.is_empty();
    }
    true
}

fn pop_valid_local_conn(
    rt_id: tokio::runtime::Id,
    endpoint_id: u64,
    must_probe: bool,
) -> Option<DirectH1Conn> {
    while let Some(mut conn) = pop_local_conn(rt_id, endpoint_id) {
        if is_conn_alive_for_reuse(&mut conn, must_probe) {
            return Some(conn);
        }
    }
    None
}

/// Executes a plain-TCP HTTP/1.1 request inline on the current worker thread without spawning a
/// driver task or bouncing across internal channels.
pub(crate) async fn send_direct_h1(
    ep: &Arc<EndpointState>,
    rt_id: tokio::runtime::Id,
    mut req: Request<BoxBody>,
    connect_timeout: Duration,
) -> Result<Response<BoxBody>, UpstreamError> {
    let req_is_head = *req.method() == Method::HEAD;
    let is_replayable = matches!(req.body(), EdgeBody::Empty | EdgeBody::Full(_));

    let mut conn = match pop_valid_local_conn(rt_id, ep.endpoint_id, !is_replayable) {
        Some(c) => (c, true),
        None => (dial_conn(ep, rt_id, connect_timeout).await?, false),
    };

    loop {
        let (mut c, from_pool) = conn;
        let send_res = write_request_head_and_body(&mut c, &mut req, is_replayable).await;
        if let Err(err) = send_res {
            if from_pool && is_replayable {
                let next = match pop_valid_local_conn(rt_id, ep.endpoint_id, true) {
                    Some(nc) => (nc, true),
                    None => (dial_conn(ep, rt_id, connect_timeout).await?, false),
                };
                conn = next;
                continue;
            }
            return Err(err);
        }

        match read_response_head(c, req_is_head).await {
            Ok(resp) => return Ok(resp),
            Err(ReadHeadError::StaleEof) if from_pool && is_replayable => {
                let next = match pop_valid_local_conn(rt_id, ep.endpoint_id, true) {
                    Some(nc) => (nc, true),
                    None => (dial_conn(ep, rt_id, connect_timeout).await?, false),
                };
                conn = next;
            }
            Err(ReadHeadError::StaleEof) => {
                return Err(UpstreamError::Connect(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "upstream closed connection before sending response headers",
                )));
            }
            Err(ReadHeadError::Other(err)) => return Err(err),
        }
    }
}

enum ReadHeadError {
    StaleEof,
    Other(UpstreamError),
}

fn serialize_request_head(
    write_buf: &mut BytesMut,
    req: &Request<BoxBody>,
) -> (bool, Option<u64>, bool) {
    write_buf.clear();
    if write_buf.capacity() > MAX_RETAINED_BUF_CAP {
        *write_buf = BytesMut::with_capacity(INITIAL_BUF_CAP);
    }

    let method = req.method();
    let path_and_query = req
        .uri()
        .path_and_query()
        .map_or("/", http::uri::PathAndQuery::as_str);

    write_buf.extend_from_slice(method.as_str().as_bytes());
    write_buf.extend_from_slice(b" ");
    write_buf.extend_from_slice(path_and_query.as_bytes());
    write_buf.extend_from_slice(b" HTTP/1.1\r\n");

    let mut has_cl = false;
    let mut has_te = false;
    for (name, value) in req.headers() {
        let name_bytes = name.as_str().as_bytes();
        if name == CONTENT_LENGTH {
            has_cl = true;
        } else if name == TRANSFER_ENCODING {
            has_te = true;
        }
        write_buf.extend_from_slice(name_bytes);
        write_buf.extend_from_slice(b": ");
        write_buf.extend_from_slice(value.as_bytes());
        write_buf.extend_from_slice(b"\r\n");
    }

    let body = req.body();
    if body.is_end_stream() {
        if !has_cl && !has_te && matches!(*method, Method::POST | Method::PUT | Method::PATCH) {
            write_buf.extend_from_slice(b"content-length: 0\r\n");
        }
        write_buf.extend_from_slice(b"\r\n");
        (true, Some(0), false)
    } else if has_te {
        write_buf.extend_from_slice(b"\r\n");
        (false, None, true)
    } else if has_cl {
        // Request already carries Content-Length; stream raw body bytes without chunk framing.
        write_buf.extend_from_slice(b"\r\n");
        (false, Some(body.size_hint().exact().unwrap_or(0)), false)
    } else if let Some(exact) = body.size_hint().exact() {
        write_buf.extend_from_slice(b"content-length: ");
        push_decimal_u64(write_buf, exact);
        write_buf.extend_from_slice(b"\r\n\r\n");
        (false, Some(exact), false)
    } else {
        write_buf.extend_from_slice(b"transfer-encoding: chunked\r\n\r\n");
        (false, None, true)
    }
}

async fn write_request_head_and_body(
    conn: &mut DirectH1Conn,
    req: &mut Request<BoxBody>,
    is_replayable: bool,
) -> Result<(), UpstreamError> {
    let (empty_body, exact_len, use_chunked) = serialize_request_head(&mut conn.write_buf, req);

    if empty_body {
        conn.stream.write_all(&conn.write_buf).await?;
        return Ok(());
    }

    if is_replayable {
        if let EdgeBody::Full(Some(ref bytes)) = *req.body() {
            if conn.write_buf.len() + bytes.len() <= INITIAL_BUF_CAP {
                conn.write_buf.extend_from_slice(bytes);
                conn.stream.write_all(&conn.write_buf).await?;
            } else {
                write_vectored_pair(&mut conn.stream, &conn.write_buf, bytes).await?;
            }
            return Ok(());
        }
        conn.stream.write_all(&conn.write_buf).await?;
        return Ok(());
    }

    if exact_len.is_some() {
        let mut wrote_head = false;
        while let Some(frame_res) = req.body_mut().frame().await {
            let frame = frame_res?;
            if let Some(data) = frame.data_ref()
                && !data.is_empty()
            {
                if wrote_head {
                    conn.stream.write_all(data).await?;
                } else {
                    write_vectored_pair(&mut conn.stream, &conn.write_buf, data).await?;
                    wrote_head = true;
                }
            }
        }
        if !wrote_head {
            conn.stream.write_all(&conn.write_buf).await?;
        }
        return Ok(());
    }

    if use_chunked {
        conn.stream.write_all(&conn.write_buf).await?;
        while let Some(frame_res) = req.body_mut().frame().await {
            let frame = frame_res?;
            if let Some(data) = frame.data_ref()
                && !data.is_empty()
            {
                let mut hdr = [0u8; 20];
                let hdr_slice = format_hex_crlf(&mut hdr, data.len());
                write_vectored_triple(&mut conn.stream, hdr_slice, data, b"\r\n").await?;
            }
        }
        conn.stream.write_all(b"0\r\n\r\n").await?;
    }
    Ok(())
}

async fn write_vectored_pair(
    stream: &mut TcpStream,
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

async fn write_vectored_triple(
    stream: &mut TcpStream,
    a: &[u8],
    b: &[u8],
    c: &[u8],
) -> Result<(), io::Error> {
    let mut oa = 0usize;
    let mut ob = 0usize;
    let mut oc = 0usize;
    while oa < a.len() || ob < b.len() || oc < c.len() {
        let bufs = [
            IoSlice::new(&a[oa..]),
            IoSlice::new(&b[ob..]),
            IoSlice::new(&c[oc..]),
        ];
        let n = stream.write_vectored(&bufs).await?;
        if n == 0 {
            return Err(io::Error::new(
                io::ErrorKind::WriteZero,
                "failed to write chunked frame",
            ));
        }
        let ta = n.min(a.len() - oa);
        oa += ta;
        let rem = n - ta;
        let tb = rem.min(b.len() - ob);
        ob += tb;
        oc += rem - tb;
    }
    Ok(())
}

struct ParsedHeadMeta {
    status: StatusCode,
    http_ver: Version,
    hdr_len: usize,
    keep_alive: bool,
    has_te: bool,
    is_chunked: bool,
    content_length: Option<u64>,
    headers: http::HeaderMap,
}

fn try_parse_head(buf: &[u8]) -> Result<Option<ParsedHeadMeta>, UpstreamError> {
    let mut stack_headers = [httparse::EMPTY_HEADER; 128];
    let mut resp = httparse::Response::new(&mut stack_headers);
    match resp.parse(buf) {
        Ok(httparse::Status::Partial) => Ok(None),
        Ok(httparse::Status::Complete(hdr_len)) => build_head_meta(resp, hdr_len).map(Some),
        Err(httparse::Error::TooManyHeaders) => {
            let mut heap_headers = vec![httparse::EMPTY_HEADER; 256];
            let mut resp2 = httparse::Response::new(&mut heap_headers);
            match resp2.parse(buf) {
                Ok(httparse::Status::Partial) => Ok(None),
                Ok(httparse::Status::Complete(hdr_len)) => {
                    build_head_meta(resp2, hdr_len).map(Some)
                }
                Err(e) => Err(UpstreamError::Protocol(format!("malformed response: {e}"))),
            }
        }
        Err(e) => Err(UpstreamError::Protocol(format!("malformed response: {e}"))),
    }
}

fn build_head_meta(
    resp: httparse::Response<'_, '_>,
    hdr_len: usize,
) -> Result<ParsedHeadMeta, UpstreamError> {
    let code = resp
        .code
        .ok_or_else(|| UpstreamError::Protocol("missing HTTP status code".to_owned()))?;
    let status = StatusCode::from_u16(code)
        .map_err(|_| UpstreamError::Protocol(format!("invalid HTTP status code {code}")))?;
    let http_ver = match resp.version {
        Some(0) => Version::HTTP_10,
        _ => Version::HTTP_11,
    };

    let mut headers = http::HeaderMap::with_capacity(resp.headers.len());
    let mut conn_close = false;
    let mut conn_keep_alive = false;
    let mut has_te = false;
    let mut is_chunked = false;
    let mut content_length: Option<u64> = None;

    for h in resp.headers {
        let name = HeaderName::from_bytes(h.name.as_bytes())
            .map_err(|_| UpstreamError::Protocol("invalid response header name".to_owned()))?;
        let val = HeaderValue::from_bytes(h.value)
            .map_err(|_| UpstreamError::Protocol("invalid response header value".to_owned()))?;

        if name == CONNECTION {
            if let Ok(s) = std::str::from_utf8(h.value) {
                for tok in s.split(',') {
                    let t = tok.trim();
                    if t.eq_ignore_ascii_case("close") {
                        conn_close = true;
                    } else if t.eq_ignore_ascii_case("keep-alive") {
                        conn_keep_alive = true;
                    }
                }
            }
        } else if name == TRANSFER_ENCODING {
            has_te = true;
            if let Ok(s) = std::str::from_utf8(h.value) {
                is_chunked = s
                    .split(',')
                    .next_back()
                    .is_some_and(|tok| tok.trim().eq_ignore_ascii_case("chunked"));
            }
        } else if name == CONTENT_LENGTH {
            let s = std::str::from_utf8(h.value)
                .map_err(|_| UpstreamError::Protocol("invalid Content-Length".to_owned()))?;
            let parsed = s
                .trim()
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

        headers.append(name, val);
    }

    let keep_alive = !conn_close
        && status != StatusCode::SWITCHING_PROTOCOLS
        && (http_ver == Version::HTTP_11 || conn_keep_alive);

    Ok(ParsedHeadMeta {
        status,
        http_ver,
        hdr_len,
        keep_alive,
        has_te,
        is_chunked,
        content_length,
        headers,
    })
}

#[allow(clippy::too_many_lines)]
async fn read_response_head(
    mut conn: DirectH1Conn,
    req_is_head: bool,
) -> Result<Response<BoxBody>, ReadHeadError> {
    let mut ever_read = false;
    let meta = loop {
        if !conn.read_buf.is_empty() {
            match try_parse_head(&conn.read_buf) {
                Ok(Some(parsed)) => {
                    let _ = conn.read_buf.split_to(parsed.hdr_len);
                    if parsed.status.is_informational()
                        && parsed.status != StatusCode::SWITCHING_PROTOCOLS
                    {
                        continue;
                    }
                    break parsed;
                }
                Ok(None) => {
                    if conn.read_buf.len() > MAX_HEADER_BYTES {
                        return Err(ReadHeadError::Other(UpstreamError::Protocol(
                            "response headers exceed 64 KiB limit".to_owned(),
                        )));
                    }
                }
                Err(err) => return Err(ReadHeadError::Other(err)),
            }
        }

        if conn.read_buf.capacity() - conn.read_buf.len() < 2048 {
            conn.read_buf.reserve(INITIAL_BUF_CAP);
        }
        let n = conn
            .stream
            .read_buf(&mut conn.read_buf)
            .await
            .map_err(|e| {
                if ever_read {
                    ReadHeadError::Other(UpstreamError::Connect(e))
                } else {
                    ReadHeadError::StaleEof
                }
            })?;
        if n == 0 {
            if !ever_read {
                return Err(ReadHeadError::StaleEof);
            }
            return Err(ReadHeadError::Other(UpstreamError::Connect(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "upstream closed connection mid-response headers",
            ))));
        }
        ever_read = true;
    };

    let (parts_template, ()) = Response::new(()).into_parts();
    let mut parts = parts_template;
    parts.status = meta.status;
    parts.version = meta.http_ver;
    parts.headers = meta.headers;

    // RFC 9110 zero-body responses
    if req_is_head
        || meta.status.is_informational()
        || meta.status == StatusCode::NO_CONTENT
        || meta.status == StatusCode::NOT_MODIFIED
    {
        if meta.keep_alive && conn.read_buf.is_empty() {
            push_local_conn(conn);
        }
        return Ok(Response::from_parts(parts, EdgeBody::Empty));
    }

    // Transfer-Encoding: chunked
    if meta.has_te && meta.is_chunked {
        let mut decoder = ChunkDecoder::new();
        let mut ready_chunks: VecDeque<Bytes> = VecDeque::new();
        match decoder.decode(&mut conn.read_buf, &mut ready_chunks) {
            Ok(true) => {
                if meta.keep_alive && conn.read_buf.is_empty() {
                    push_local_conn(conn);
                }
                let body = match ready_chunks.len() {
                    0 => EdgeBody::Empty,
                    1 => ready_chunks
                        .pop_front()
                        .map_or(EdgeBody::Empty, |b| EdgeBody::Full(Some(b))),
                    _ => EdgeBody::Frames(ready_chunks),
                };
                return Ok(Response::from_parts(parts, body));
            }
            Ok(false) => {
                let body = EdgeBody::DirectH1(Box::new(DirectH1Body {
                    conn: Some(conn),
                    framing: BodyFraming::Chunked(decoder),
                    pending: ready_chunks,
                    keep_alive: meta.keep_alive,
                }));
                return Ok(Response::from_parts(parts, body));
            }
            Err(err) => return Err(ReadHeadError::Other(err)),
        }
    }

    // Fixed Content-Length (when no Transfer-Encoding)
    if !meta.has_te
        && let Some(cl) = meta.content_length
    {
        if cl == 0 {
            if meta.keep_alive && conn.read_buf.is_empty() {
                push_local_conn(conn);
            }
            return Ok(Response::from_parts(parts, EdgeBody::Empty));
        }
        if let Ok(cl_usize) = usize::try_from(cl)
            && conn.read_buf.len() >= cl_usize
        {
            let data = conn.read_buf.split_to(cl_usize).freeze();
            if meta.keep_alive && conn.read_buf.is_empty() {
                push_local_conn(conn);
            }
            return Ok(Response::from_parts(parts, EdgeBody::Full(Some(data))));
        }
        let body = EdgeBody::DirectH1(Box::new(DirectH1Body {
            conn: Some(conn),
            framing: BodyFraming::Fixed { remaining: cl },
            pending: VecDeque::new(),
            keep_alive: meta.keep_alive,
        }));
        return Ok(Response::from_parts(parts, body));
    }

    // Close-delimited response body
    let body = EdgeBody::DirectH1(Box::new(DirectH1Body {
        conn: Some(conn),
        framing: BodyFraming::CloseDelimited,
        pending: VecDeque::new(),
        keep_alive: false,
    }));
    Ok(Response::from_parts(parts, body))
}

/// Streaming body backed by a [`DirectH1Conn`] that returns its socket to the worker-local LIFO
/// pool upon clean EOF.
pub struct DirectH1Body {
    conn: Option<DirectH1Conn>,
    framing: BodyFraming,
    pending: VecDeque<Bytes>,
    keep_alive: bool,
}

enum BodyFraming {
    Fixed { remaining: u64 },
    Chunked(ChunkDecoder),
    CloseDelimited,
}

impl DirectH1Body {
    fn finish_conn(&mut self) {
        if let Some(conn) = self.conn.take()
            && self.keep_alive
            && conn.read_buf.is_empty()
        {
            push_local_conn(conn);
        }
    }
}

impl Body for DirectH1Body {
    type Data = Bytes;
    type Error = UpstreamError;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Self::Data>, Self::Error>>> {
        if let Some(bytes) = self.pending.pop_front() {
            return Poll::Ready(Some(Ok(Frame::data(bytes))));
        }

        let this = &mut *self;
        loop {
            let Some(conn) = this.conn.as_mut() else {
                return Poll::Ready(None);
            };

            // First try draining bytes already buffered in `conn.read_buf`.
            match &mut this.framing {
                BodyFraming::Fixed { remaining } => {
                    if *remaining == 0 {
                        this.finish_conn();
                        return Poll::Ready(None);
                    }
                    if !conn.read_buf.is_empty() {
                        let avail = conn.read_buf.len();
                        let take = usize::try_from((*remaining).min(avail as u64)).unwrap_or(avail);
                        let chunk = conn.read_buf.split_to(take).freeze();
                        *remaining -= take as u64;
                        if *remaining == 0 {
                            this.finish_conn();
                        }
                        return Poll::Ready(Some(Ok(Frame::data(chunk))));
                    }
                }
                BodyFraming::Chunked(decoder) => {
                    match decoder.decode(&mut conn.read_buf, &mut this.pending) {
                        Ok(done) => {
                            if let Some(bytes) = this.pending.pop_front() {
                                if done {
                                    this.finish_conn();
                                }
                                return Poll::Ready(Some(Ok(Frame::data(bytes))));
                            }
                            if done {
                                this.finish_conn();
                                return Poll::Ready(None);
                            }
                        }
                        Err(err) => {
                            this.conn = None;
                            return Poll::Ready(Some(Err(err)));
                        }
                    }
                }
                BodyFraming::CloseDelimited => {
                    if !conn.read_buf.is_empty() {
                        let chunk = conn.read_buf.split().freeze();
                        return Poll::Ready(Some(Ok(Frame::data(chunk))));
                    }
                }
            }

            // Need more bytes from the socket.
            if conn.read_buf.capacity() - conn.read_buf.len() < 4096 {
                conn.read_buf.reserve(INITIAL_BUF_CAP);
            }
            match conn.stream.poll_read_ready(cx) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Err(err)) => {
                    this.conn = None;
                    return Poll::Ready(Some(Err(UpstreamError::Connect(err))));
                }
                Poll::Ready(Ok(())) => match conn.stream.try_read_buf(&mut conn.read_buf) {
                    Ok(0) => match this.framing {
                        BodyFraming::CloseDelimited => {
                            this.conn = None;
                            return Poll::Ready(None);
                        }
                        BodyFraming::Fixed { remaining: 0 } => {
                            this.finish_conn();
                            return Poll::Ready(None);
                        }
                        _ => {
                            this.conn = None;
                            return Poll::Ready(Some(Err(UpstreamError::Connect(io::Error::new(
                                io::ErrorKind::UnexpectedEof,
                                "upstream closed connection before response body completed",
                            )))));
                        }
                    },
                    Ok(_) => {}
                    Err(ref e) if e.kind() == io::ErrorKind::WouldBlock => {}
                    Err(err) => {
                        this.conn = None;
                        return Poll::Ready(Some(Err(UpstreamError::Connect(err))));
                    }
                },
            }
        }
    }

    fn is_end_stream(&self) -> bool {
        self.pending.is_empty() && self.conn.is_none()
    }

    fn size_hint(&self) -> SizeHint {
        let pending_len: u64 = self.pending.iter().map(|b| b.len() as u64).sum();
        match &self.framing {
            BodyFraming::Fixed { remaining } => SizeHint::with_exact(pending_len + *remaining),
            BodyFraming::Chunked(_) | BodyFraming::CloseDelimited => SizeHint::default(),
        }
    }
}

enum ChunkState {
    ReadSize,
    ReadData(usize),
    ReadDataCr,
    ReadDataLf,
    ReadTrailers { at_line_start: bool, count: usize },
    Done,
}

struct ChunkDecoder {
    state: ChunkState,
}

impl ChunkDecoder {
    const fn new() -> Self {
        Self {
            state: ChunkState::ReadSize,
        }
    }

    fn decode(
        &mut self,
        buf: &mut BytesMut,
        out: &mut VecDeque<Bytes>,
    ) -> Result<bool, UpstreamError> {
        loop {
            match self.state {
                ChunkState::ReadSize => {
                    let Some(lf_pos) = buf.iter().position(|&b| b == b'\n') else {
                        if buf.len() > MAX_HEADER_BYTES {
                            return Err(UpstreamError::Protocol("chunk size line too long".to_owned()));
                        }
                        return Ok(false);
                    };
                    let line = &buf[..lf_pos];
                    let line = line.strip_suffix(b"\r").unwrap_or(line);
                    let hex_part = line
                        .split(|&b| b == b';')
                        .next()
                        .unwrap_or(line);
                    let hex_str = std::str::from_utf8(hex_part)
                        .map_err(|_| UpstreamError::Protocol("invalid chunk size".to_owned()))?
                        .trim();
                    let size = usize::from_str_radix(hex_str, 16)
                        .map_err(|_| UpstreamError::Protocol("invalid chunk hex size".to_owned()))?;
                    buf.advance(lf_pos + 1);
                    if size == 0 {
                        self.state = ChunkState::ReadTrailers {
                            at_line_start: true,
                            count: 0,
                        };
                    } else {
                        self.state = ChunkState::ReadData(size);
                    }
                }
                ChunkState::ReadData(rem) => {
                    if buf.is_empty() {
                        return Ok(false);
                    }
                    let take = rem.min(buf.len());
                    out.push_back(buf.split_to(take).freeze());
                    if take == rem {
                        self.state = ChunkState::ReadDataCr;
                    } else {
                        self.state = ChunkState::ReadData(rem - take);
                        return Ok(false);
                    }
                }
                ChunkState::ReadDataCr => {
                    if buf.is_empty() {
                        return Ok(false);
                    }
                    if buf[0] == b'\r' {
                        buf.advance(1);
                        self.state = ChunkState::ReadDataLf;
                    } else if buf[0] == b'\n' {
                        buf.advance(1);
                        self.state = ChunkState::ReadSize;
                    } else {
                        return Err(UpstreamError::Protocol(
                            "expected CRLF after chunk payload".to_owned(),
                        ));
                    }
                }
                ChunkState::ReadDataLf => {
                    if buf.is_empty() {
                        return Ok(false);
                    }
                    if buf[0] != b'\n' {
                        return Err(UpstreamError::Protocol(
                            "expected LF after chunk payload CR".to_owned(),
                        ));
                    }
                    buf.advance(1);
                    self.state = ChunkState::ReadSize;
                }
                ChunkState::ReadTrailers {
                    ref mut at_line_start,
                    ref mut count,
                } => {
                    if buf.is_empty() {
                        return Ok(false);
                    }
                    let b = buf[0];
                    buf.advance(1);
                    *count += 1;
                    if *count > MAX_TRAILER_BYTES {
                        return Err(UpstreamError::Protocol(
                            "chunked trailers exceed 64 KiB limit".to_owned(),
                        ));
                    }
                    if b == b'\n' {
                        if *at_line_start {
                            self.state = ChunkState::Done;
                            return Ok(true);
                        }
                        *at_line_start = true;
                    } else if b != b'\r' {
                        *at_line_start = false;
                    }
                }
                ChunkState::Done => return Ok(true),
            }
        }
    }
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

fn format_hex_crlf(buf: &mut [u8; 20], mut v: usize) -> &[u8] {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    buf[18] = b'\r';
    buf[19] = b'\n';
    let mut i = 18;
    if v == 0 {
        i -= 1;
        buf[i] = b'0';
    } else {
        while v > 0 {
            i -= 1;
            buf[i] = HEX[v & 0x0f];
            v >>= 4;
        }
    }
    &buf[i..]
}
