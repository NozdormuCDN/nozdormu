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
use std::io::{self, BufRead as _, Cursor, IoSlice, Write as _};
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};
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

const COALESCE_RESPONSE_MAX_BYTES: usize = 16 * 1024;
const TLS_MAX_PLAINTEXT_RECORD: usize = 16 * 1024;
const INLINE_SINGLE_WRITE_MAX_BYTES: usize = 256;
const MAX_PIPELINED_BATCH: usize = 16;
const MAX_PIPELINED_BATCH_BYTES: usize = 32 * 1024;
const MAX_PIPELINE_FLOOD_STREAK: u32 = 64;
const ACTIVE_KEEPALIVE_WINDOW: Duration = Duration::from_millis(500);
const ACTIVE_KEEPALIVE_REARM_SLACK: Duration = Duration::from_millis(200);
const MAX_POOLED_SCRATCH_PER_THREAD: usize = 512;
const MAX_POOLED_BUF_CAP: usize = 32 * 1024;
const MAX_RANGE_COMMAS: usize = 16;

const RANGE_NOT_SATISFIABLE_CLOSE_RESP: &[u8] = b"HTTP/1.1 416 Range Not Satisfiable\r\nContent-Type: text/plain; charset=utf-8\r\nContent-Length: 21\r\nConnection: close\r\n\r\nrange not satisfiable";

struct H1ConnScratch {
    read_buf: BytesMut,
    write_buf: BytesMut,
    header_spans: Vec<HeaderSpan>,
    local_body_buf: Vec<u8>,
    cached_routes: [Option<CachedRoute>; 4],
    cache_insert_idx: usize,
    keepalive_sleep: Option<Pin<Box<tokio::time::Sleep>>>,
    sleep_armed_until: Option<tokio::time::Instant>,
}

impl H1ConnScratch {
    fn new() -> Self {
        Self {
            read_buf: BytesMut::with_capacity(INITIAL_READ_BUF_CAP),
            write_buf: BytesMut::new(),
            header_spans: Vec::new(),
            local_body_buf: Vec::new(),
            cached_routes: [None, None, None, None],
            cache_insert_idx: 0,
            keepalive_sleep: None,
            sleep_armed_until: None,
        }
    }

    fn acquire() -> Self {
        TL_H1_SCRATCH_POOL.with(|cell| cell.borrow_mut().pop().unwrap_or_else(Self::new))
    }

    fn release(mut self) {
        self.read_buf.clear();
        self.write_buf.clear();
        self.header_spans.clear();
        self.local_body_buf.clear();
        if self.read_buf.capacity() > MAX_POOLED_BUF_CAP {
            self.read_buf = BytesMut::with_capacity(INITIAL_READ_BUF_CAP);
        }
        if self.write_buf.capacity() > MAX_POOLED_BUF_CAP {
            self.write_buf = BytesMut::new();
        }
        if self.local_body_buf.capacity() > MAX_POOLED_BUF_CAP {
            self.local_body_buf = Vec::new();
        }
        TL_H1_SCRATCH_POOL.with(|cell| {
            let mut pool = cell.borrow_mut();
            if pool.len() < MAX_POOLED_SCRATCH_PER_THREAD {
                pool.push(self);
            }
        });
    }
}

struct TlH1ExecScratch {
    mod_resp: ModuleResponse,
    tx_buf: BytesMut,
}

impl TlH1ExecScratch {
    fn new() -> Self {
        Self {
            mod_resp: ModuleResponse::new(),
            tx_buf: BytesMut::with_capacity(COALESCE_RESPONSE_MAX_BYTES + 512),
        }
    }
}

thread_local! {
    static TL_H1_SCRATCH_POOL: RefCell<Vec<H1ConnScratch>> = const { RefCell::new(Vec::new()) };
    static TL_H1_EXEC_SCRATCH: RefCell<TlH1ExecScratch> =
        RefCell::new(TlH1ExecScratch::new());
}

/// Drops cached per-thread HTTP/1.1 scratch buffers when an IO worker thread shuts down.
pub fn clear_thread_local_h1_scratch() {
    let _ = TL_H1_SCRATCH_POOL.try_with(|cell| {
        if let Ok(mut pool) = cell.try_borrow_mut() {
            pool.clear();
        }
    });
    let _ = TL_H1_EXEC_SCRATCH.try_with(|cell| {
        if let Ok(mut exec) = cell.try_borrow_mut() {
            exec.mod_resp.clear();
            exec.mod_resp.trim_excess_capacity(0);
            exec.tx_buf = BytesMut::new();
        }
    });
}

enum ModuleExecOutcome {
    Done {
        status: StatusCode,
        resp_len: u64,
    },
    FlushPending {
        status: StatusCode,
        resp_len: u64,
        need_tls_flush: bool,
    },
    FlushWriteBuf {
        status: StatusCode,
        resp_len: u64,
        flood: bool,
    },
    WriteLargeBody {
        status: StatusCode,
        resp_len: u64,
        body: bytes::Bytes,
    },
    FatalErr,
}

#[inline]
fn try_write_all_nonblocking(
    stream: &mut DirectH1Stream,
    data: &[u8],
) -> io::Result<(usize, bool)> {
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
            Err(ref e) if e.kind() == io::ErrorKind::WouldBlock => return Ok((off, false)),
            Err(e) => return Err(e),
        }
    }
    if !stream.tls_wants_write() {
        return Ok((off, true));
    }
    match stream.try_flush_tls() {
        Ok(()) => Ok((off, true)),
        Err(ref e) if e.kind() == io::ErrorKind::WouldBlock => Ok((off, false)),
        Err(e) => Err(e),
    }
}

#[allow(
    clippy::too_many_arguments,
    clippy::too_many_lines,
    clippy::fn_params_excessive_bools
)]
fn finish_module_exec(
    client_stream: &mut DirectH1Stream,
    tl: &mut TlH1ExecScratch,
    write_buf: &mut BytesMut,
    read_buf_empty: bool,
    req_is_head: bool,
    client_ver_11: bool,
    close: bool,
    alt_svc_port: Option<u16>,
    pipeline_batch_count: &mut usize,
    pipeline_streak: &mut u32,
    batch_unix_secs: &mut Option<u64>,
) -> ModuleExecOutcome {
    let status = tl.mod_resp.status;
    let body_len = tl.mod_resp.body_len();
    let resp_len = body_len as u64;
    let effective_body_len = if req_is_head { 0 } else { body_len };
    let can_batch = !close
        && !read_buf_empty
        && effective_body_len <= COALESCE_RESPONSE_MAX_BYTES
        && *pipeline_batch_count + 1 < MAX_PIPELINED_BATCH
        && write_buf.len() + effective_body_len + 256 < MAX_PIPELINED_BATCH_BYTES;

    let outcome = if can_batch {
        if *pipeline_batch_count == 0 {
            write_buf.clear();
        }
        append_module_response_head(
            write_buf,
            &tl.mod_resp,
            client_ver_11,
            close,
            alt_svc_port,
            batch_unix_secs,
        );
        if effective_body_len > 0 {
            write_buf.extend_from_slice(tl.mod_resp.body_bytes());
        }
        *pipeline_batch_count += 1;
        *pipeline_streak = pipeline_streak.saturating_add(1);
        ModuleExecOutcome::Done { status, resp_len }
    } else if *pipeline_batch_count == 0 && effective_body_len <= COALESCE_RESPONSE_MAX_BYTES {
        tl.tx_buf.clear();
        append_module_response_head(
            &mut tl.tx_buf,
            &tl.mod_resp,
            client_ver_11,
            close,
            alt_svc_port,
            batch_unix_secs,
        );
        let write_res =
            if !req_is_head && let Some(framed) = tl.mod_resp.prepend_framed_head(&tl.tx_buf) {
                match try_write_all_nonblocking(client_stream, framed) {
                    Ok((written, true)) if written >= framed.len() => Ok(None),
                    Ok((written, flushed)) => {
                        write_buf.clear();
                        if written < framed.len() {
                            write_buf.extend_from_slice(&framed[written..]);
                        }
                        Ok(Some(!flushed))
                    }
                    Err(e) => Err(e),
                }
            } else {
                if effective_body_len > 0 {
                    tl.tx_buf.extend_from_slice(tl.mod_resp.body_bytes());
                }
                match try_write_all_nonblocking(client_stream, &tl.tx_buf) {
                    Ok((written, true)) if written >= tl.tx_buf.len() => Ok(None),
                    Ok((written, flushed)) => {
                        write_buf.clear();
                        if written < tl.tx_buf.len() {
                            write_buf.extend_from_slice(&tl.tx_buf[written..]);
                        }
                        Ok(Some(!flushed))
                    }
                    Err(e) => Err(e),
                }
            };
        match write_res {
            Ok(None) => ModuleExecOutcome::Done { status, resp_len },
            Ok(Some(need_tls_flush)) => ModuleExecOutcome::FlushPending {
                status,
                resp_len,
                need_tls_flush,
            },
            Err(_) => ModuleExecOutcome::FatalErr,
        }
    } else if *pipeline_batch_count > 0 && effective_body_len <= COALESCE_RESPONSE_MAX_BYTES {
        append_module_response_head(
            write_buf,
            &tl.mod_resp,
            client_ver_11,
            close,
            alt_svc_port,
            batch_unix_secs,
        );
        if effective_body_len > 0 {
            write_buf.extend_from_slice(tl.mod_resp.body_bytes());
        }
        let flood = *pipeline_streak > MAX_PIPELINE_FLOOD_STREAK;
        *pipeline_batch_count = 0;
        ModuleExecOutcome::FlushWriteBuf {
            status,
            resp_len,
            flood,
        }
    } else if *pipeline_batch_count == 0 {
        let body = if effective_body_len == 0 {
            bytes::Bytes::new()
        } else {
            bytes::Bytes::copy_from_slice(tl.mod_resp.body_bytes())
        };
        write_buf.clear();
        append_module_response_head(
            write_buf,
            &tl.mod_resp,
            client_ver_11,
            close,
            alt_svc_port,
            batch_unix_secs,
        );
        ModuleExecOutcome::WriteLargeBody {
            status,
            resp_len,
            body,
        }
    } else {
        // Rare: a large (> 16 KiB) response immediately following a pipelined batch.
        let flood = *pipeline_streak > MAX_PIPELINE_FLOOD_STREAK;
        append_module_response_head(
            write_buf,
            &tl.mod_resp,
            client_ver_11,
            close,
            alt_svc_port,
            batch_unix_secs,
        );
        if effective_body_len > 0 {
            write_buf.extend_from_slice(tl.mod_resp.body_bytes());
        }
        *pipeline_batch_count = 0;
        ModuleExecOutcome::FlushWriteBuf {
            status,
            resp_len,
            flood,
        }
    };
    tl.mod_resp.clear();
    if resp_len > MAX_POOLED_BUF_CAP as u64 {
        tl.mod_resp.trim_excess_capacity(MAX_POOLED_BUF_CAP);
    }
    if tl.tx_buf.capacity() > MAX_POOLED_BUF_CAP {
        tl.tx_buf = BytesMut::with_capacity(COALESCE_RESPONSE_MAX_BYTES + 512);
    }
    outcome
}

/// Non-blocking `std::io::{Read, Write}` adapter over `&TcpStream` avoiding `Waker::noop()`
/// polling through Tokio's `ScheduledIo` readiness waker slot inside `rustls`.
struct TryTcpIo<'a>(&'a TcpStream);

impl io::Read for TryTcpIo<'_> {
    #[inline]
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        self.0.try_read(buf)
    }
}

impl io::Write for TryTcpIo<'_> {
    #[inline]
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.0.try_write(buf)
    }

    #[inline]
    fn write_vectored(&mut self, bufs: &[IoSlice<'_>]) -> io::Result<usize> {
        self.0.try_write_vectored(bufs)
    }

    #[inline]
    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

/// Concrete two-variant transport avoiding generic async state-machine monomorphization bloat
/// across plain TCP and TLS HTTP/1.1 connections.
pub(crate) enum DirectH1Stream {
    Plain(TcpStream),
    Tls(Box<nozdormu_edge_tls::TlsStream<TcpStream>>),
}

impl DirectH1Stream {
    #[inline]
    const fn is_tls(&self) -> bool {
        matches!(self, Self::Tls(_))
    }

    #[inline]
    fn local_addr(&self) -> io::Result<SocketAddr> {
        match self {
            Self::Plain(s) => s.local_addr(),
            Self::Tls(s) => s.get_ref().0.local_addr(),
        }
    }

    #[inline]
    fn try_read_into(&mut self, buf: &mut BytesMut) -> io::Result<usize> {
        match self {
            Self::Plain(s) => s.try_read_buf(buf),
            Self::Tls(s) => {
                let (io, session) = s.get_mut();
                // 1. Drain any already-decrypted plaintext directly via `BufRead` (zero stack memset).
                let mut reader = session.reader();
                match reader.fill_buf() {
                    Ok([]) => {}
                    Ok(chunk) => {
                        let n = chunk.len();
                        buf.extend_from_slice(chunk);
                        reader.consume(n);
                        return Ok(n);
                    }
                    Err(ref e) if e.kind() == io::ErrorKind::WouldBlock => {}
                    Err(e) => return Err(e),
                }
                // 2. Pull fresh TLS records directly via `TcpStream::try_read`.
                loop {
                    let read_tls = session.read_tls(&mut TryTcpIo(io))?;
                    if read_tls == 0 {
                        return Ok(0);
                    }
                    session
                        .process_new_packets()
                        .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
                    let mut reader = session.reader();
                    match reader.fill_buf() {
                        Ok([]) => {}
                        Ok(chunk) => {
                            let n = chunk.len();
                            buf.extend_from_slice(chunk);
                            reader.consume(n);
                            return Ok(n);
                        }
                        Err(ref e) if e.kind() == io::ErrorKind::WouldBlock => {}
                        Err(e) => return Err(e),
                    }
                }
            }
        }
    }

    #[inline]
    async fn read_into(&mut self, buf: &mut BytesMut) -> io::Result<usize> {
        match self {
            Self::Plain(s) => s.read_buf(buf).await,
            Self::Tls(s) => loop {
                let res = {
                    let (io, session) = s.get_mut();
                    let mut out = None;
                    let mut reader = session.reader();
                    match reader.fill_buf() {
                        Ok([]) => {}
                        Ok(chunk) => {
                            let n = chunk.len();
                            buf.extend_from_slice(chunk);
                            reader.consume(n);
                            out = Some(Ok(n));
                        }
                        Err(ref e) if e.kind() == io::ErrorKind::WouldBlock => {}
                        Err(e) => out = Some(Err(e)),
                    }
                    if let Some(r) = out {
                        r
                    } else {
                        loop {
                            match session.read_tls(&mut TryTcpIo(io)) {
                                Ok(0) => break Ok(0),
                                Ok(_) => {
                                    if let Err(e) = session.process_new_packets() {
                                        break Err(io::Error::new(io::ErrorKind::InvalidData, e));
                                    }
                                    let mut reader = session.reader();
                                    match reader.fill_buf() {
                                        Ok([]) => {}
                                        Ok(chunk) => {
                                            let n = chunk.len();
                                            buf.extend_from_slice(chunk);
                                            reader.consume(n);
                                            break Ok(n);
                                        }
                                        Err(ref e) if e.kind() == io::ErrorKind::WouldBlock => {}
                                        Err(e) => break Err(e),
                                    }
                                }
                                Err(e) => break Err(e),
                            }
                        }
                    }
                };
                match res {
                    Err(ref e) if e.kind() == io::ErrorKind::WouldBlock => {
                        s.get_ref().0.readable().await?;
                    }
                    other => return other,
                }
            },
        }
    }

    /// Awaits socket readability after a prior `try_read_into` returned `WouldBlock`, avoiding
    /// a redundant `read() -> EAGAIN` kernel syscall on TLS streams.
    #[inline]
    async fn wait_and_read_into(&mut self, buf: &mut BytesMut) -> io::Result<usize> {
        match self {
            Self::Plain(s) => s.read_buf(buf).await,
            Self::Tls(_) => loop {
                if let Self::Tls(s) = self {
                    s.get_ref().0.readable().await?;
                }
                match self.try_read_into(buf) {
                    Err(ref e) if e.kind() == io::ErrorKind::WouldBlock => {}
                    other => return other,
                }
            },
        }
    }

    #[inline]
    fn try_write_slice(&mut self, data: &[u8]) -> io::Result<usize> {
        match self {
            Self::Plain(s) => s.try_write(data),
            Self::Tls(s) => {
                if data.is_empty() {
                    return Ok(0);
                }
                let (io, session) = s.get_mut();
                let mut written = session.writer().write(data)?;
                let mut hit_would_block = false;
                while session.wants_write() {
                    match session.write_tls(&mut TryTcpIo(io)) {
                        Ok(0) => return Err(io::Error::from(io::ErrorKind::WriteZero)),
                        Ok(_) => {}
                        Err(ref e) if e.kind() == io::ErrorKind::WouldBlock => {
                            hit_would_block = true;
                            break;
                        }
                        Err(e) => return Err(e),
                    }
                }
                if written == 0 {
                    if !hit_would_block {
                        written = session.writer().write(data)?;
                        while session.wants_write() {
                            match session.write_tls(&mut TryTcpIo(io)) {
                                Ok(0) => return Err(io::Error::from(io::ErrorKind::WriteZero)),
                                Ok(_) => {}
                                Err(ref e) if e.kind() == io::ErrorKind::WouldBlock => break,
                                Err(e) => return Err(e),
                            }
                        }
                    }
                    if written == 0 {
                        return Err(io::Error::from(io::ErrorKind::WouldBlock));
                    }
                }
                Ok(written)
            }
        }
    }

    #[inline]
    fn tls_wants_write(&self) -> bool {
        match self {
            Self::Plain(_) => false,
            Self::Tls(s) => s.get_ref().1.wants_write(),
        }
    }

    #[inline]
    fn try_flush_tls(&mut self) -> io::Result<()> {
        match self {
            Self::Plain(_) => Ok(()),
            Self::Tls(s) => {
                let (io, session) = s.get_mut();
                while session.wants_write() {
                    match session.write_tls(&mut TryTcpIo(io)) {
                        Ok(0) => return Err(io::Error::from(io::ErrorKind::WriteZero)),
                        Ok(_) => {}
                        Err(e) => return Err(e),
                    }
                }
                Ok(())
            }
        }
    }

    #[inline]
    fn try_write_pair(&mut self, a: &[u8], b: &[u8]) -> io::Result<usize> {
        match self {
            Self::Plain(s) => {
                let slices = [IoSlice::new(a), IoSlice::new(b)];
                s.try_write_vectored(&slices)
            }
            Self::Tls(s) => {
                if a.is_empty() && b.is_empty() {
                    return Ok(0);
                }
                let (io, session) = s.get_mut();
                let mut written = if a.is_empty() {
                    0
                } else {
                    session.writer().write(a)?
                };
                if written == a.len() && !b.is_empty() {
                    written += session.writer().write(b)?;
                }
                let mut hit_would_block = false;
                while session.wants_write() {
                    match session.write_tls(&mut TryTcpIo(io)) {
                        Ok(0) => return Err(io::Error::from(io::ErrorKind::WriteZero)),
                        Ok(_) => {}
                        Err(ref e) if e.kind() == io::ErrorKind::WouldBlock => {
                            hit_would_block = true;
                            break;
                        }
                        Err(e) => return Err(e),
                    }
                }
                if written == 0 {
                    if !hit_would_block {
                        written = if a.is_empty() {
                            0
                        } else {
                            session.writer().write(a)?
                        };
                        if written == a.len() && !b.is_empty() {
                            written += session.writer().write(b)?;
                        }
                        while session.wants_write() {
                            match session.write_tls(&mut TryTcpIo(io)) {
                                Ok(0) => return Err(io::Error::from(io::ErrorKind::WriteZero)),
                                Ok(_) => {}
                                Err(ref e) if e.kind() == io::ErrorKind::WouldBlock => break,
                                Err(e) => return Err(e),
                            }
                        }
                    }
                    if written == 0 {
                        return Err(io::Error::from(io::ErrorKind::WouldBlock));
                    }
                }
                Ok(written)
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

const INITIAL_READ_BUF_CAP: usize = 4 * 1024;
const MEDIUM_READ_BUF_CAP: usize = 72 * 1024;
const STREAM_READ_BUF_CAP: usize = 128 * 1024;
const MAX_RETAINED_BUF_CAP: usize = 256 * 1024;
const MAX_COALESCE_BODY_BYTES: usize = 128 * 1024;
const MAX_HEADER_BYTES: usize = 64 * 1024;
const MAX_TRAILER_BYTES: usize = 16 * 1024;
const MAX_TRAILER_LINES: usize = 64;
const MAX_CHUNK_EXT_BYTES: usize = 4 * 1024;
const MAX_STACK_HEADERS: usize = 128;
const MAX_HEAP_HEADERS: usize = 256;
const FALLBACK_IDLE_IO_TIMEOUT: Duration = Duration::from_secs(120);
const IDLE_KEEPALIVE_TIMEOUT: Duration = Duration::from_secs(15);
const PRESSURE_KEEPALIVE_TIMEOUT: Duration = Duration::from_millis(200);
const HEADER_READ_DEADLINE: Duration = Duration::from_secs(10);
const BODY_READ_DEADLINE: Duration = Duration::from_secs(15);
const BODY_STALL_TIMEOUT: Duration = Duration::from_secs(8);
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
    Exact(smallvec::SmallVec<[u8; 48]>),
    LeafPrefix(smallvec::SmallVec<[u8; 48]>),
}

impl CachedPathMatcher {
    #[inline]
    fn matches_bytes(&self, path: &[u8]) -> bool {
        match self {
            Self::Any => true,
            Self::Exact(p) => p.as_slice() == path,
            Self::LeafPrefix(prefix) => {
                let p = prefix.as_slice();
                path.starts_with(p) && (path.len() == p.len() || path[p.len()] == b'/')
            }
        }
    }
}

/// Connection-local cached route eliminating per-request `SiteId`/`UpstreamPoolId` String clones,
/// `SiteTable` lookups, `Arc<UpstreamPool>` atomic refcount bumps, and WAF profile lookups on
/// steady-state keep-alive.
struct CachedRoute {
    pipeline_id: u64,
    local_port: u16,
    is_tls: bool,
    raw_sni: smallvec::SmallVec<[u8; 32]>,
    sites_epoch: u64,
    pools_epoch: u64,
    waf_epoch: u64,
    is_wildcard_only: bool,
    raw_host: smallvec::SmallVec<[u8; 32]>,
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
pub(crate) async fn serve_direct_h1_connection(
    client_stream: TcpStream,
    client_addr: SocketAddr,
    local_addr: SocketAddr,
    drain_rx: watch::Receiver<bool>,
    conn_guard: crate::server::ConnGuard,
) {
    serve_direct_h1_stream(
        DirectH1Stream::Plain(client_stream),
        client_addr,
        local_addr,
        false,
        None,
        conn_guard,
        drain_rx,
    )
    .await;
}

/// Serves an already-accepted TLS HTTP/1.1 TCP connection using the direct zero-`HeaderMap` path,
/// guaranteeing TLS `close_notify` on exit and lossless Hyper fallback when required.
#[allow(clippy::too_many_arguments)]
pub(crate) async fn serve_direct_h1_tls_connection(
    mut client_stream: nozdormu_edge_tls::TlsStream<TcpStream>,
    client_addr: SocketAddr,
    local_addr: SocketAddr,
    tls_sni: Option<String>,
    drain_rx: watch::Receiver<bool>,
    conn_guard: crate::server::ConnGuard,
) {
    client_stream.get_mut().1.set_buffer_limit(Some(96 * 1024));
    serve_direct_h1_stream(
        DirectH1Stream::Tls(Box::new(client_stream)),
        client_addr,
        local_addr,
        true,
        tls_sni,
        conn_guard,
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
    conn_guard: crate::server::ConnGuard,
    mut drain_rx: watch::Receiver<bool>,
) {
    if let Some(prefix) = run_direct_h1_loop(
        &mut client_stream,
        client_addr,
        local_addr,
        is_tls,
        tls_sni.as_deref(),
        conn_guard.pipeline(),
        &mut drain_rx,
    )
    .await
    {
        let pipeline = Arc::clone(conn_guard.pipeline());
        drop(conn_guard);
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
    #[allow(clippy::large_enum_variant)]
    enum RouteRefresh {
        Ok(CachedRoute),
        Unknown,
        FallbackToHyper,
        PoolMissing(SiteId, UpstreamPoolId),
        ModuleMissing(SiteId, String),
    }

    type FastSliceResult<'a> = Result<(&'a [u8], usize, bool), &'static [u8]>;

    let mut scratch = H1ConnScratch::acquire();
    let mut target_read_cap = INITIAL_READ_BUF_CAP;

    if *drain_rx.borrow() {
        scratch.release();
        return None;
    }

    let mut ip_buf = [0u8; 48];
    let mut ip_len: Option<usize> = None;
    let mut local_ip_buf = [0u8; 48];
    let mut local_ip_len: Option<usize> = None;

    let mut retain_large_buf = false;
    let mut pipeline_batch_count: usize = 0;
    let mut pipeline_streak: u32 = 0;
    let mut batch_unix_secs: Option<u64> = None;
    let mut host_stack = [0u8; 256];
    let mut skip_header_spans = true;
    let mut timer_rearm_skip: u8 = 0;

    let fallback_prefix: Option<BytesMut> = 'conn: loop {
        if is_draining(drain_rx) {
            if pipeline_batch_count > 0 && !scratch.write_buf.is_empty() {
                let _ = write_with_timeout(client_stream, &scratch.write_buf).await;
                scratch.write_buf.clear();
            }
            break None;
        }
        // Only shrink buffers if they exceeded MAX_RETAINED_BUF_CAP while completely empty
        // and the connection is not actively streaming `> 128 KiB` WAF-inspected bodies.
        if scratch.read_buf.is_empty()
            && scratch.read_buf.capacity() > MAX_RETAINED_BUF_CAP
            && !retain_large_buf
        {
            scratch.read_buf = BytesMut::with_capacity(target_read_cap.min(STREAM_READ_BUF_CAP));
        }

        // Flush any buffered pipelined responses if we have no more complete buffered bytes waiting.
        if pipeline_batch_count > 0 && !scratch.write_buf.is_empty() && scratch.read_buf.is_empty()
        {
            if write_with_timeout_checked(
                client_stream,
                &scratch.write_buf,
                pipeline_streak > MAX_PIPELINE_FLOOD_STREAK,
            )
            .await
            .is_err()
            {
                break None;
            }
            scratch.write_buf.clear();
            pipeline_batch_count = 0;
        }

        if pipeline_batch_count == 0 {
            batch_unix_secs = None;
        }
        // Wait for at least one complete HTTP/1.x request head in `read_buf`, activating
        // single-pass parsing for both pipelined and non-pipelined common requests.
        let known_host = scratch.cached_routes[0]
            .as_ref()
            .map_or(&[][..], |r| r.raw_host.as_slice());
        let head_res = read_next_request_head(
            client_stream,
            &mut scratch.read_buf,
            &mut scratch.write_buf,
            target_read_cap,
            skip_header_spans,
            known_host,
            &mut scratch.keepalive_sleep,
            &mut scratch.sleep_armed_until,
            &mut timer_rearm_skip,
            drain_rx,
            pipeline,
            &mut pipeline_batch_count,
            &mut pipeline_streak,
        )
        .await;
        let (hdr_len, collected_spans, parsed) = match head_res {
            ReadReqHeadOutcome::ReadyFast(len, p) => (len, false, p),
            ReadReqHeadOutcome::Ready(len) => {
                // Fast single-pass zero-`memset` inspection & decision without allocating `HeaderMap`.
                let collected_spans = !skip_header_spans;
                let parsed = match parse_and_classify_request_into(
                    &scratch.read_buf[..len],
                    &mut scratch.header_spans,
                    collected_spans,
                ) {
                    Ok(p) => p,
                    Err(ClassifyError::BadRequest) => {
                        if pipeline_batch_count > 0 && !scratch.write_buf.is_empty() {
                            let _ = write_with_timeout(client_stream, &scratch.write_buf).await;
                            scratch.write_buf.clear();
                        }
                        let _ = write_with_timeout(client_stream, BAD_REQUEST_RESP).await;
                        break None;
                    }
                    Err(ClassifyError::HeadersTooLarge) => {
                        if pipeline_batch_count > 0 && !scratch.write_buf.is_empty() {
                            let _ = write_with_timeout(client_stream, &scratch.write_buf).await;
                            scratch.write_buf.clear();
                        }
                        let _ = write_with_timeout(client_stream, HEADERS_TOO_LARGE_RESP).await;
                        break None;
                    }
                    Err(ClassifyError::VersionNotSupported) => {
                        if pipeline_batch_count > 0 && !scratch.write_buf.is_empty() {
                            let _ = write_with_timeout(client_stream, &scratch.write_buf).await;
                            scratch.write_buf.clear();
                        }
                        let _ = write_with_timeout(client_stream, VERSION_NOT_SUPPORTED_RESP).await;
                        break None;
                    }
                    Err(ClassifyError::NotImplemented) => {
                        if pipeline_batch_count > 0 && !scratch.write_buf.is_empty() {
                            let _ = write_with_timeout(client_stream, &scratch.write_buf).await;
                            scratch.write_buf.clear();
                        }
                        let _ = write_with_timeout(client_stream, NOT_IMPLEMENTED_RESP).await;
                        break None;
                    }
                    Err(ClassifyError::ExpectationFailed) => {
                        if pipeline_batch_count > 0 && !scratch.write_buf.is_empty() {
                            let _ = write_with_timeout(client_stream, &scratch.write_buf).await;
                            scratch.write_buf.clear();
                        }
                        let _ = write_with_timeout(client_stream, EXPECTATION_FAILED_RESP).await;
                        break None;
                    }
                    Err(ClassifyError::FallbackToHyper) => {
                        if pipeline_batch_count > 0 && !scratch.write_buf.is_empty() {
                            let _ = write_with_timeout(client_stream, &scratch.write_buf).await;
                            scratch.write_buf.clear();
                        }
                        break Some(std::mem::take(&mut scratch.read_buf));
                    }
                };
                (len, collected_spans, parsed)
            }
            ReadReqHeadOutcome::Eof | ReadReqHeadOutcome::Drained => break None,
            ReadReqHeadOutcome::BadRequest => {
                if pipeline_batch_count > 0 && !scratch.write_buf.is_empty() {
                    let _ = write_with_timeout(client_stream, &scratch.write_buf).await;
                    scratch.write_buf.clear();
                }
                let _ = write_with_timeout(client_stream, BAD_REQUEST_RESP).await;
                break None;
            }
            ReadReqHeadOutcome::HeadersTooLarge => {
                if pipeline_batch_count > 0 && !scratch.write_buf.is_empty() {
                    let _ = write_with_timeout(client_stream, &scratch.write_buf).await;
                    scratch.write_buf.clear();
                }
                let _ = write_with_timeout(client_stream, HEADERS_TOO_LARGE_RESP).await;
                break None;
            }
            ReadReqHeadOutcome::Timeout => {
                if pipeline_batch_count > 0 && !scratch.write_buf.is_empty() {
                    let _ = write_with_timeout(client_stream, &scratch.write_buf).await;
                    scratch.write_buf.clear();
                }
                let _ = write_with_timeout(client_stream, REQUEST_TIMEOUT_RESP).await;
                break None;
            }
        };

        // Fall back losslessly if runtime state changed, mesh routing is active, or rare feature is hit.
        if !pipeline.is_direct_h1_eligible()
            || (is_tls && pipeline.has_automatic_https())
            || pipeline.upstreams().has_mesh_relay()
            || parsed.needs_hyper_fallback
        {
            if pipeline_batch_count > 0 && !scratch.write_buf.is_empty() {
                let _ = write_with_timeout(client_stream, &scratch.write_buf).await;
                scratch.write_buf.clear();
            }
            break Some(std::mem::take(&mut scratch.read_buf));
        }

        if !pipeline.is_data_plane_ready() {
            if pipeline_batch_count > 0 && !scratch.write_buf.is_empty() {
                let _ = write_with_timeout(client_stream, &scratch.write_buf).await;
                scratch.write_buf.clear();
            }
            let _ = client_stream.write_all(NOT_READY_CLOSE_RESP).await;
            break None;
        }

        // Promote non-shrinking read buffer target only on genuinely large Content-Length bodies.
        if let Some(cl) = parsed.content_length {
            if cl > 128 * 1024 {
                target_read_cap = target_read_cap.max(STREAM_READ_BUF_CAP);
            } else if cl > 16 * 1024 {
                target_read_cap = target_read_cap.max(MEDIUM_READ_BUF_CAP);
            }
        }

        let needs_telemetry = pipeline.telemetry().is_some();
        let start = if needs_telemetry && should_sample_latency() {
            Some(Instant::now())
        } else {
            None
        };

        // Snapshot metadata strictly as Copy spans/scalars (zero borrows into `read_buf`).
        let method_span = parsed.method_span;
        let origin_path_span = parsed.origin_path_span;
        let host_span = parsed.host_span;
        let accept_enc_span = parsed.accept_encoding_span;
        let range_span = parsed.range_span;
        let method_len = method_span.end - method_span.start;
        let mut method_stack = [0u8; 24];
        let method_bytes: &[u8] =
            if matches!(parsed.query_split, QuerySplit::None | QuerySplit::At(_)) {
                if method_len == 3 { b"GET" } else { b"POST" }
            } else {
                let method_slice_tmp = &scratch.read_buf[method_span.start..method_span.end];
                let copy_len = method_slice_tmp.len().min(method_stack.len());
                method_stack[..copy_len].copy_from_slice(&method_slice_tmp[..copy_len]);
                &method_stack[..copy_len]
            };
        let req_is_head = method_bytes == b"HEAD";
        let client_keep_alive = parsed.client_keep_alive;
        let client_ver_11 = parsed.version == 1;
        let req_cl = parsed.content_length;
        let req_chunked = parsed.is_chunked;
        let uri_auth_span = parsed.uri_auth_span;
        let has_dynamic_connection_hops = parsed.has_dynamic_connection_hops;
        let has_expect_continue = parsed.has_expect_continue;

        let raw_host_bytes: &[u8] = if let Some(hs) = host_span {
            &scratch.read_buf[hs.start..hs.end]
        } else if is_tls && let Some(sni) = tls_sni {
            sni.as_bytes()
        } else {
            b""
        };

        // Fast zero-alloc 4-slot route cache lookup comparing raw `Host:` bytes directly.
        let upstreams_mgr = pipeline.upstreams();
        let cur_pipeline_id = pipeline.id();
        let cur_local_port = local_addr.port();
        let tls_sni_bytes: &[u8] = tls_sni.map_or(b"", str::as_bytes);
        let cur_sites_epoch = pipeline.sites_epoch();
        let cur_pools_epoch = upstreams_mgr.epoch();
        let cur_waf_epoch = pipeline.waf_epoch();
        let req_query_sep: Option<usize> = {
            let raw_pq = &scratch.read_buf[origin_path_span.start..origin_path_span.end];
            match parsed.query_split {
                QuerySplit::At(i) => Some(i),
                QuerySplit::None => None,
                QuerySplit::Unknown => memchr::memchr(b'?', raw_pq),
            }
        };
        let req_path_bytes = {
            let raw_pq = &scratch.read_buf[origin_path_span.start..origin_path_span.end];
            req_query_sep.map_or(raw_pq, |i| &raw_pq[..i])
        };
        let mut hit_idx: Option<usize> = None;
        for (idx, slot) in scratch.cached_routes.iter().enumerate() {
            if let Some(r) = slot.as_ref()
                && r.pipeline_id == cur_pipeline_id
                && r.local_port == cur_local_port
                && r.is_tls == is_tls
                && r.raw_sni.as_slice() == tls_sni_bytes
                && r.sites_epoch == cur_sites_epoch
                && r.pools_epoch == cur_pools_epoch
                && r.waf_epoch == cur_waf_epoch
                && (r.is_wildcard_only || r.raw_host.as_slice() == raw_host_bytes)
                && r.path_matcher.matches_bytes(req_path_bytes)
            {
                hit_idx = Some(idx);
                break;
            }
        }

        // Only normalize host bytes on cache miss or when entering Upstream/WAF paths.
        let mut host_overflow: Option<String> = None;
        let mut host_bytes_opt: Option<&[u8]> = None;

        let route_idx = if let Some(idx) = hit_idx {
            idx
        } else {
            let hb: &[u8] = if let Some(hs) = host_span {
                let raw_host = &scratch.read_buf[hs.start..hs.end];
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
            host_bytes_opt = Some(hb);
            let host_str = std::str::from_utf8(hb).unwrap_or("");
            let raw_host_sv = smallvec::SmallVec::from_slice(raw_host_bytes);

            let req_path_slice = std::str::from_utf8(req_path_bytes).unwrap_or("/");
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
                            CachedPathMatcher::LeafPrefix(smallvec::SmallVec::from_slice(
                                &req_path_slice.as_bytes()[..m.matched_prefix_len],
                            ))
                        } else {
                            CachedPathMatcher::Exact(smallvec::SmallVec::from_slice(
                                req_path_slice.as_bytes(),
                            ))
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
                            pipeline_id: cur_pipeline_id,
                            local_port: cur_local_port,
                            is_tls,
                            raw_sni: smallvec::SmallVec::from_slice(tls_sni_bytes),
                            sites_epoch: cur_sites_epoch,
                            pools_epoch: cur_pools_epoch,
                            waf_epoch: cur_waf_epoch,
                            is_wildcard_only: false,
                            raw_host: raw_host_sv,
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
                            pipeline_id: cur_pipeline_id,
                            local_port: cur_local_port,
                            is_tls,
                            raw_sni: smallvec::SmallVec::from_slice(tls_sni_bytes),
                            sites_epoch: cur_sites_epoch,
                            pools_epoch: cur_pools_epoch,
                            waf_epoch: cur_waf_epoch,
                            is_wildcard_only: false,
                            raw_host: raw_host_sv,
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
                        pipeline_id: cur_pipeline_id,
                        local_port: cur_local_port,
                        is_tls,
                        raw_sni: smallvec::SmallVec::from_slice(tls_sni_bytes),
                        sites_epoch: cur_sites_epoch,
                        pools_epoch: cur_pools_epoch,
                        waf_epoch: cur_waf_epoch,
                        is_wildcard_only: false,
                        raw_host: raw_host_sv,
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
                        pipeline_id: cur_pipeline_id,
                        local_port: cur_local_port,
                        is_tls,
                        raw_sni: smallvec::SmallVec::from_slice(tls_sni_bytes),
                        sites_epoch: cur_sites_epoch,
                        pools_epoch: cur_pools_epoch,
                        waf_epoch: cur_waf_epoch,
                        is_wildcard_only: is_wc,
                        raw_host: if is_wc {
                            smallvec::SmallVec::new()
                        } else {
                            raw_host_sv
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
                    let slot = scratch.cache_insert_idx & 3;
                    scratch.cache_insert_idx = scratch.cache_insert_idx.wrapping_add(1);
                    scratch.cached_routes[slot] = Some(route);
                    slot
                }
                RouteRefresh::Unknown => {
                    if pipeline_batch_count > 0 && !scratch.write_buf.is_empty() {
                        let _ = write_with_timeout(client_stream, &scratch.write_buf).await;
                        scratch.write_buf.clear();
                        pipeline_batch_count = 0;
                    }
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
                        break None;
                    }
                    if !discard_request_body_after_early_reply(
                        client_stream,
                        &mut scratch.read_buf,
                        hdr_len,
                        req_cl,
                        req_chunked,
                    )
                    .await
                    {
                        break None;
                    }
                    continue;
                }
                RouteRefresh::FallbackToHyper => {
                    if pipeline_batch_count > 0 && !scratch.write_buf.is_empty() {
                        let _ = write_with_timeout(client_stream, &scratch.write_buf).await;
                        scratch.write_buf.clear();
                    }
                    break Some(std::mem::take(&mut scratch.read_buf));
                }
                RouteRefresh::ModuleMissing(site_id, mod_name) => {
                    if pipeline_batch_count > 0 && !scratch.write_buf.is_empty() {
                        let _ = write_with_timeout(client_stream, &scratch.write_buf).await;
                        scratch.write_buf.clear();
                    }
                    let msg = format!("route target not available: {mod_name}");
                    let _ = write_plain_error(
                        client_stream,
                        &mut scratch.write_buf,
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
                    break None;
                }
                RouteRefresh::PoolMissing(site_id, pool_id) => {
                    if pipeline_batch_count > 0 && !scratch.write_buf.is_empty() {
                        let _ = write_with_timeout(client_stream, &scratch.write_buf).await;
                        scratch.write_buf.clear();
                    }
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
                        &mut scratch.write_buf,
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
                    break None;
                }
            }
        };

        let Some(route_ref) = scratch.cached_routes[route_idx].as_ref() else {
            break None;
        };
        let site_id = &route_ref.site_id;
        let alt_svc_port = if is_tls && route_ref.h3_alt_svc {
            pipeline.h3_alt_svc_port()
        } else {
            None
        };
        let pool_arc = match &route_ref.target {
            DirectRouteTarget::Upstream(pool) => {
                if pipeline_batch_count > 0 && !scratch.write_buf.is_empty() {
                    if write_with_timeout(client_stream, &scratch.write_buf)
                        .await
                        .is_err()
                    {
                        break None;
                    }
                    scratch.write_buf.clear();
                    pipeline_batch_count = 0;
                }
                if has_expect_continue {
                    break Some(std::mem::take(&mut scratch.read_buf));
                }
                pool
            }
            DirectRouteTarget::Static(static_server) => {
                skip_header_spans = true;
                let accept_enc = accept_enc_span.and_then(|s| {
                    std::str::from_utf8(trim_ascii(&scratch.read_buf[s.start..s.end])).ok()
                });
                let range_hdr = range_span.and_then(|s| {
                    std::str::from_utf8(trim_ascii(&scratch.read_buf[s.start..s.end])).ok()
                });
                if let Some(rh) = range_hdr
                    && memchr::memchr_iter(b',', rh.as_bytes())
                        .take(MAX_RANGE_COMMAS + 1)
                        .count()
                        > MAX_RANGE_COMMAS
                {
                    if pipeline_batch_count > 0 && !scratch.write_buf.is_empty() {
                        let _ = write_with_timeout(client_stream, &scratch.write_buf).await;
                        scratch.write_buf.clear();
                    }
                    let _ =
                        write_with_timeout(client_stream, RANGE_NOT_SATISFIABLE_CLOSE_RESP).await;
                    break None;
                }
                let req_path_str = std::str::from_utf8(req_path_bytes).unwrap_or("/");
                if method_bytes == b"GET"
                    && range_hdr.is_none()
                    && !has_expect_continue
                    && req_cl.is_none()
                    && !req_chunked
                    && client_keep_alive
                    && client_ver_11
                    && !needs_telemetry
                    && pipeline_batch_count == 0
                    && scratch.read_buf.len() <= hdr_len
                {
                    enum FastStaticWriteOutcome {
                        Complete,
                        FlushOnly,
                        Partial {
                            off_a: usize,
                            off_b: usize,
                            body_rem: Option<bytes::Bytes>,
                        },
                        Fatal,
                    }
                    let fast_res = static_server.try_with_fast_ok(
                        req_path_str,
                        accept_enc,
                        |head_prefix, body_bytes| {
                            let body = body_bytes.as_ref();
                            let is_tls = client_stream.is_tls();
                            if is_tls {
                                return TL_H1_EXEC_SCRATCH.with(|cell| {
                                    let mut tl = cell.borrow_mut();
                                    let tx = &mut tl.tx_buf;
                                    tx.clear();
                                    let head_est = head_prefix.len() + 64;
                                    tx.reserve(head_est.max(TLS_MAX_PLAINTEXT_RECORD));
                                    tx.extend_from_slice(head_prefix);
                                    write_cached_http_date_header_with_now(
                                        tx,
                                        &mut batch_unix_secs,
                                    );
                                    if let Some(port) = alt_svc_port {
                                        tx.extend_from_slice(b"alt-svc: h3=\":");
                                        push_decimal_u64(tx, u64::from(port));
                                        tx.extend_from_slice(b"\"; ma=86400\r\n");
                                    }
                                    tx.extend_from_slice(b"\r\n");
                                    if body.is_empty() {
                                        return match try_write_all_nonblocking(client_stream, tx) {
                                            Ok((w, true)) if w >= tx.len() => {
                                                FastStaticWriteOutcome::Complete
                                            }
                                            Ok((w, false)) if w >= tx.len() => {
                                                FastStaticWriteOutcome::FlushOnly
                                            }
                                            Ok((w, _)) => {
                                                scratch.write_buf.clear();
                                                scratch.write_buf.extend_from_slice(&tx[w..]);
                                                FastStaticWriteOutcome::Partial {
                                                    off_a: 0,
                                                    off_b: 0,
                                                    body_rem: None,
                                                }
                                            }
                                            Err(_) => FastStaticWriteOutcome::Fatal,
                                        };
                                    }
                                    // Coalesce response headers with the body up to a full 16 KiB
                                    // TLS record so rustls emits a single AEAD record instead of a
                                    // separate tiny header record (eliminating ~50% of records on
                                    // small/medium static assets).
                                    let take = TLS_MAX_PLAINTEXT_RECORD
                                        .saturating_sub(tx.len())
                                        .min(body.len());
                                    if take > 0 {
                                        tx.extend_from_slice(&body[..take]);
                                    }
                                    if take >= body.len() {
                                        return match try_write_all_nonblocking(client_stream, tx) {
                                            Ok((w, true)) if w >= tx.len() => {
                                                FastStaticWriteOutcome::Complete
                                            }
                                            Ok((w, false)) if w >= tx.len() => {
                                                FastStaticWriteOutcome::FlushOnly
                                            }
                                            Ok((w, _)) => {
                                                scratch.write_buf.clear();
                                                scratch.write_buf.extend_from_slice(&tx[w..]);
                                                FastStaticWriteOutcome::Partial {
                                                    off_a: 0,
                                                    off_b: 0,
                                                    body_rem: None,
                                                }
                                            }
                                            Err(_) => FastStaticWriteOutcome::Fatal,
                                        };
                                    }
                                    let mut off_a = 0usize;
                                    let mut off_b = take;
                                    let a = tx.as_ref();
                                    while off_a < a.len() {
                                        match client_stream
                                            .try_write_pair(&a[off_a..], &body[off_b..])
                                        {
                                            Ok(0) => return FastStaticWriteOutcome::Fatal,
                                            Ok(n) => {
                                                let take_a = n.min(a.len() - off_a);
                                                off_a += take_a;
                                                off_b += n - take_a;
                                            }
                                            Err(ref e) if e.kind() == io::ErrorKind::WouldBlock => {
                                                scratch.write_buf.clear();
                                                scratch.write_buf.extend_from_slice(&a[off_a..]);
                                                return FastStaticWriteOutcome::Partial {
                                                    off_a: 0,
                                                    off_b,
                                                    body_rem: Some(body_bytes.clone()),
                                                };
                                            }
                                            Err(_) => return FastStaticWriteOutcome::Fatal,
                                        }
                                    }
                                    while off_b < body.len() {
                                        match client_stream.try_write_slice(&body[off_b..]) {
                                            Ok(0) => return FastStaticWriteOutcome::Fatal,
                                            Ok(n) => off_b += n,
                                            Err(ref e) if e.kind() == io::ErrorKind::WouldBlock => {
                                                scratch.write_buf.clear();
                                                return FastStaticWriteOutcome::Partial {
                                                    off_a: 0,
                                                    off_b,
                                                    body_rem: Some(body_bytes.clone()),
                                                };
                                            }
                                            Err(_) => return FastStaticWriteOutcome::Fatal,
                                        }
                                    }
                                    if !client_stream.tls_wants_write() {
                                        return FastStaticWriteOutcome::Complete;
                                    }
                                    match client_stream.try_flush_tls() {
                                        Ok(()) => FastStaticWriteOutcome::Complete,
                                        Err(ref e) if e.kind() == io::ErrorKind::WouldBlock => {
                                            FastStaticWriteOutcome::FlushOnly
                                        }
                                        Err(_) => FastStaticWriteOutcome::Fatal,
                                    }
                                });
                            }
                            scratch.write_buf.clear();
                            scratch.write_buf.reserve(head_prefix.len() + 64);
                            scratch.write_buf.extend_from_slice(head_prefix);
                            write_cached_http_date_header_with_now(
                                &mut scratch.write_buf,
                                &mut batch_unix_secs,
                            );
                            if let Some(port) = alt_svc_port {
                                scratch.write_buf.extend_from_slice(b"alt-svc: h3=\":");
                                push_decimal_u64(&mut scratch.write_buf, u64::from(port));
                                scratch.write_buf.extend_from_slice(b"\"; ma=86400\r\n");
                            }
                            scratch.write_buf.extend_from_slice(b"\r\n");
                            if body.is_empty() {
                                return match try_write_all_nonblocking(
                                    client_stream,
                                    &scratch.write_buf,
                                ) {
                                    Ok((w, true)) if w >= scratch.write_buf.len() => {
                                        FastStaticWriteOutcome::Complete
                                    }
                                    Ok((w, false)) if w >= scratch.write_buf.len() => {
                                        FastStaticWriteOutcome::FlushOnly
                                    }
                                    Ok((w, _)) => FastStaticWriteOutcome::Partial {
                                        off_a: w,
                                        off_b: 0,
                                        body_rem: None,
                                    },
                                    Err(_) => FastStaticWriteOutcome::Fatal,
                                };
                            }
                            if body.len() <= INLINE_SINGLE_WRITE_MAX_BYTES {
                                scratch.write_buf.extend_from_slice(body);
                                return match try_write_all_nonblocking(
                                    client_stream,
                                    &scratch.write_buf,
                                ) {
                                    Ok((w, true)) if w >= scratch.write_buf.len() => {
                                        FastStaticWriteOutcome::Complete
                                    }
                                    Ok((w, false)) if w >= scratch.write_buf.len() => {
                                        FastStaticWriteOutcome::FlushOnly
                                    }
                                    Ok((w, _)) => FastStaticWriteOutcome::Partial {
                                        off_a: w,
                                        off_b: 0,
                                        body_rem: None,
                                    },
                                    Err(_) => FastStaticWriteOutcome::Fatal,
                                };
                            }
                            let mut off_a = 0usize;
                            let mut off_b = 0usize;
                            let a = scratch.write_buf.as_ref();
                            while off_a < a.len() {
                                match client_stream.try_write_pair(&a[off_a..], &body[off_b..]) {
                                    Ok(0) => return FastStaticWriteOutcome::Fatal,
                                    Ok(n) => {
                                        let take_a = n.min(a.len() - off_a);
                                        off_a += take_a;
                                        off_b += n - take_a;
                                    }
                                    Err(ref e) if e.kind() == io::ErrorKind::WouldBlock => {
                                        return FastStaticWriteOutcome::Partial {
                                            off_a,
                                            off_b,
                                            body_rem: Some(body_bytes.clone()),
                                        };
                                    }
                                    Err(_) => return FastStaticWriteOutcome::Fatal,
                                }
                            }
                            while off_b < body.len() {
                                match client_stream.try_write_slice(&body[off_b..]) {
                                    Ok(0) => return FastStaticWriteOutcome::Fatal,
                                    Ok(n) => off_b += n,
                                    Err(ref e) if e.kind() == io::ErrorKind::WouldBlock => {
                                        return FastStaticWriteOutcome::Partial {
                                            off_a,
                                            off_b,
                                            body_rem: Some(body_bytes.clone()),
                                        };
                                    }
                                    Err(_) => return FastStaticWriteOutcome::Fatal,
                                }
                            }
                            if !client_stream.tls_wants_write() {
                                return FastStaticWriteOutcome::Complete;
                            }
                            match client_stream.try_flush_tls() {
                                Ok(()) => FastStaticWriteOutcome::Complete,
                                Err(ref e) if e.kind() == io::ErrorKind::WouldBlock => {
                                    FastStaticWriteOutcome::FlushOnly
                                }
                                Err(_) => FastStaticWriteOutcome::Fatal,
                            }
                        },
                    );
                    if let Some(outcome) = fast_res {
                        match outcome {
                            FastStaticWriteOutcome::Complete => {
                                scratch.write_buf.clear();
                                scratch.read_buf.clear();
                                continue 'conn;
                            }
                            FastStaticWriteOutcome::FlushOnly => {
                                scratch.write_buf.clear();
                                let res = tokio::time::timeout(
                                    CLIENT_WRITE_TIMEOUT,
                                    client_stream.flush(),
                                )
                                .await;
                                if !matches!(res, Ok(Ok(()))) {
                                    break None;
                                }
                                scratch.read_buf.clear();
                                continue 'conn;
                            }
                            FastStaticWriteOutcome::Partial {
                                off_a,
                                off_b,
                                body_rem,
                            } => {
                                let res = tokio::time::timeout(CLIENT_WRITE_TIMEOUT, async {
                                    let a_rem = &scratch.write_buf[off_a..];
                                    let b_rem =
                                        body_rem.as_ref().map_or(&[][..], |b| &b.as_ref()[off_b..]);
                                    if !a_rem.is_empty() || !b_rem.is_empty() {
                                        write_vectored_pair(client_stream, a_rem, b_rem).await?;
                                    }
                                    if client_stream.tls_wants_write() {
                                        client_stream.flush().await?;
                                    }
                                    Ok::<(), io::Error>(())
                                })
                                .await;
                                scratch.write_buf.clear();
                                if !matches!(res, Ok(Ok(()))) {
                                    break None;
                                }
                                scratch.read_buf.clear();
                                continue 'conn;
                            }
                            FastStaticWriteOutcome::Fatal => {
                                scratch.write_buf.clear();
                                break None;
                            }
                        }
                    }
                }
                let sresp =
                    static_server.serve_raw(method_bytes, req_path_str, accept_enc, range_hdr);
                let status = sresp.status;
                let body_len = sresp.content_length as u64;
                if has_expect_continue && (req_cl.is_some_and(|n| n > 0) || req_chunked) {
                    if pipeline_batch_count > 0 && !scratch.write_buf.is_empty() {
                        if write_with_timeout(client_stream, &scratch.write_buf)
                            .await
                            .is_err()
                        {
                            break None;
                        }
                        scratch.write_buf.clear();
                        pipeline_batch_count = 0;
                    }
                    let _ = write_with_timeout(client_stream, CONTINUE_100_RESP).await;
                }
                let drained = discard_request_body_after_early_reply(
                    client_stream,
                    &mut scratch.read_buf,
                    hdr_len,
                    req_cl,
                    req_chunked,
                )
                .await;
                let close = !client_keep_alive || !drained;
                let can_batch = !close
                    && !scratch.read_buf.is_empty()
                    && sresp.body.len() <= COALESCE_RESPONSE_MAX_BYTES
                    && pipeline_batch_count + 1 < MAX_PIPELINED_BATCH
                    && scratch.write_buf.len() + sresp.body.len() + 256 < MAX_PIPELINED_BATCH_BYTES;
                if can_batch {
                    if pipeline_batch_count == 0 {
                        scratch.write_buf.clear();
                    }
                    append_static_response_head(
                        &mut scratch.write_buf,
                        &sresp,
                        client_ver_11,
                        close,
                        alt_svc_port,
                        &mut batch_unix_secs,
                    );
                    if !sresp.body.is_empty() {
                        scratch.write_buf.extend_from_slice(&sresp.body);
                    }
                    pipeline_batch_count += 1;
                    pipeline_streak = pipeline_streak.saturating_add(1);
                } else if pipeline_batch_count > 0
                    && sresp.body.len() <= COALESCE_RESPONSE_MAX_BYTES
                {
                    append_static_response_head(
                        &mut scratch.write_buf,
                        &sresp,
                        client_ver_11,
                        close,
                        alt_svc_port,
                        &mut batch_unix_secs,
                    );
                    if !sresp.body.is_empty() {
                        scratch.write_buf.extend_from_slice(&sresp.body);
                    }
                    let flood = pipeline_streak > MAX_PIPELINE_FLOOD_STREAK;
                    let res =
                        write_with_timeout_checked(client_stream, &scratch.write_buf, flood).await;
                    scratch.write_buf.clear();
                    pipeline_batch_count = 0;
                    if res.is_err() {
                        break None;
                    }
                } else {
                    if pipeline_batch_count > 0 && !scratch.write_buf.is_empty() {
                        if write_with_timeout_checked(
                            client_stream,
                            &scratch.write_buf,
                            pipeline_streak > MAX_PIPELINE_FLOOD_STREAK,
                        )
                        .await
                        .is_err()
                        {
                            break None;
                        }
                        scratch.write_buf.clear();
                        pipeline_batch_count = 0;
                    }
                    if write_static_response(
                        client_stream,
                        &mut scratch.write_buf,
                        &sresp,
                        client_ver_11,
                        close,
                        alt_svc_port,
                        &mut batch_unix_secs,
                    )
                    .await
                    .is_err()
                    {
                        break None;
                    }
                    scratch.write_buf.clear();
                }
                if needs_telemetry {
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
                }
                if close {
                    break None;
                }
                continue;
            }
            DirectRouteTarget::Module { module, caps } => {
                if let Some(cl) = req_cl
                    && cl > caps.max_body_bytes as u64
                {
                    if pipeline_batch_count > 0 && !scratch.write_buf.is_empty() {
                        let _ = write_with_timeout(client_stream, &scratch.write_buf).await;
                        scratch.write_buf.clear();
                    }
                    let _ = write_with_timeout(client_stream, PAYLOAD_TOO_LARGE_RESP).await;
                    break None;
                }

                // Zero-copy synchronous in-buffer fast path for GET, HEAD, POST Content-Length,
                // and single-chunk POST Transfer-Encoding: chunked when `!caps.needs_headers`.
                let close = !client_keep_alive;
                let mut fast_body_bytes_in: u64 = 0;
                let mut exec_outcome: Option<ModuleExecOutcome> = None;
                if !caps.needs_headers && !has_expect_continue {
                    let body_avail = &scratch.read_buf[hdr_len..];
                    let fast_slice_res: Option<FastSliceResult<'_>> = if !req_chunked
                        && req_cl.unwrap_or(0) == 0
                    {
                        Some(Ok((b"", hdr_len, false)))
                    } else if !caps.accepts_body {
                        None
                    } else if req_chunked {
                        if body_avail.is_empty() {
                            None
                        } else {
                            match try_decode_chunked_in_buf(
                                body_avail,
                                caps.max_body_bytes,
                                &mut scratch.local_body_buf,
                            ) {
                                ChunkFastOutcome::ZeroCopySlice {
                                    rel_start,
                                    rel_end,
                                    consumed,
                                } => {
                                    let len = rel_end - rel_start;
                                    if len > 16 * 1024 {
                                        target_read_cap = target_read_cap.max(MEDIUM_READ_BUF_CAP);
                                    }
                                    Some(Ok((
                                        &body_avail[rel_start..rel_end],
                                        hdr_len + consumed,
                                        false,
                                    )))
                                }
                                ChunkFastOutcome::Buffered { consumed } => {
                                    if scratch.local_body_buf.len() > 16 * 1024 {
                                        target_read_cap = target_read_cap.max(MEDIUM_READ_BUF_CAP);
                                    }
                                    Some(Ok((&[][..], hdr_len + consumed, true)))
                                }
                                ChunkFastOutcome::NeedMore => None,
                                ChunkFastOutcome::TooLarge => Some(Err(PAYLOAD_TOO_LARGE_RESP)),
                                ChunkFastOutcome::BadRequest => Some(Err(BAD_REQUEST_RESP)),
                            }
                        }
                    } else if let Some(cl) = req_cl {
                        if let Ok(cl_usize) = usize::try_from(cl)
                            && body_avail.len() >= cl_usize
                        {
                            Some(Ok((&body_avail[..cl_usize], hdr_len + cl_usize, false)))
                        } else {
                            None
                        }
                    } else {
                        None
                    };

                    if let Some(Err(err_resp)) = fast_slice_res {
                        if pipeline_batch_count > 0 && !scratch.write_buf.is_empty() {
                            let _ = write_with_timeout(client_stream, &scratch.write_buf).await;
                            scratch.write_buf.clear();
                        }
                        let _ = write_with_timeout(client_stream, err_resp).await;
                        break None;
                    }

                    if let Some(Ok((body_slice, total_consumed, use_local_buf))) = fast_slice_res {
                        let raw_pq =
                            &scratch.read_buf[origin_path_span.start..origin_path_span.end];
                        let (m_path, m_query) = req_query_sep
                            .map_or((raw_pq, &[][..]), |i| (&raw_pq[..i], &raw_pq[i + 1..]));
                        let actual_body = if use_local_buf {
                            scratch.local_body_buf.as_slice()
                        } else {
                            body_slice
                        };
                        fast_body_bytes_in = actual_body.len() as u64;
                        let mreq = ModuleRequest {
                            method: method_bytes,
                            path: m_path,
                            query: m_query,
                            headers: &[],
                            body: actual_body,
                            protocol: IngressProtocol::Http1,
                            is_tls,
                        };
                        let read_buf_empty = total_consumed >= scratch.read_buf.len();
                        let out = TL_H1_EXEC_SCRATCH.with(|cell| {
                            let mut tl = cell.borrow_mut();
                            tl.mod_resp.clear();
                            module.handle(&mreq, &mut tl.mod_resp);
                            finish_module_exec(
                                client_stream,
                                &mut tl,
                                &mut scratch.write_buf,
                                read_buf_empty,
                                req_is_head,
                                client_ver_11,
                                close,
                                alt_svc_port,
                                &mut pipeline_batch_count,
                                &mut pipeline_streak,
                                &mut batch_unix_secs,
                            )
                        });
                        scratch.read_buf.advance(total_consumed);
                        if scratch.read_buf.is_empty() {
                            scratch.read_buf.clear();
                        }
                        exec_outcome = Some(out);
                    }
                }

                let out = if let Some(o) = exec_outcome {
                    o
                } else {
                    if has_expect_continue
                        && client_ver_11
                        && (req_cl.is_some_and(|n| n > 0) || req_chunked)
                    {
                        if pipeline_batch_count > 0 && !scratch.write_buf.is_empty() {
                            if write_with_timeout(client_stream, &scratch.write_buf)
                                .await
                                .is_err()
                            {
                                break None;
                            }
                            scratch.write_buf.clear();
                            pipeline_batch_count = 0;
                        }
                        if write_with_timeout(client_stream, CONTINUE_100_RESP)
                            .await
                            .is_err()
                        {
                            break None;
                        }
                    }
                    // Copy path/query into small stack/local slices before advancing read_buf.
                    let mut pq_stack = [0u8; 512];
                    let pq_overflow: Option<Vec<u8>>;
                    let raw_pq = &scratch.read_buf[origin_path_span.start..origin_path_span.end];
                    let pq_bytes: &[u8] = if raw_pq.len() <= pq_stack.len() {
                        pq_stack[..raw_pq.len()].copy_from_slice(raw_pq);
                        &pq_stack[..raw_pq.len()]
                    } else {
                        pq_overflow = Some(raw_pq.to_vec());
                        pq_overflow.as_deref().unwrap_or(b"/")
                    };
                    let (m_path, m_query) = memchr::memchr(b'?', pq_bytes)
                        .map_or((pq_bytes, &[][..]), |i| {
                            (&pq_bytes[..i], &pq_bytes[i + 1..])
                        });

                    let raw_hdr_copy: Option<Vec<u8>> = if caps.needs_headers {
                        if !collected_spans {
                            let _ = parse_and_classify_request_into(
                                &scratch.read_buf[..hdr_len],
                                &mut scratch.header_spans,
                                true,
                            );
                        }
                        Some(scratch.read_buf[..hdr_len].to_vec())
                    } else {
                        None
                    };
                    let mut hdr_pairs: Vec<(&[u8], &[u8])> = Vec::new();
                    if let Some(ref copy) = raw_hdr_copy {
                        hdr_pairs.reserve(scratch.header_spans.len());
                        for hs in &scratch.header_spans {
                            hdr_pairs.push((
                                &copy[hs.name.start..hs.name.end],
                                &copy[hs.val.start..hs.val.end],
                            ));
                        }
                    }

                    scratch.read_buf.advance(hdr_len);
                    if scratch.read_buf.is_empty() {
                        scratch.read_buf.clear();
                    }
                    scratch.local_body_buf.clear();
                    if caps.accepts_body {
                        match read_local_request_body(
                            client_stream,
                            &mut scratch.read_buf,
                            req_cl,
                            req_chunked,
                            caps.max_body_bytes,
                            &mut scratch.local_body_buf,
                        )
                        .await
                        {
                            LocalBodyOutcome::Complete => {}
                            LocalBodyOutcome::TooLarge => {
                                if pipeline_batch_count > 0 && !scratch.write_buf.is_empty() {
                                    let _ =
                                        write_with_timeout(client_stream, &scratch.write_buf).await;
                                    scratch.write_buf.clear();
                                }
                                let _ =
                                    write_with_timeout(client_stream, PAYLOAD_TOO_LARGE_RESP).await;
                                break None;
                            }
                            LocalBodyOutcome::BadRequest => {
                                if pipeline_batch_count > 0 && !scratch.write_buf.is_empty() {
                                    let _ =
                                        write_with_timeout(client_stream, &scratch.write_buf).await;
                                    scratch.write_buf.clear();
                                }
                                let _ = write_with_timeout(client_stream, BAD_REQUEST_RESP).await;
                                break None;
                            }
                            LocalBodyOutcome::HeadersTooLarge => {
                                if pipeline_batch_count > 0 && !scratch.write_buf.is_empty() {
                                    let _ =
                                        write_with_timeout(client_stream, &scratch.write_buf).await;
                                    scratch.write_buf.clear();
                                }
                                let _ =
                                    write_with_timeout(client_stream, HEADERS_TOO_LARGE_RESP).await;
                                break None;
                            }
                            LocalBodyOutcome::Timeout => {
                                if pipeline_batch_count > 0 && !scratch.write_buf.is_empty() {
                                    let _ =
                                        write_with_timeout(client_stream, &scratch.write_buf).await;
                                    scratch.write_buf.clear();
                                }
                                break None;
                            }
                            LocalBodyOutcome::Eof => break None,
                        }
                        fast_body_bytes_in = req_cl.unwrap_or(scratch.local_body_buf.len() as u64);
                    } else if !discard_request_body_after_early_reply(
                        client_stream,
                        &mut scratch.read_buf,
                        0,
                        req_cl,
                        req_chunked,
                    )
                    .await
                    {
                        break None;
                    }

                    let mreq = ModuleRequest {
                        method: method_bytes,
                        path: m_path,
                        query: m_query,
                        headers: &hdr_pairs,
                        body: &scratch.local_body_buf,
                        protocol: IngressProtocol::Http1,
                        is_tls,
                    };
                    let read_buf_empty = scratch.read_buf.is_empty();
                    TL_H1_EXEC_SCRATCH.with(|cell| {
                        let mut tl = cell.borrow_mut();
                        tl.mod_resp.clear();
                        module.handle(&mreq, &mut tl.mod_resp);
                        finish_module_exec(
                            client_stream,
                            &mut tl,
                            &mut scratch.write_buf,
                            read_buf_empty,
                            req_is_head,
                            client_ver_11,
                            close,
                            alt_svc_port,
                            &mut pipeline_batch_count,
                            &mut pipeline_streak,
                            &mut batch_unix_secs,
                        )
                    })
                };

                skip_header_spans = !caps.needs_headers;
                let (resp_status, resp_len) = match out {
                    ModuleExecOutcome::Done { status, resp_len } => (status, resp_len),
                    ModuleExecOutcome::FlushPending {
                        status,
                        resp_len,
                        need_tls_flush,
                    } => {
                        let res = tokio::time::timeout(CLIENT_WRITE_TIMEOUT, async {
                            if !scratch.write_buf.is_empty() {
                                client_stream.write_all(&scratch.write_buf).await?;
                            }
                            if need_tls_flush || client_stream.tls_wants_write() {
                                client_stream.flush().await?;
                            }
                            Ok::<(), io::Error>(())
                        })
                        .await;
                        scratch.write_buf.clear();
                        if !matches!(res, Ok(Ok(()))) {
                            break None;
                        }
                        (status, resp_len)
                    }
                    ModuleExecOutcome::FlushWriteBuf {
                        status,
                        resp_len,
                        flood,
                    } => {
                        let res =
                            write_with_timeout_checked(client_stream, &scratch.write_buf, flood)
                                .await;
                        scratch.write_buf.clear();
                        if res.is_err() {
                            break None;
                        }
                        (status, resp_len)
                    }
                    ModuleExecOutcome::WriteLargeBody {
                        status,
                        resp_len,
                        body,
                    } => {
                        let res =
                            write_pair_fast_with_timeout(client_stream, &scratch.write_buf, &body)
                                .await;
                        scratch.write_buf.clear();
                        if res.is_err() {
                            break None;
                        }
                        (status, resp_len)
                    }
                    ModuleExecOutcome::FatalErr => break None,
                };
                if scratch.local_body_buf.capacity() > MAX_RETAINED_BUF_CAP {
                    scratch.local_body_buf = Vec::new();
                }
                if needs_telemetry {
                    emit_direct_telemetry(
                        pipeline,
                        site_id,
                        client_addr,
                        method_bytes,
                        resp_status,
                        RequestOutcomeKind::Normal,
                        fast_body_bytes_in,
                        resp_len,
                        start,
                    );
                }
                if close {
                    break None;
                }
                continue;
            }
        };

        // Ensure host and IP strings are formatted lazily for Upstream / WAF paths.
        if !collected_spans {
            let _ = parse_and_classify_request_into(
                &scratch.read_buf[..hdr_len],
                &mut scratch.header_spans,
                true,
            );
            skip_header_spans = false;
        }
        let eff_local_addr = if local_addr.ip().is_unspecified() {
            client_stream.local_addr().unwrap_or(local_addr)
        } else {
            local_addr
        };
        let host_bytes: &[u8] = if let Some(hb) = host_bytes_opt {
            hb
        } else if let Some(hs) = host_span {
            let raw_host = &scratch.read_buf[hs.start..hs.end];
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
        let c_len = *ip_len.get_or_insert_with(|| {
            let mut cursor = Cursor::new(&mut ip_buf[..]);
            let _ = write!(cursor, "{}", client_addr.ip());
            usize::try_from(cursor.position()).unwrap_or(0)
        });
        let client_ip_bytes = &ip_buf[..c_len];
        let client_ip_str = std::str::from_utf8(client_ip_bytes).unwrap_or("");
        let l_len = *local_ip_len.get_or_insert_with(|| {
            let mut cursor = Cursor::new(&mut local_ip_buf[..]);
            let _ = write!(cursor, "{}", eff_local_addr.ip());
            usize::try_from(cursor.position()).unwrap_or(0)
        });
        let local_ip_str = std::str::from_utf8(&local_ip_buf[..l_len]).unwrap_or("");
        let spans_overflow = scratch.header_spans.len() > MAX_STACK_HEADERS;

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
                break Some(std::mem::take(&mut scratch.read_buf));
            }
            if req_cl.unwrap_or(0) <= MAX_COALESCE_BODY_BYTES as u64 {
                retain_large_buf = false;
            }
            let waf_outcome = run_direct_inbound_waf(
                waf_handle.as_ref(),
                client_stream,
                &mut scratch.read_buf,
                &mut scratch.write_buf,
                hdr_len,
                client_ip_str,
                client_addr,
                local_ip_str,
                local_addr.port(),
                origin_path_span,
                method_bytes,
                http_ver_bytes,
                &scratch.header_spans,
                req_cl,
                client_keep_alive,
                pipeline,
                site_id,
                start,
                &mut retain_large_buf,
            )
            .await;
            scratch.write_buf.clear();
            pipeline_batch_count = 0;
            match waf_outcome {
                DirectWafOutcome::Allow { buffered_body_len } => {
                    if let Some(body_len) = buffered_body_len {
                        coalesce_cl = Some(body_len);
                        is_replayable = true;
                    }
                }
                DirectWafOutcome::BlockedKeepAlive => {
                    continue;
                }
                DirectWafOutcome::Close => break None,
                DirectWafOutcome::FallbackToHyper => {
                    break Some(std::mem::take(&mut scratch.read_buf));
                }
            }
        } else if req_cl.unwrap_or(0) <= MAX_COALESCE_BODY_BYTES as u64 {
            retain_large_buf = false;
        }

        let needs_ketama = pool_arc.lb_policy() == nozdormu_proto::LbPolicy::KetamaHash;
        let lb_key = if needs_ketama {
            let path_s = std::str::from_utf8(
                &scratch.read_buf[origin_path_span.start..origin_path_span.end],
            )
            .unwrap_or("/");
            format!("{host_str}{path_s}")
        } else {
            String::new()
        };

        // For `<= 128 KiB` bodies, ensure the entire body resides in `read_buf[hdr_len..]` BEFORE
        // writing to upstream so the request ships in ONE single `writev` syscall and is replayable.
        if let Some(body_len) = coalesce_cl {
            let needed = hdr_len + body_len;
            if scratch.read_buf.len() < needed {
                let extra = needed - scratch.read_buf.len();
                scratch.read_buf.reserve(extra);
                while scratch.read_buf.len() < needed {
                    match client_stream.try_read_into(&mut scratch.read_buf) {
                        Ok(0) => break 'conn None,
                        Ok(_) => {}
                        Err(ref e) if e.kind() == io::ErrorKind::WouldBlock => break,
                        Err(_) => break 'conn None,
                    }
                }
                while scratch.read_buf.len() < needed {
                    let rem = needed - scratch.read_buf.len();
                    if scratch.read_buf.capacity() - scratch.read_buf.len() < rem {
                        scratch.read_buf.reserve(rem);
                    }
                    match tokio::time::timeout(
                        FALLBACK_IDLE_IO_TIMEOUT,
                        client_stream.read_into(&mut scratch.read_buf),
                    )
                    .await
                    {
                        Ok(Ok(0) | Err(_)) | Err(_) => break 'conn None,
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
            Ok(None) => break Some(std::mem::take(&mut scratch.read_buf)),
            Err(err) => {
                let status = map_upstream_error(&err);
                let msg = err.to_string();
                let _ =
                    write_plain_error(client_stream, &mut scratch.write_buf, status, &msg, true)
                        .await;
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
                break None;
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
                        &scratch.read_buf[..hdr_len],
                        host_bytes,
                        client_ip_bytes,
                        is_tls,
                        req_cl,
                        req_chunked,
                    );
                } else {
                    serialize_outbound_from_spans(
                        up_write_buf,
                        &scratch.read_buf[..hdr_len],
                        method_span,
                        origin_path_span,
                        uri_auth_span,
                        &scratch.header_spans,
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
                let body_slice = &scratch.read_buf[hdr_len..hdr_len + body_len];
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
                    &mut scratch.read_buf,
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
                    &mut scratch.read_buf,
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
                &mut scratch.write_buf,
                up_stream,
                up_read_buf,
                req_is_head,
                client_keep_alive,
                client_ver_11,
                target_read_cap,
            )
            .await;
            scratch.write_buf.clear();
            pipeline_batch_count = 0;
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
            if scratch.read_buf.len() >= total_req {
                scratch.read_buf.advance(total_req);
                if scratch.read_buf.is_empty() {
                    scratch.read_buf.clear();
                }
            } else {
                scratch.read_buf.clear();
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
                    break None;
                }
            }
            Err(ForwardError::UpstreamBeforeResponse(err)) => {
                if let Some(lease) = lease_opt.take() {
                    lease.discard_on_error();
                }
                let status = map_upstream_error(&err);
                let msg = err.to_string();
                let close_client = !client_keep_alive || req_body_consumed;
                let _ = write_plain_error(
                    client_stream,
                    &mut scratch.write_buf,
                    status,
                    &msg,
                    close_client,
                )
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
                    break None;
                }
            }
            Err(ForwardError::UpstreamMidStream) => {
                if let Some(lease) = lease_opt.take() {
                    lease.discard_on_error();
                }
                break None;
            }
            Err(ForwardError::ClientAbort) => {
                if let Some(lease) = lease_opt.take() {
                    lease.discard_client_abort();
                }
                break None;
            }
        }
    };

    scratch.release();
    fallback_prefix
}

#[allow(clippy::large_enum_variant)]
enum ReadReqHeadOutcome {
    ReadyFast(usize, ClassifiedRequest),
    Ready(usize),
    Eof,
    Drained,
    BadRequest,
    HeadersTooLarge,
    Timeout,
}

#[inline]
fn is_draining(drain_rx: &mut watch::Receiver<bool>) -> bool {
    match drain_rx.has_changed() {
        Ok(false) => false,
        Ok(true) => *drain_rx.borrow_and_update(),
        Err(_) => true,
    }
}

#[allow(clippy::too_many_arguments, clippy::too_many_lines)]
async fn read_next_request_head(
    stream: &mut DirectH1Stream,
    buf: &mut BytesMut,
    write_buf: &mut BytesMut,
    target_cap: usize,
    skip_header_spans: bool,
    known_host: &[u8],
    keepalive_sleep: &mut Option<Pin<Box<tokio::time::Sleep>>>,
    sleep_armed_until: &mut Option<tokio::time::Instant>,
    timer_rearm_skip: &mut u8,
    drain_rx: &mut watch::Receiver<bool>,
    pipeline: &ProxyPipeline,
    pipeline_batch_count: &mut usize,
    pipeline_streak: &mut u32,
) -> ReadReqHeadOutcome {
    let mut head_deadline: Option<tokio::time::Instant> = None;

    loop {
        if !buf.is_empty() {
            if skip_header_spans
                && let Some((len, parsed)) = try_parse_common_h1_fast(buf, known_host)
            {
                return ReadReqHeadOutcome::ReadyFast(len, parsed);
            }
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

        // Flush any queued pipelined responses before blocking on the socket read.
        if *pipeline_batch_count > 0 && !write_buf.is_empty() {
            if write_with_timeout_checked(
                stream,
                write_buf,
                *pipeline_streak > MAX_PIPELINE_FLOOD_STREAK,
            )
            .await
            .is_err()
            {
                return ReadReqHeadOutcome::Eof;
            }
            write_buf.clear();
            *pipeline_batch_count = 0;
        }

        let spare = buf.capacity() - buf.len();
        if spare < 1024 {
            buf.reserve(target_cap.max(INITIAL_READ_BUF_CAP));
        }

        // Optimistic non-blocking read before registering Tokio timer/notify/watch entries.
        match stream.try_read_into(buf) {
            Ok(0) => return ReadReqHeadOutcome::Eof,
            Ok(_) => continue,
            Err(ref e) if e.kind() == io::ErrorKind::WouldBlock => {}
            Err(_) => return ReadReqHeadOutcome::Eof,
        }

        if buf.is_empty() {
            *pipeline_streak = 0;
            if is_draining(drain_rx) {
                return ReadReqHeadOutcome::Drained;
            }
            // Phase 1: short active keep-alive window avoiding global Notify / watch wait lists
            // and reusing a pooled Sleep timer across short-lived connections.
            let sleep = keepalive_sleep.get_or_insert_with(|| {
                let s = Box::pin(tokio::time::sleep(ACTIVE_KEEPALIVE_WINDOW));
                *sleep_armed_until = Some(s.deadline());
                s
            });
            if *timer_rearm_skip < 16 && sleep_armed_until.is_some() && *timer_rearm_skip > 0 {
                *timer_rearm_skip = timer_rearm_skip.saturating_add(1);
            } else {
                *timer_rearm_skip = 1;
                let now = tokio::time::Instant::now();
                if sleep_armed_until.is_none_or(|prev| {
                    prev <= now + ACTIVE_KEEPALIVE_REARM_SLACK
                        || prev > now + ACTIVE_KEEPALIVE_WINDOW
                }) || sleep.is_elapsed()
                {
                    let target = now + ACTIVE_KEEPALIVE_WINDOW;
                    sleep.as_mut().reset(target);
                    *sleep_armed_until = Some(target);
                }
            }
            tokio::select! {
                biased;
                res = stream.wait_and_read_into(buf) => match res {
                    Ok(0) | Err(_) => return ReadReqHeadOutcome::Eof,
                    Ok(_) => continue,
                },
                () = sleep.as_mut() => {
                    *sleep_armed_until = None;
                    *timer_rearm_skip = 0;
                }
            }
            if is_draining(drain_rx) {
                return ReadReqHeadOutcome::Drained;
            }
            // Phase 2: quiet idle park with sharded eviction notifier.
            let max_conns = pipeline.max_client_conns();
            let base_idle = if pipeline.active_connections() >= max_conns.saturating_mul(3) / 4 {
                PRESSURE_KEEPALIVE_TIMEOUT
            } else {
                IDLE_KEEPALIVE_TIMEOUT
            };
            let remaining = base_idle.saturating_sub(ACTIVE_KEEPALIVE_WINDOW);
            if remaining.is_zero() {
                return ReadReqHeadOutcome::Eof;
            }
            let target = tokio::time::Instant::now() + remaining;
            sleep.as_mut().reset(target);
            *sleep_armed_until = Some(target);
            *timer_rearm_skip = 0;
            let evict_notify = pipeline.current_idle_evict_notifier();
            tokio::select! {
                biased;
                res = stream.wait_and_read_into(buf) => match res {
                    Ok(0) | Err(_) => return ReadReqHeadOutcome::Eof,
                    Ok(_) => {}
                },
                () = sleep.as_mut() => {
                    *sleep_armed_until = None;
                    return ReadReqHeadOutcome::Eof;
                }
                () = evict_notify.notified() => return ReadReqHeadOutcome::Eof,
                changed = drain_rx.changed() => {
                    if changed.is_err() || *drain_rx.borrow_and_update() {
                        return ReadReqHeadOutcome::Drained;
                    }
                }
            }
        } else {
            let deadline = *head_deadline
                .get_or_insert_with(|| tokio::time::Instant::now() + HEADER_READ_DEADLINE);
            let now = tokio::time::Instant::now();
            if now >= deadline {
                return ReadReqHeadOutcome::Timeout;
            }
            let sleep = keepalive_sleep.get_or_insert_with(|| {
                let s = Box::pin(tokio::time::sleep_until(deadline));
                *sleep_armed_until = Some(deadline);
                s
            });
            sleep.as_mut().reset(deadline);
            *sleep_armed_until = Some(deadline);
            *timer_rearm_skip = 0;
            tokio::select! {
                biased;
                res = stream.wait_and_read_into(buf) => match res {
                    Ok(0) | Err(_) => return ReadReqHeadOutcome::Eof,
                    Ok(_) => {}
                },
                () = sleep.as_mut() => {
                    *sleep_armed_until = None;
                    return ReadReqHeadOutcome::Timeout;
                }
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

#[derive(Clone, Copy)]
enum QuerySplit {
    Unknown,
    None,
    At(usize),
}

#[allow(clippy::struct_excessive_bools)]
struct ClassifiedRequest {
    method_span: Span,
    origin_path_span: Span,
    query_split: QuerySplit,
    uri_auth_span: Option<Span>,
    version: u8,
    host_span: Option<Span>,
    accept_encoding_span: Option<Span>,
    range_span: Option<Span>,
    content_length: Option<u64>,
    is_chunked: bool,
    client_keep_alive: bool,
    has_expect_continue: bool,
    needs_hyper_fallback: bool,
    has_dynamic_connection_hops: bool,
}

const PATH_BYTE_BAD: [bool; 256] = {
    let mut t = [false; 256];
    let mut i = 0usize;
    while i < 256 {
        t[i] = i <= 0x20 || i >= 0x7f || i == b'#' as usize;
        i += 1;
    }
    t
};

const VAL_BYTE_BAD: [bool; 256] = {
    let mut t = [false; 256];
    let mut i = 0usize;
    while i < 256 {
        t[i] = (i < 0x20 && i != b'\t' as usize) || i == 0x7f;
        i += 1;
    }
    t
};

/// Single-pass fast HTTP/1.1 request scanner and classifier for common `GET`/`POST`
/// requests carrying `1..=8` safe headers. Returns `None` on any incomplete, unusual, or
/// invalid input so the strict `find_crlf_header_end` + `parse_and_classify_request_into`
/// path handles it with full RFC 9112 fidelity.
#[allow(clippy::too_many_lines)]
fn try_parse_common_h1_fast(buf: &[u8], known_host: &[u8]) -> Option<(usize, ClassifiedRequest)> {
    let (method_end, after_method) = if buf.starts_with(b"GET /") {
        (3usize, 4usize)
    } else if buf.starts_with(b"POST /") {
        (4usize, 5usize)
    } else {
        return None;
    };
    if buf.len() <= after_method + 13 {
        return None;
    }
    if buf[after_method + 1] == b'/' || buf[after_method..].starts_with(WELL_KNOWN_PREFIX) {
        return None;
    }
    let mut path_end = after_method;
    let mut query_split = QuerySplit::None;
    while path_end < buf.len() {
        let b = buf[path_end];
        if b == b' ' {
            break;
        }
        if b == b'?' && matches!(query_split, QuerySplit::None) {
            query_split = QuerySplit::At(path_end - after_method);
        }
        if PATH_BYTE_BAD[b as usize] {
            return None;
        }
        path_end += 1;
    }
    if path_end >= buf.len() || !buf[path_end..].starts_with(b" HTTP/1.1\r\n") {
        return None;
    }
    let mut pos = path_end + 11;
    let mut host_span: Option<Span> = None;
    let mut accept_encoding_span: Option<Span> = None;
    let mut range_span: Option<Span> = None;
    let mut content_length: Option<u64> = None;
    let mut is_chunked = false;
    let mut headers_seen = 0u8;

    while pos + 1 < buf.len() {
        if buf[pos] == b'\r' && buf[pos + 1] == b'\n' {
            if headers_seen == 0 || host_span.is_none() || (is_chunked && content_length.is_some())
            {
                return None;
            }
            return Some((
                pos + 2,
                ClassifiedRequest {
                    method_span: Span {
                        start: 0,
                        end: method_end,
                    },
                    origin_path_span: Span {
                        start: after_method,
                        end: path_end,
                    },
                    query_split,
                    uri_auth_span: None,
                    version: 1,
                    host_span,
                    accept_encoding_span,
                    range_span,
                    content_length,
                    is_chunked,
                    client_keep_alive: true,
                    has_expect_continue: false,
                    needs_hyper_fallback: false,
                    has_dynamic_connection_hops: false,
                },
            ));
        }
        headers_seen += 1;
        if headers_seen > 8 {
            return None;
        }
        if buf[pos] == b' ' || buf[pos] == b'\t' {
            return None;
        }
        // Single-pass scan for header name colon and CRLF end while validating value bytes.
        let mut scan = pos;
        let mut colon_abs: Option<usize> = None;
        while scan < buf.len() {
            let b = buf[scan];
            if b == b':' {
                colon_abs = Some(scan);
                scan += 1;
                break;
            }
            if b == b'\r' {
                return None;
            }
            scan += 1;
        }
        let colon_pos = colon_abs?;
        if colon_pos == pos {
            return None;
        }
        let mut line_end = scan;
        while line_end < buf.len() {
            let b = buf[line_end];
            if b == b'\r' {
                break;
            }
            if VAL_BYTE_BAD[b as usize] {
                return None;
            }
            line_end += 1;
        }
        if line_end + 1 >= buf.len() || buf[line_end + 1] != b'\n' {
            return None;
        }
        let name = &buf[pos..colon_pos];
        let mut val_start = colon_pos + 1;
        while val_start < line_end && (buf[val_start] == b' ' || buf[val_start] == b'\t') {
            val_start += 1;
        }
        let mut val_end = line_end;
        while val_end > val_start && (buf[val_end - 1] == b' ' || buf[val_end - 1] == b'\t') {
            val_end -= 1;
        }
        let val = &buf[val_start..val_end];

        match name.len() {
            4 if name.eq_ignore_ascii_case(b"host") => {
                if host_span.is_some()
                    || ((known_host.is_empty() || val != known_host) && !is_valid_host_header(val))
                {
                    return None;
                }
                host_span = Some(Span {
                    start: val_start,
                    end: val_end,
                });
            }
            5 if name.eq_ignore_ascii_case(b"range") => {
                range_span = Some(Span {
                    start: val_start,
                    end: val_end,
                });
            }
            6 if name.eq_ignore_ascii_case(b"accept") => {}
            10 if name.eq_ignore_ascii_case(b"user-agent") => {}
            10 if name.eq_ignore_ascii_case(b"connection") => {
                if !val.eq_ignore_ascii_case(b"keep-alive") {
                    return None;
                }
            }
            12 if name.eq_ignore_ascii_case(b"content-type") => {}
            14 if name.eq_ignore_ascii_case(b"content-length") => {
                if content_length.is_some() || val.is_empty() || !val.iter().all(u8::is_ascii_digit)
                {
                    return None;
                }
                let mut acc: u64 = 0;
                for &b in val {
                    acc = acc.checked_mul(10)?.checked_add(u64::from(b - b'0'))?;
                }
                content_length = Some(acc);
            }
            15 if name.eq_ignore_ascii_case(b"accept-encoding") => {
                accept_encoding_span = Some(Span {
                    start: val_start,
                    end: val_end,
                });
            }
            17 if name.eq_ignore_ascii_case(b"transfer-encoding") => {
                if is_chunked || !val.eq_ignore_ascii_case(b"chunked") {
                    return None;
                }
                is_chunked = true;
            }
            _ => return None,
        }
        pos = line_end + 2;
    }
    None
}

/// Single-pass zero-`memset` strict RFC 9112 request head parser and classifier.
#[allow(clippy::too_many_lines)]
fn parse_and_classify_request_into(
    head_bytes: &[u8],
    spans: &mut Vec<HeaderSpan>,
    collect_spans: bool,
) -> Result<ClassifiedRequest, ClassifyError> {
    if collect_spans {
        spans.clear();
    }
    if head_bytes.starts_with(b"PRI * HTTP/2.0\r\n\r\n") {
        return Err(ClassifyError::FallbackToHyper);
    }

    let Some(req_line_end) = memchr::memchr(b'\r', head_bytes) else {
        return Err(ClassifyError::BadRequest);
    };
    if req_line_end + 1 >= head_bytes.len() || head_bytes[req_line_end + 1] != b'\n' {
        return Err(ClassifyError::BadRequest);
    }
    let req_line = &head_bytes[..req_line_end];

    let Some(sp1) = memchr::memchr(b' ', req_line) else {
        return Err(ClassifyError::BadRequest);
    };
    let rest_after_sp1 = &req_line[sp1 + 1..];
    let Some(sp2_rel) = memchr::memchr(b' ', rest_after_sp1) else {
        return Err(ClassifyError::BadRequest);
    };
    let sp2 = sp1 + 1 + sp2_rel;
    if memchr::memchr(b' ', &req_line[sp2 + 1..]).is_some() {
        return Err(ClassifyError::BadRequest);
    }

    let method = &req_line[..sp1];
    let raw_path = &req_line[sp1 + 1..sp2];
    let ver = &req_line[sp2 + 1..];

    if method.is_empty() || method.len() > 32 || !method.iter().all(|&b| is_tchar(b)) {
        return Err(ClassifyError::BadRequest);
    }
    if raw_path.is_empty()
        || raw_path
            .iter()
            .any(|&b| b <= 0x20 || b >= 0x7f || b == b'#')
    {
        return Err(ClassifyError::BadRequest);
    }
    let version = if ver == b"HTTP/1.1" {
        1u8
    } else if ver == b"HTTP/1.0" {
        0u8
    } else if ver.len() == 8
        && ver.starts_with(b"HTTP/")
        && ver[5].is_ascii_digit()
        && ver[6] == b'.'
        && ver[7].is_ascii_digit()
    {
        return Err(ClassifyError::VersionNotSupported);
    } else {
        return Err(ClassifyError::BadRequest);
    };

    let base = head_bytes.as_ptr().addr();
    let method_span = Span { start: 0, end: sp1 };

    if method == b"CONNECT" {
        return Ok(ClassifiedRequest {
            method_span,
            origin_path_span: span_of(base, raw_path),
            query_split: QuerySplit::Unknown,
            uri_auth_span: None,
            version,
            host_span: None,
            accept_encoding_span: None,
            range_span: None,
            content_length: None,
            is_chunked: false,
            client_keep_alive: false,
            has_expect_continue: false,
            needs_hyper_fallback: true,
            has_dynamic_connection_hops: false,
        });
    }

    let (origin_path, uri_authority) = split_origin_path_and_authority(raw_path);
    let origin_path_span = span_of(base, origin_path);
    let uri_auth_span = uri_authority.map(|a| span_of(base, a));
    if (method == b"GET" || method == b"HEAD") && origin_path.starts_with(WELL_KNOWN_PREFIX) {
        return Ok(ClassifiedRequest {
            method_span,
            origin_path_span,
            query_split: QuerySplit::Unknown,
            uri_auth_span,
            version,
            host_span: None,
            accept_encoding_span: None,
            range_span: None,
            content_length: None,
            is_chunked: false,
            client_keep_alive: false,
            has_expect_continue: false,
            needs_hyper_fallback: true,
            has_dynamic_connection_hops: false,
        });
    }

    let mut host_span: Option<Span> = None;
    let mut accept_encoding_span: Option<Span> = None;
    let mut range_span: Option<Span> = None;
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

    let mut pos = req_line_end + 2;
    let mut header_count = 0usize;
    while pos + 1 < head_bytes.len() {
        if head_bytes[pos] == b'\r' && head_bytes[pos + 1] == b'\n' {
            break;
        }
        let Some(rel_end) = memchr::memchr(b'\r', &head_bytes[pos..]) else {
            return Err(ClassifyError::BadRequest);
        };
        if pos + rel_end + 1 >= head_bytes.len() || head_bytes[pos + rel_end + 1] != b'\n' {
            return Err(ClassifyError::BadRequest);
        }
        let line = &head_bytes[pos..pos + rel_end];
        if line.is_empty() || line[0] == b' ' || line[0] == b'\t' {
            return Err(ClassifyError::BadRequest);
        }
        let Some(colon) = memchr::memchr(b':', line) else {
            return Err(ClassifyError::BadRequest);
        };
        let name = &line[..colon];
        if name.is_empty() || !name.iter().all(|&b| is_tchar(b)) {
            return Err(ClassifyError::BadRequest);
        }
        let raw_val = &line[colon + 1..];
        if raw_val
            .iter()
            .any(|&b| (b < 0x20 && b != b'\t') || b == 0x7f)
        {
            return Err(ClassifyError::BadRequest);
        }
        let mut val_start = pos + colon + 1;
        let line_abs_end = pos + rel_end;
        while val_start < line_abs_end
            && (head_bytes[val_start] == b' ' || head_bytes[val_start] == b'\t')
        {
            val_start += 1;
        }
        let mut val_end = line_abs_end;
        while val_end > val_start
            && (head_bytes[val_end - 1] == b' ' || head_bytes[val_end - 1] == b'\t')
        {
            val_end -= 1;
        }
        let val = &head_bytes[val_start..val_end];

        header_count += 1;
        if header_count > MAX_STACK_HEADERS {
            return Err(ClassifyError::HeadersTooLarge);
        }
        if collect_spans {
            spans.push(HeaderSpan {
                name: Span {
                    start: pos,
                    end: pos + colon,
                },
                val: Span {
                    start: val_start,
                    end: val_end,
                },
            });
        }

        match name.len() {
            4 if name.eq_ignore_ascii_case(b"host") => {
                if host_span.is_some() || !is_valid_host_header(val) {
                    return Err(ClassifyError::BadRequest);
                }
                host_span = Some(Span {
                    start: val_start,
                    end: val_end,
                });
            }
            5 if name.eq_ignore_ascii_case(b"range") => {
                range_span = Some(Span {
                    start: val_start,
                    end: val_end,
                });
            }
            6 if name.eq_ignore_ascii_case(b"expect") => {
                if val.eq_ignore_ascii_case(b"100-continue") {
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
                if val.is_empty() || !val.iter().all(u8::is_ascii_digit) {
                    return Err(ClassifyError::BadRequest);
                }
                let s = std::str::from_utf8(val).map_err(|_| ClassifyError::BadRequest)?;
                let parsed = s.parse::<u64>().map_err(|_| ClassifyError::BadRequest)?;
                content_length = Some(parsed);
            }
            15 if name.eq_ignore_ascii_case(b"accept-encoding") => {
                accept_encoding_span = Some(Span {
                    start: val_start,
                    end: val_end,
                });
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
                    } else if t.len() > 7
                        && t[..7].eq_ignore_ascii_case(b"chunked")
                        && matches!(t[7], b';' | b' ' | b'\t')
                    {
                        return Err(ClassifyError::BadRequest);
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

        pos = line_abs_end + 2;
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
        query_split: QuerySplit::Unknown,
        uri_auth_span,
        version,
        host_span: effective_host,
        accept_encoding_span,
        range_span,
        content_length,
        is_chunked,
        client_keep_alive,
        has_expect_continue,
        needs_hyper_fallback,
        has_dynamic_connection_hops,
    })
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
            match client_stream.read_into(client_read_buf).await {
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
        match client_stream.read_into(client_read_buf).await {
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
    if read_buf.is_empty() {
        read_buf.clear();
    }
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
            if read_buf.is_empty() {
                read_buf.clear();
            }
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
        let res = stream.write_all(buf).await;
        buf.clear();
        return res;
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
    let res = stream.write_all(buf).await;
    buf.clear();
    res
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

#[inline]
async fn write_with_timeout(stream: &mut DirectH1Stream, data: &[u8]) -> io::Result<()> {
    write_with_timeout_checked(stream, data, false).await
}

#[inline]
async fn write_with_timeout_checked(
    stream: &mut DirectH1Stream,
    data: &[u8],
    abort_on_would_block: bool,
) -> io::Result<()> {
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
            Err(ref e) if e.kind() == io::ErrorKind::WouldBlock => {
                if abort_on_would_block {
                    return Err(io::Error::new(
                        io::ErrorKind::WouldBlock,
                        "pipeline flood backpressure limit reached",
                    ));
                }
                break;
            }
            Err(e) => return Err(e),
        }
    }
    if off >= data.len() {
        if !stream.tls_wants_write() {
            return Ok(());
        }
        match stream.try_flush_tls() {
            Ok(()) => return Ok(()),
            Err(ref e) if e.kind() == io::ErrorKind::WouldBlock => {
                if abort_on_would_block {
                    return Err(io::Error::new(
                        io::ErrorKind::WouldBlock,
                        "pipeline flood backpressure limit reached",
                    ));
                }
            }
            Err(e) => return Err(e),
        }
        return match tokio::time::timeout(CLIENT_WRITE_TIMEOUT, stream.flush()).await {
            Ok(res) => res,
            Err(_) => Err(io::Error::new(
                io::ErrorKind::TimedOut,
                "client write flush timed out",
            )),
        };
    }
    match tokio::time::timeout(CLIENT_WRITE_TIMEOUT, async {
        stream.write_all(&data[off..]).await?;
        if stream.tls_wants_write() {
            stream.flush().await?;
        }
        Ok(())
    })
    .await
    {
        Ok(res) => res,
        Err(_) => Err(io::Error::new(
            io::ErrorKind::TimedOut,
            "client write timed out",
        )),
    }
}

enum ChunkFastOutcome {
    ZeroCopySlice {
        rel_start: usize,
        rel_end: usize,
        consumed: usize,
    },
    Buffered {
        consumed: usize,
    },
    NeedMore,
    TooLarge,
    BadRequest,
}

/// Strictly validates and decodes a complete chunked request body already buffered in memory.
/// Single-chunk payloads without trailers return [`ChunkFastOutcome::ZeroCopySlice`] with zero
/// copies and zero syscalls; incomplete payloads or trailers defer to `read_local_request_body`.
#[allow(clippy::too_many_lines)]
fn try_decode_chunked_in_buf(
    buf: &[u8],
    max_body_bytes: usize,
    out: &mut Vec<u8>,
) -> ChunkFastOutcome {
    let mut pos = 0usize;
    let mut first_slice: Option<(usize, usize)> = None;
    let mut used_out = false;
    let mut chunk_count = 0usize;

    loop {
        let Some(rel_cr) = memchr::memchr(b'\r', &buf[pos..]) else {
            return if memchr::memchr(b'\n', &buf[pos..]).is_some() {
                ChunkFastOutcome::BadRequest
            } else {
                ChunkFastOutcome::NeedMore
            };
        };
        let line_end = pos + rel_cr;
        if memchr::memchr(b'\n', &buf[pos..line_end]).is_some() {
            return ChunkFastOutcome::BadRequest;
        }
        if line_end + 1 >= buf.len() {
            return ChunkFastOutcome::NeedMore;
        }
        if buf[line_end + 1] != b'\n' {
            return ChunkFastOutcome::BadRequest;
        }
        let line = &buf[pos..line_end];
        let semi = memchr::memchr(b';', line).unwrap_or(line.len());
        if line.len().saturating_sub(semi) > MAX_CHUNK_EXT_BYTES {
            return ChunkFastOutcome::BadRequest;
        }
        let size_slice = if semi < line.len() {
            trim_trailing_ows(&line[..semi])
        } else {
            line
        };
        if size_slice.is_empty() || !size_slice.iter().all(u8::is_ascii_hexdigit) {
            return ChunkFastOutcome::BadRequest;
        }
        let Some(chunk_len) = parse_hex_usize(size_slice) else {
            return ChunkFastOutcome::BadRequest;
        };
        pos = line_end + 2;

        if chunk_len == 0 {
            if pos + 1 >= buf.len() {
                return ChunkFastOutcome::NeedMore;
            }
            if buf[pos] == b'\r' && buf[pos + 1] == b'\n' {
                let consumed = pos + 2;
                if used_out {
                    return ChunkFastOutcome::Buffered { consumed };
                }
                if let Some((rel_start, rel_end)) = first_slice {
                    return ChunkFastOutcome::ZeroCopySlice {
                        rel_start,
                        rel_end,
                        consumed,
                    };
                }
                return ChunkFastOutcome::ZeroCopySlice {
                    rel_start: 0,
                    rel_end: 0,
                    consumed,
                };
            }
            // Trailers present: defer to async hardened trailer parser.
            return ChunkFastOutcome::NeedMore;
        }

        chunk_count += 1;
        let Some(data_end) = pos.checked_add(chunk_len).and_then(|v| v.checked_add(2)) else {
            return ChunkFastOutcome::TooLarge;
        };
        if data_end > buf.len() {
            return ChunkFastOutcome::NeedMore;
        }
        if buf[pos + chunk_len] != b'\r' || buf[pos + chunk_len + 1] != b'\n' {
            return ChunkFastOutcome::BadRequest;
        }
        if used_out {
            let Some(total) = out.len().checked_add(chunk_len) else {
                return ChunkFastOutcome::TooLarge;
            };
            if chunk_count > 4096 && total < chunk_count.saturating_mul(8) {
                return ChunkFastOutcome::BadRequest;
            }
            if total > max_body_bytes {
                return ChunkFastOutcome::TooLarge;
            }
            out.extend_from_slice(&buf[pos..pos + chunk_len]);
        } else if let Some((s, e)) = first_slice.take() {
            let prev_len = e - s;
            let Some(total) = prev_len.checked_add(chunk_len) else {
                return ChunkFastOutcome::TooLarge;
            };
            if total > max_body_bytes {
                return ChunkFastOutcome::TooLarge;
            }
            out.clear();
            out.reserve(total);
            out.extend_from_slice(&buf[s..e]);
            out.extend_from_slice(&buf[pos..pos + chunk_len]);
            used_out = true;
        } else {
            if chunk_len > max_body_bytes {
                return ChunkFastOutcome::TooLarge;
            }
            first_slice = Some((pos, pos + chunk_len));
        }
        pos = data_end;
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
    match tokio::time::timeout(wait, stream.read_into(buf)).await {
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

fn append_static_response_head(
    hdr_buf: &mut BytesMut,
    sresp: &nozdormu_edge_static::StaticResponse,
    ver_11: bool,
    close: bool,
    alt_svc_port: Option<u16>,
    batch_unix_secs: &mut Option<u64>,
) {
    if ver_11
        && sresp.status == StatusCode::OK
        && sresp.content_range.is_none()
        && sresp.allow.is_none()
        && let Some(ref pfx) = sresp.h1_head_prefix
    {
        hdr_buf.reserve(pfx.len() + 64);
        hdr_buf.extend_from_slice(pfx);
        write_cached_http_date_header_with_now(hdr_buf, batch_unix_secs);
        if let Some(port) = alt_svc_port {
            hdr_buf.extend_from_slice(b"alt-svc: h3=\":");
            push_decimal_u64(hdr_buf, u64::from(port));
            hdr_buf.extend_from_slice(b"\"; ma=86400\r\n");
        }
        if close {
            hdr_buf.extend_from_slice(b"connection: close\r\n\r\n");
        } else {
            hdr_buf.extend_from_slice(b"\r\n");
        }
        return;
    }
    if ver_11 && sresp.status == StatusCode::OK {
        hdr_buf.extend_from_slice(b"HTTP/1.1 200 OK\r\ncontent-type: ");
    } else {
        hdr_buf.extend_from_slice(if ver_11 { b"HTTP/1.1 " } else { b"HTTP/1.0 " });
        push_decimal_u64(hdr_buf, u64::from(sresp.status.as_u16()));
        hdr_buf.extend_from_slice(b" ");
        hdr_buf.extend_from_slice(sresp.status.canonical_reason().unwrap_or("OK").as_bytes());
        hdr_buf.extend_from_slice(b"\r\ncontent-type: ");
    }
    hdr_buf.extend_from_slice(sresp.content_type.as_bytes());
    hdr_buf.extend_from_slice(b"\r\ncontent-length: ");
    push_decimal_u64(hdr_buf, sresp.content_length as u64);
    hdr_buf.extend_from_slice(b"\r\n");
    write_cached_http_date_header_with_now(hdr_buf, batch_unix_secs);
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
}

async fn write_static_response(
    stream: &mut DirectH1Stream,
    hdr_buf: &mut BytesMut,
    sresp: &nozdormu_edge_static::StaticResponse,
    ver_11: bool,
    close: bool,
    alt_svc_port: Option<u16>,
    batch_unix_secs: &mut Option<u64>,
) -> io::Result<()> {
    hdr_buf.clear();
    append_static_response_head(hdr_buf, sresp, ver_11, close, alt_svc_port, batch_unix_secs);

    if sresp.body.is_empty() {
        return write_with_timeout(stream, hdr_buf).await;
    }
    if stream.is_tls() {
        let take = TLS_MAX_PLAINTEXT_RECORD
            .saturating_sub(hdr_buf.len())
            .min(sresp.body.len());
        if take > 0 {
            hdr_buf.extend_from_slice(&sresp.body[..take]);
        }
        if take >= sresp.body.len() {
            return write_with_timeout(stream, hdr_buf).await;
        }
        return write_pair_fast_with_timeout(stream, hdr_buf, &sresp.body[take..]).await;
    }
    if sresp.body.len() <= INLINE_SINGLE_WRITE_MAX_BYTES {
        hdr_buf.extend_from_slice(&sresp.body);
        return write_with_timeout(stream, hdr_buf).await;
    }
    write_pair_fast_with_timeout(stream, hdr_buf, &sresp.body).await
}

fn append_module_response_head(
    hdr_buf: &mut BytesMut,
    mresp: &ModuleResponse,
    ver_11: bool,
    close: bool,
    alt_svc_port: Option<u16>,
    batch_unix_secs: &mut Option<u64>,
) {
    if ver_11
        && !close
        && alt_svc_port.is_none()
        && mresp.status == StatusCode::OK
        && mresp.headers.is_empty()
        && let Some(ref ct) = mresp.content_type
    {
        match ct.as_bytes() {
            b"text/plain" => {
                hdr_buf.reserve(128);
                hdr_buf.extend_from_slice(
                    b"HTTP/1.1 200 OK\r\ncontent-type: text/plain\r\ncontent-length: ",
                );
                push_decimal_u64(hdr_buf, mresp.body_len() as u64);
                hdr_buf.extend_from_slice(b"\r\n");
                write_cached_http_date_header_with_now(hdr_buf, batch_unix_secs);
                hdr_buf.extend_from_slice(b"\r\n");
                return;
            }
            b"application/json" => {
                hdr_buf.reserve(144);
                hdr_buf.extend_from_slice(
                    b"HTTP/1.1 200 OK\r\ncontent-type: application/json\r\ncontent-length: ",
                );
                push_decimal_u64(hdr_buf, mresp.body_len() as u64);
                hdr_buf.extend_from_slice(b"\r\n");
                write_cached_http_date_header_with_now(hdr_buf, batch_unix_secs);
                hdr_buf.extend_from_slice(b"\r\n");
                return;
            }
            _ => {}
        }
    }
    if ver_11 && mresp.status == StatusCode::OK {
        hdr_buf.extend_from_slice(b"HTTP/1.1 200 OK\r\n");
    } else {
        hdr_buf.extend_from_slice(if ver_11 { b"HTTP/1.1 " } else { b"HTTP/1.0 " });
        push_decimal_u64(hdr_buf, u64::from(mresp.status.as_u16()));
        hdr_buf.extend_from_slice(b" ");
        hdr_buf.extend_from_slice(mresp.status.canonical_reason().unwrap_or("OK").as_bytes());
        hdr_buf.extend_from_slice(b"\r\n");
    }
    if let Some(ref ct) = mresp.content_type {
        hdr_buf.extend_from_slice(b"content-type: ");
        hdr_buf.extend_from_slice(ct.as_bytes());
        hdr_buf.extend_from_slice(b"\r\n");
    }
    hdr_buf.extend_from_slice(b"content-length: ");
    push_decimal_u64(hdr_buf, mresp.body_len() as u64);
    hdr_buf.extend_from_slice(b"\r\n");
    write_cached_http_date_header_with_now(hdr_buf, batch_unix_secs);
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
}

async fn write_pair_fast_with_timeout(
    stream: &mut DirectH1Stream,
    a: &[u8],
    b: &[u8],
) -> io::Result<()> {
    let mut off_a = 0usize;
    let mut off_b = 0usize;
    while off_a < a.len() {
        match stream.try_write_pair(&a[off_a..], &b[off_b..]) {
            Ok(0) => {
                return Err(io::Error::new(
                    io::ErrorKind::WriteZero,
                    "failed to write whole buffer",
                ));
            }
            Ok(n) => {
                let take_a = n.min(a.len() - off_a);
                off_a += take_a;
                off_b += n - take_a;
            }
            Err(ref e) if e.kind() == io::ErrorKind::WouldBlock => break,
            Err(e) => return Err(e),
        }
    }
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
            match stream.try_flush_tls() {
                Ok(()) => return Ok(()),
                Err(ref e) if e.kind() == io::ErrorKind::WouldBlock => {}
                Err(e) => return Err(e),
            }
        }
    }
    match tokio::time::timeout(CLIENT_WRITE_TIMEOUT, async {
        if off_a < a.len() || off_b < b.len() {
            write_vectored_pair(stream, &a[off_a..], &b[off_b..]).await?;
        }
        if stream.tls_wants_write() {
            stream.flush().await?;
        }
        Ok(())
    })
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
    let res = write_with_timeout(stream, buf).await;
    buf.clear();
    res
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

const DEC_DIGITS_LUT: &[u8; 200] = b"\
0001020304050607080910111213141516171819\
2021222324252627282930313233343536373839\
4041424344454647484950515253545556575859\
6061626364656667686970717273747576777879\
8081828384858687888990919293949596979899";

#[inline]
fn push_decimal_u64(buf: &mut BytesMut, mut v: u64) {
    let mut tmp = [0u8; 20];
    let mut i = tmp.len();
    while v >= 100 {
        let rem = usize::try_from(v % 100).unwrap_or(0) * 2;
        v /= 100;
        i -= 2;
        tmp[i] = DEC_DIGITS_LUT[rem];
        tmp[i + 1] = DEC_DIGITS_LUT[rem + 1];
    }
    if v >= 10 {
        let rem = usize::try_from(v).unwrap_or(0) * 2;
        i -= 2;
        tmp[i] = DEC_DIGITS_LUT[rem];
        tmp[i + 1] = DEC_DIGITS_LUT[rem + 1];
    } else {
        i -= 1;
        tmp[i] = b'0' + u8::try_from(v).unwrap_or(0);
    }
    buf.extend_from_slice(&tmp[i..]);
}

/// Writes a 1-second thread-local cached RFC 7231 `date: ...` header without allocating,
/// reusing `cached_secs` within a synchronous pipelined request batch.
fn write_cached_http_date_header_with_now(out: &mut BytesMut, cached_secs: &mut Option<u64>) {
    thread_local! {
        static TL_DATE: std::cell::Cell<(u64, [u8; 37])> =
            const { std::cell::Cell::new((0, [0u8; 37])) };
    }
    let secs = *cached_secs.get_or_insert_with(|| {
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs()
    });
    TL_DATE.with(|cell| {
        let mut val = cell.get();
        if val.0 != secs {
            val.0 = secs;
            format_http_date_header(secs, &mut val.1);
            cell.set(val);
        }
        out.extend_from_slice(&val.1);
    });
}

/// Writes a 1-second thread-local cached RFC 7231 `date: ...` header without allocating.
fn write_cached_http_date_header(out: &mut BytesMut) {
    let mut secs = None;
    write_cached_http_date_header_with_now(out, &mut secs);
}

pub(crate) fn format_http_date_header(unix_secs: u64, dst: &mut [u8; 37]) {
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
    let mut spans = Vec::new();
    if let Ok(c) = parse_and_classify_request_into(req_bytes, &mut spans, true) {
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
        for hs in &spans {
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
